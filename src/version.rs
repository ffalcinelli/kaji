//! Keycloak version awareness: parsing server versions, the versions kaji supports, the
//! version-dependent capabilities of a server, the workspace metadata file recording the version
//! the workspace files were written for, and the compatibility check run before plan, drift and
//! apply.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::Path;
use std::str::FromStr;

/// A Keycloak release (`major.minor.patch`). Vendor suffixes such as `.redhat-00001` or
/// `-SNAPSHOT` are ignored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeycloakVersion {
    /// Major version (e.g. 26).
    pub major: u32,
    /// Minor version.
    pub minor: u32,
    /// Patch version.
    pub patch: u32,
}

impl KeycloakVersion {
    /// Builds a version from its components.
    pub const fn new(major: u32, minor: u32, patch: u32) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }

    /// True if both versions share the same `major.minor` release line.
    pub fn same_release_line(&self, other: &Self) -> bool {
        self.major == other.major && self.minor == other.minor
    }
}

impl fmt::Display for KeycloakVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

impl FromStr for KeycloakVersion {
    type Err = anyhow::Error;

    /// Parses `26`, `26.8`, `26.8.2`, `24.0.5.redhat-00001`, `26.0.0-SNAPSHOT`, ...
    fn from_str(s: &str) -> Result<Self> {
        let invalid = || anyhow::anyhow!("Invalid Keycloak version '{}'", s);
        let mut parts = [0u32; 3];
        let mut count = 0;
        for part in s.trim().split('.').take(3) {
            let digits: String = part.chars().take_while(char::is_ascii_digit).collect();
            if digits.is_empty() {
                break;
            }
            parts[count] = digits.parse().map_err(|_| invalid())?;
            count += 1;
            if digits.len() != part.len() {
                // A suffix (`0-SNAPSHOT`) ends the numeric part.
                break;
            }
        }
        if count == 0 {
            return Err(invalid());
        }
        Ok(Self::new(parts[0], parts[1], parts[2]))
    }
}

impl Serialize for KeycloakVersion {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for KeycloakVersion {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // YAML may read `26.8` as a number: accept any scalar.
        let value = serde_yaml::Value::deserialize(deserializer)?;
        let text = match &value {
            serde_yaml::Value::String(s) => s.clone(),
            serde_yaml::Value::Number(n) => n.to_string(),
            _ => {
                return Err(serde::de::Error::custom(
                    "expected a Keycloak version string",
                ));
            }
        };
        text.parse().map_err(serde::de::Error::custom)
    }
}

/// Oldest Keycloak release kaji supports (declarative user profile is always on from 24).
pub const MIN_SUPPORTED: KeycloakVersion = KeycloakVersion::new(24, 0, 0);

/// Newest Keycloak release kaji was verified against (live CI matrix).
pub const LATEST_VERIFIED: KeycloakVersion = KeycloakVersion::new(26, 8, 2);

/// Features whose availability depends on the server version. This is the single place for
/// version gates: code asks for a capability, never compares versions itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capabilities {
    /// Organizations are generally available (26.0+).
    pub organizations: bool,
    /// The built-in `basic` client scope (`sub`, `auth_time`) exists (25.0+).
    pub basic_client_scope: bool,
    /// Identity providers have a top-level `hideOnLogin` (26.0+, was `config.hideOnLoginPage`).
    pub idp_hide_on_login_top_level: bool,
}

impl Capabilities {
    /// Capabilities of a server of the given version.
    pub fn for_version(v: KeycloakVersion) -> Self {
        Self {
            organizations: v.major >= 26,
            basic_client_scope: v.major >= 25,
            idp_hide_on_login_top_level: v.major >= 26,
        }
    }
}

/// Name of the workspace metadata file, at the root of the workspace.
pub const WORKSPACE_FILE: &str = "kaji.workspace.yaml";

/// Current format of [`WORKSPACE_FILE`].
pub const WORKSPACE_FORMAT: u32 = 1;

/// Contents of [`WORKSPACE_FILE`]: what the workspace files were written for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceMeta {
    /// Format version of this file.
    pub format: u32,
    /// Keycloak version the workspace files were exported from or migrated to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keycloak_version: Option<KeycloakVersion>,
}

impl WorkspaceMeta {
    /// Metadata for files written for the given Keycloak version.
    pub fn for_version(version: Option<KeycloakVersion>) -> Self {
        Self {
            format: WORKSPACE_FORMAT,
            keycloak_version: version,
        }
    }

    /// Reads the workspace metadata, or `None` if the workspace has no metadata file.
    ///
    /// # Errors
    /// Returns an error if the file cannot be read or parsed, or has a newer format.
    pub async fn read(workspace: &Path) -> Result<Option<Self>> {
        let path = workspace.join(WORKSPACE_FILE);
        let content = match tokio::fs::read_to_string(&path).await {
            Ok(content) => content,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e).with_context(|| format!("Failed to read {}", path.display())),
        };
        let meta: Self = serde_yaml::from_str(&content)
            .with_context(|| format!("Failed to parse {}", path.display()))?;
        if meta.format > WORKSPACE_FORMAT {
            return Err(anyhow::anyhow!("Hint: upgrade kaji")).with_context(|| {
                format!(
                    "{} has format {}, but this kaji only understands format {}",
                    path.display(),
                    meta.format,
                    WORKSPACE_FORMAT
                )
            });
        }
        Ok(Some(meta))
    }

    /// Writes the workspace metadata file (atomically).
    ///
    /// # Errors
    /// Returns an error if the file cannot be written.
    pub async fn write(&self, workspace: &Path) -> Result<()> {
        let path = workspace.join(WORKSPACE_FILE);
        let content = format!(
            "# Written by kaji: the Keycloak version these files target.\n{}",
            serde_yaml::to_string(self).context("Failed to serialize the workspace metadata")?
        );
        crate::utils::write_secure(&path, &content)
            .await
            .with_context(|| format!("Failed to write {}", path.display()))
    }
}

/// Checks that a workspace written for `workspace` can be applied to a server running `server`.
///
/// `pending` lists the migration rules (`kaji migrate`) that would still change workspace files
/// between the two versions.
///
/// Returns the warnings to show. Fails when the server is older than the workspace (downgrades
/// are not supported), older than [`MIN_SUPPORTED`], or newer with pending migrations, unless
/// `allow_mismatch` is set, in which case those problems are returned as warnings too.
///
/// # Errors
/// Returns an error describing the incompatibility, with a hint.
pub fn check_compatibility(
    server: Option<KeycloakVersion>,
    workspace: Option<KeycloakVersion>,
    pending: &[&str],
    allow_mismatch: bool,
) -> Result<Vec<String>> {
    let mut warnings = Vec::new();
    let mut problems: Vec<(String, String)> = Vec::new();

    // An unknown server version is reported by the caller, which knows why detection failed.
    let Some(server) = server else {
        return Ok(warnings);
    };

    if server < MIN_SUPPORTED {
        problems.push((
            format!(
                "Keycloak {} is not supported (kaji supports {} and later)",
                server, MIN_SUPPORTED
            ),
            "Hint: upgrade Keycloak, or pass --allow-version-mismatch to continue at your own risk"
                .to_string(),
        ));
    } else if server > LATEST_VERIFIED && !server.same_release_line(&LATEST_VERIFIED) {
        warnings.push(format!(
            "Keycloak {} is newer than the latest version kaji was verified against ({})",
            server, LATEST_VERIFIED
        ));
    }

    match workspace {
        None => warnings.push(format!(
            "The workspace does not record which Keycloak version its files target, so they cannot be checked for changes between versions: run `kaji migrate --from <version the files were exported from> --to {}` (or `kaji inspect`)",
            server
        )),
        Some(ws) if ws < server && !pending.is_empty() => problems.push((
            format!(
                "The workspace targets Keycloak {} and the server runs {}: workspace files need migrating ({})",
                ws,
                server,
                pending.join(", ")
            ),
            format!(
                "Hint: run `kaji migrate --to {}` to update them the way Keycloak's own upgrade does, or pass --allow-version-mismatch to continue at your own risk",
                server
            ),
        )),
        Some(ws) if ws.same_release_line(&server) => {}
        Some(ws) if ws < server => warnings.push(format!(
            "The workspace targets Keycloak {} and the server runs {}: review the plan for settings that changed between these versions",
            ws, server
        )),
        Some(ws) => problems.push((
            format!(
                "The workspace targets Keycloak {} but the server runs the older {}",
                ws, server
            ),
            "Hint: downgrading a configuration is not supported; use a server running the workspace version, or pass --allow-version-mismatch to continue at your own risk".to_string(),
        )),
    }

    if problems.is_empty() {
        return Ok(warnings);
    }
    if allow_mismatch {
        warnings.extend(problems.into_iter().map(|(msg, _)| msg));
        return Ok(warnings);
    }
    let errors = problems
        .into_iter()
        .map(|(msg, hint)| anyhow::anyhow!(hint).context(msg))
        .collect();
    // `problems` is not empty, so this is an error.
    crate::error::MultiError::into_result_with_noun(errors, "version problems found")
        .map(|()| warnings)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> KeycloakVersion {
        s.parse().unwrap()
    }

    #[test]
    fn parses_versions_with_suffixes() {
        assert_eq!(v("26.8.2"), KeycloakVersion::new(26, 8, 2));
        assert_eq!(v("24.0.5.redhat-00001"), KeycloakVersion::new(24, 0, 5));
        assert_eq!(v("26.0.0-SNAPSHOT"), KeycloakVersion::new(26, 0, 0));
        assert_eq!(v("26.1"), KeycloakVersion::new(26, 1, 0));
        // A suffix ends the version: later numbers are not the patch level.
        assert_eq!(v("26.1-rc1.3"), KeycloakVersion::new(26, 1, 0));
        assert_eq!(v(" 25 "), KeycloakVersion::new(25, 0, 0));
        assert!("".parse::<KeycloakVersion>().is_err());
        assert!("nightly".parse::<KeycloakVersion>().is_err());
        assert!(v("26.8.10") > v("26.8.2"));
        assert_eq!(v("26.8.2").to_string(), "26.8.2");
    }

    #[test]
    fn capabilities_follow_versions() {
        let c24 = Capabilities::for_version(v("24.0.5"));
        assert!(!c24.basic_client_scope && !c24.organizations);
        let c25 = Capabilities::for_version(v("25.0.6"));
        assert!(c25.basic_client_scope && !c25.organizations);
        let c26 = Capabilities::for_version(v("26.0.0"));
        assert!(c26.organizations && c26.idp_hide_on_login_top_level);
    }

    #[tokio::test]
    async fn workspace_meta_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(WorkspaceMeta::read(dir.path()).await.unwrap(), None);
        let meta = WorkspaceMeta::for_version(Some(v("26.8.2")));
        meta.write(dir.path()).await.unwrap();
        let text = std::fs::read_to_string(dir.path().join(WORKSPACE_FILE)).unwrap();
        assert!(text.contains("keycloakVersion: 26.8.2"), "{text}");
        assert_eq!(WorkspaceMeta::read(dir.path()).await.unwrap(), Some(meta));

        // Hand-written files may use numbers.
        std::fs::write(
            dir.path().join(WORKSPACE_FILE),
            "format: 1\nkeycloakVersion: 26.8\n",
        )
        .unwrap();
        let meta = WorkspaceMeta::read(dir.path()).await.unwrap().unwrap();
        assert_eq!(meta.keycloak_version, Some(v("26.8.0")));

        std::fs::write(dir.path().join(WORKSPACE_FILE), "format: 99\n").unwrap();
        let err = WorkspaceMeta::read(dir.path()).await.unwrap_err();
        assert!(format!("{:#}", err).contains("only understands format 1"));

        std::fs::write(
            dir.path().join(WORKSPACE_FILE),
            "format: 1\nkeycloakVersion: [26, 8]\n",
        )
        .unwrap();
        let err = WorkspaceMeta::read(dir.path()).await.unwrap_err();
        let msg = format!("{:#}", err);
        assert!(msg.contains("Failed to parse"), "{msg}");
        assert!(msg.contains("expected a Keycloak version string"), "{msg}");
    }

    #[tokio::test]
    async fn unreadable_workspace_meta_is_reported() {
        // Only a missing file means "no metadata"; other read errors are reported.
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(WORKSPACE_FILE)).unwrap();
        let err = WorkspaceMeta::read(dir.path()).await.unwrap_err();
        let msg = format!("{:#}", err);
        assert!(msg.contains("Failed to read"), "{msg}");
        assert!(msg.contains(WORKSPACE_FILE), "{msg}");
    }

    #[test]
    fn compatibility_rules() {
        let check = |server: Option<&str>, ws: Option<&str>, allow: bool| {
            check_compatibility(server.map(v), ws.map(v), &[], allow)
        };
        // Same release line: nothing to say.
        assert!(
            check(Some("26.8.2"), Some("26.8.0"), false)
                .unwrap()
                .is_empty()
        );
        // Unknown server version: reported by the caller. Unknown workspace version: a warning.
        assert!(check(None, Some("26.8.0"), false).unwrap().is_empty());
        let w = check(Some("26.8.2"), None, false).unwrap();
        assert!(w[0].contains("kaji migrate --from"), "{w:?}");
        // Server newer with files to migrate: an error, unless allowed.
        let pending = ["basic-client-scope"];
        let err =
            check_compatibility(Some(v("26.8.2")), Some(v("24.0.5")), &pending, false).unwrap_err();
        let msg = crate::utils::ui::format_error(&err);
        assert!(msg.contains("need migrating (basic-client-scope)"), "{msg}");
        assert!(msg.contains("kaji migrate --to 26.8.2"), "{msg}");
        assert_eq!(
            check_compatibility(Some(v("26.8.2")), Some(v("26.8.0")), &pending, true)
                .unwrap()
                .len(),
            1
        );
        // Server newer than the workspace: a warning.
        let w = check(Some("26.8.2"), Some("25.0.6"), false).unwrap();
        assert!(w[0].contains("targets Keycloak 25.0.6"), "{w:?}");
        // Server older than the workspace: an error, unless allowed.
        let err = check(Some("25.0.6"), Some("26.8.2"), false).unwrap_err();
        let msg = crate::utils::ui::format_error(&err);
        assert!(msg.contains("server runs the older 25.0.6"), "{msg}");
        assert!(msg.contains("--allow-version-mismatch"), "{msg}");
        assert_eq!(
            check(Some("25.0.6"), Some("26.8.2"), true).unwrap().len(),
            1
        );
        // Unsupported server.
        let err = check(Some("23.0.7"), Some("23.0.7"), false).unwrap_err();
        assert!(format!("{:#}", err).contains("Keycloak 23.0.7 is not supported"));
        // Every problem is reported at once.
        let err = check(Some("23.0.7"), Some("26.8.2"), false).unwrap_err();
        let msg = crate::utils::ui::format_error(&err);
        assert!(msg.contains("2 version problems found"), "{msg}");
        assert!(msg.contains("23.0.7 is not supported"), "{msg}");
        assert!(msg.contains("server runs the older 23.0.7"), "{msg}");
        // Newer than verified: a warning.
        let w = check(Some("27.0.0"), Some("27.0.0"), false).unwrap();
        assert!(w[0].contains("newer than the latest version"), "{w:?}");
    }
}
