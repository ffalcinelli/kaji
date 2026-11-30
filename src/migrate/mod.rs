//! `kaji migrate`: rewrites workspace files written for one Keycloak version so they describe
//! the same configuration on a newer version, the way Keycloak's own migration changes an
//! upgraded server (see [`rules`]).
//!
//! Base files and profile overlays are migrated separately (an overlay keeps only its own
//! keys); conditions are evaluated on the merged resource. Only files a rule changes are
//! rewritten (keys sorted, comments are not preserved), then `kaji.workspace.yaml` records the
//! new version.

pub mod rules;

use crate::utils::ui::{ACTION, CHECK, Ui, WARN};
use crate::version::{KeycloakVersion, WORKSPACE_FILE, WorkspaceMeta};
use anyhow::{Context, Result};
use console::style;
use rules::{Rule, Target};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// A workspace file changed by migration rules.
#[derive(Debug, Clone)]
pub struct FileChange {
    /// Path of the file.
    pub path: PathBuf,
    /// IDs of the rules that changed it.
    pub rules: Vec<&'static str>,
    /// Content before migration.
    pub before: Value,
    /// Content after migration.
    pub after: Value,
}

/// Arguments of [`run`].
pub struct MigrateArgs<'a> {
    /// Workspace directory.
    pub workspace_dir: PathBuf,
    /// Realms to migrate (all realm directories if empty).
    pub realms: &'a [String],
    /// Version the files were written for (default: `kaji.workspace.yaml`).
    pub from: Option<KeycloakVersion>,
    /// Version to migrate to.
    pub to: KeycloakVersion,
    /// Only show the changes.
    pub dry_run: bool,
    /// Do not ask for confirmation.
    pub yes: bool,
    /// Prompts.
    pub ui: Arc<dyn Ui>,
}

/// A workspace file and, for a profile overlay, its base file.
struct WorkspaceFile {
    path: PathBuf,
    base: Option<PathBuf>,
}

/// Lists the YAML files of `dir` (base files and overlays), sorted. With `stem`, only the files
/// of that resource (`realm.yaml`, `realm.prod.yaml`, ...).
async fn workspace_files(dir: &Path, stem: Option<&str>) -> Result<Vec<WorkspaceFile>> {
    let mut files = Vec::new();
    for entry in crate::utils::read_dir_entries(dir)
        .await?
        .unwrap_or_default()
    {
        let path = entry.path();
        if !crate::utils::yaml::is_yaml_file(&path) || crate::utils::is_dir_entry(&entry).await? {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        let file_stem = name.split('.').next().unwrap_or_default().to_string();
        if stem.is_some_and(|s| s != file_stem) {
            continue;
        }
        let base = if crate::utils::yaml::is_overlay_file(&path, None) {
            let base_stem = name.rsplitn(3, '.').nth(2).unwrap_or_default().to_string();
            ["yaml", "yml"]
                .iter()
                .map(|ext| dir.join(format!("{}.{}", base_stem, ext)))
                .find(|p| p.is_file())
        } else {
            None
        };
        files.push(WorkspaceFile { path, base });
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(files)
}

async fn read_yaml(path: &Path) -> Result<Value> {
    let content = tokio::fs::read_to_string(path)
        .await
        .with_context(|| format!("Failed to read {}", path.display()))?;
    serde_yaml::from_str(&content).with_context(|| format!("Failed to parse {}", path.display()))
}

/// The files of a realm directory a rule target covers.
async fn target_files(realm_dir: &Path, target: Target) -> Result<Vec<WorkspaceFile>> {
    match target {
        Target::Realm => workspace_files(realm_dir, Some("realm")).await,
        Target::Dir(dir) => workspace_files(&realm_dir.join(dir), None).await,
        Target::ClientRoles(client_id) => {
            let dir = realm_dir
                .join("clients")
                .join(sanitize_filename::sanitize(client_id))
                .join("roles");
            workspace_files(&dir, None).await
        }
    }
}

/// Computes the changes migrating the workspace from `from` to `to` makes, without writing.
///
/// # Errors
/// Returns an error if a workspace file cannot be read or parsed.
pub async fn plan_changes(
    workspace: &Path,
    realms: &[String],
    from: KeycloakVersion,
    to: KeycloakVersion,
) -> Result<Vec<FileChange>> {
    let rules = rules::between(from, to);
    if rules.is_empty() {
        return Ok(Vec::new());
    }
    let realms = if realms.is_empty() {
        crate::utils::discover_realms(workspace).await?
    } else {
        realms.to_vec()
    };

    let mut changes: Vec<FileChange> = Vec::new();
    for realm in realms {
        let realm_dir = workspace.join(&realm);
        // Each file is read once and gets all the rules of its target, in version order.
        let mut targets: Vec<Target> = Vec::new();
        for rule in &rules {
            if !targets.contains(&rule.target) {
                targets.push(rule.target);
            }
        }
        for target in targets {
            let target_rules: Vec<&Rule> = rules
                .iter()
                .copied()
                .filter(|r| r.target == target)
                .collect();
            for file in target_files(&realm_dir, target).await? {
                let before = read_yaml(&file.path).await?;
                let context = match &file.base {
                    Some(base) => {
                        let mut merged = read_yaml(base).await?;
                        crate::utils::yaml::deep_merge(&mut merged, &before);
                        merged
                    }
                    None => before.clone(),
                };
                let mut after = before.clone();
                let applied: Vec<&'static str> = target_rules
                    .iter()
                    .filter(|rule| (rule.apply)(&mut after, &context))
                    .map(|rule| rule.id)
                    .collect();
                if !applied.is_empty() {
                    changes.push(FileChange {
                        path: file.path,
                        rules: applied,
                        before,
                        after,
                    });
                }
            }
        }
    }
    changes.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(changes)
}

/// Migrates the workspace files to `args.to` and records the version in `kaji.workspace.yaml`.
/// Returns the number of changed files.
///
/// # Errors
/// Returns an error if the source version is unknown, the target is older than the source, a
/// file cannot be read or written, or the user aborts.
pub async fn run(args: MigrateArgs<'_>) -> Result<usize> {
    let MigrateArgs {
        workspace_dir,
        realms,
        from,
        to,
        dry_run,
        yes,
        ui,
    } = args;

    let recorded = WorkspaceMeta::read(&workspace_dir)
        .await?
        .and_then(|m| m.keycloak_version);
    let from = from.or(recorded).with_context(|| {
        format!(
            "Hint: pass --from with the Keycloak version the files were exported from (e.g. --from 24.0.5); `kaji inspect` records it in {}",
            WORKSPACE_FILE
        )
    })
    .with_context(|| format!("The workspace does not record its Keycloak version in {}", WORKSPACE_FILE))?;
    if to < from {
        return Err(anyhow::anyhow!(
            "Hint: migrating to an older Keycloak version is not supported"
        ))
        .with_context(|| format!("Cannot migrate from Keycloak {} to the older {}", from, to));
    }

    let rules = rules::between(from, to);
    eprintln!(
        "{} {}",
        ACTION,
        style(format!(
            "Migrating workspace from Keycloak {} to {}",
            from, to
        ))
        .cyan()
        .bold()
    );
    for rule in &rules {
        eprintln!("  • {} ({}): {}", rule.id, rule.since, rule.description);
    }

    let changes = plan_changes(&workspace_dir, realms, from, to).await?;
    for change in &changes {
        let name = format!(
            "{} ({})",
            change
                .path
                .strip_prefix(&workspace_dir)
                .unwrap_or(&change.path)
                .display(),
            change.rules.join(", ")
        );
        crate::plan::print_diff(&name, Some(&change.before), &change.after, false, false, "")?;
    }

    if dry_run {
        eprintln!(
            "{} {}",
            CHECK,
            style(format!(
                "Dry run: {} file(s) would change; nothing was written",
                changes.len()
            ))
            .green()
        );
        return Ok(changes.len());
    }

    if !yes {
        let prompt = if changes.is_empty() {
            format!(
                "No file changes. Record Keycloak {} in {}?",
                to, WORKSPACE_FILE
            )
        } else {
            format!(
                "Rewrite {} file(s) and record Keycloak {} in {}? (comments in rewritten files are not kept)",
                changes.len(),
                to,
                WORKSPACE_FILE
            )
        };
        if !ui.confirm(&prompt, false)? {
            eprintln!(
                "{} {}",
                WARN,
                style("Aborted: nothing was written").yellow()
            );
            return Ok(0);
        }
    }

    for change in &changes {
        let yaml = crate::utils::to_sorted_yaml(&change.after)
            .with_context(|| format!("Failed to serialize {}", change.path.display()))?;
        crate::utils::write_secure(&change.path, &yaml)
            .await
            .with_context(|| format!("Failed to write {}", change.path.display()))?;
    }
    WorkspaceMeta::for_version(Some(to))
        .write(&workspace_dir)
        .await?;
    eprintln!(
        "{} {}",
        CHECK,
        style(format!(
            "Migrated {} file(s); the workspace now targets Keycloak {}",
            changes.len(),
            to
        ))
        .green()
    );
    Ok(changes.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::ui::MockUi;
    use serde_json::json;
    use std::fs;

    fn write(path: &Path, content: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    fn workspace() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let realm = dir.path().join("demo");
        write(
            &realm.join("realm.yaml"),
            "realm: demo\nidentityProviders: []\n",
        );
        write(
            &realm.join("clients/app.yaml"),
            "clientId: app\ndefaultClientScopes:\n- email\n- profile\n",
        );
        // An overlay that redefines the scopes for prod.
        write(
            &realm.join("clients/app.prod.yaml"),
            "defaultClientScopes:\n- profile\n",
        );
        write(
            &realm.join("clients/broker.yaml"),
            "clientId: broker\nbearerOnly: true\ndefaultClientScopes:\n- email\n",
        );
        write(
            &realm.join("identity-providers/corp.yaml"),
            "alias: corp\nconfig:\n  hideOnLoginPage: 'true'\n",
        );
        dir
    }

    fn v(s: &str) -> KeycloakVersion {
        s.parse().unwrap()
    }

    #[tokio::test]
    async fn plans_changes_for_base_files_and_overlays() {
        let dir = workspace();
        let changes = plan_changes(dir.path(), &[], v("24.0.5"), v("25.0.6"))
            .await
            .unwrap();
        let files: Vec<_> = changes
            .iter()
            .map(|c| c.path.strip_prefix(dir.path()).unwrap().to_path_buf())
            .collect();
        assert_eq!(
            files,
            vec![
                PathBuf::from("demo/clients/app.prod.yaml"),
                PathBuf::from("demo/clients/app.yaml")
            ]
        );
        // The overlay keeps only its own keys.
        assert_eq!(
            changes[0].after,
            json!({"defaultClientScopes": ["basic", "profile"]})
        );
        assert_eq!(changes[1].rules, vec!["basic-client-scope"]);
    }

    #[tokio::test]
    async fn migrates_and_records_the_version() {
        let dir = workspace();
        let changed = run(MigrateArgs {
            workspace_dir: dir.path().to_path_buf(),
            realms: &[],
            from: Some(v("24.0.5")),
            to: v("26.8.2"),
            dry_run: false,
            yes: true,
            ui: Arc::new(MockUi::new()),
        })
        .await
        .unwrap();
        assert_eq!(changed, 4); // app, app.prod, corp, realm.yaml
        let idp = fs::read_to_string(dir.path().join("demo/identity-providers/corp.yaml")).unwrap();
        assert!(
            idp.contains("hideOnLogin: true") && !idp.contains("hideOnLoginPage"),
            "{idp}"
        );
        let realm = fs::read_to_string(dir.path().join("demo/realm.yaml")).unwrap();
        assert!(!realm.contains("identityProviders"), "{realm}");
        let broker = fs::read_to_string(dir.path().join("demo/clients/broker.yaml")).unwrap();
        assert!(!broker.contains("basic"), "{broker}");
        let meta = WorkspaceMeta::read(dir.path()).await.unwrap().unwrap();
        assert_eq!(meta.keycloak_version, Some(v("26.8.2")));

        // Migrating again changes nothing.
        let again = plan_changes(dir.path(), &[], v("24.0.5"), v("26.8.2"))
            .await
            .unwrap();
        assert!(again.is_empty(), "{again:?}");
    }

    #[tokio::test]
    async fn dry_run_and_abort_write_nothing() {
        let dir = workspace();
        let before = fs::read_to_string(dir.path().join("demo/clients/app.yaml")).unwrap();
        let args = |dry_run: bool, ui: MockUi| MigrateArgs {
            workspace_dir: dir.path().to_path_buf(),
            realms: &[],
            from: Some(v("24.0.5")),
            to: v("26.8.2"),
            dry_run,
            yes: false,
            ui: Arc::new(ui),
        };
        assert_eq!(run(args(true, MockUi::new())).await.unwrap(), 4);
        let declined = MockUi::new();
        declined.confirms.lock().unwrap().push(false);
        assert_eq!(run(args(false, declined)).await.unwrap(), 0);
        let after = fs::read_to_string(dir.path().join("demo/clients/app.yaml")).unwrap();
        assert_eq!(before, after);
        assert!(WorkspaceMeta::read(dir.path()).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn records_the_version_when_no_file_changes() {
        // A patch upgrade without rules: the user confirms recording the new version.
        let dir = workspace();
        let ui = MockUi::new();
        ui.confirms.lock().unwrap().push(true);
        let changed = run(MigrateArgs {
            workspace_dir: dir.path().to_path_buf(),
            realms: &[],
            from: Some(v("26.8.0")),
            to: v("26.8.1"),
            dry_run: false,
            yes: false,
            ui: Arc::new(ui),
        })
        .await
        .unwrap();
        assert_eq!(changed, 0);
        let meta = WorkspaceMeta::read(dir.path()).await.unwrap().unwrap();
        assert_eq!(meta.keycloak_version, Some(v("26.8.1")));
    }

    #[tokio::test]
    async fn empty_overlays_are_left_alone() {
        let dir = workspace();
        write(&dir.path().join("demo/realm.prod.yaml"), "");
        write(&dir.path().join("demo/clients/broker.prod.yaml"), "");
        let changes = plan_changes(dir.path(), &[], v("24.0.5"), v("26.8.2"))
            .await
            .unwrap();
        let files: Vec<_> = changes.iter().map(|c| c.path.clone()).collect();
        assert!(
            files.contains(&dir.path().join("demo/realm.yaml")),
            "{files:?}"
        );
        assert!(
            !files.contains(&dir.path().join("demo/realm.prod.yaml"))
                && !files.contains(&dir.path().join("demo/clients/broker.prod.yaml")),
            "{files:?}"
        );
    }

    #[tokio::test]
    async fn requires_a_known_older_source_version() {
        let dir = workspace();
        let args = |from: Option<&str>, to: &str| MigrateArgs {
            workspace_dir: dir.path().to_path_buf(),
            realms: &[],
            from: from.map(v),
            to: v(to),
            dry_run: true,
            yes: true,
            ui: Arc::new(MockUi::new()),
        };
        let err = run(args(None, "26.8.2")).await.unwrap_err();
        let msg = crate::utils::ui::format_error(&err);
        assert!(
            msg.contains("does not record its Keycloak version"),
            "{msg}"
        );
        assert!(msg.contains("--from"), "{msg}");
        let err = run(args(Some("26.8.2"), "25.0.0")).await.unwrap_err();
        assert!(format!("{:#}", err).contains("to the older 25.0.0"));
    }
}
