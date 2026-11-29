use crate::client::KeycloakClient;
use crate::models::{
    AuthenticationFlowRepresentation, AuthenticatorConfigRepresentation, ClientRepresentation,
    ClientScopeRepresentation, ComponentRepresentation, GroupRepresentation,
    IdentityProviderRepresentation, KeycloakResource, RequiredActionProviderRepresentation,
    ResourceMeta, RoleRepresentation, UserRepresentation,
};
use crate::utils::to_export_yaml;
use crate::utils::ui::{CHECK, SEARCH, SUCCESS, Ui, WARN};
use anyhow::{Context, Result};
use console::style;
use sanitize_filename::sanitize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::fs;
use tokio::sync::Mutex;

/// Exports/inspects remote Keycloak server configuration into local workspace files.
///
/// # Errors
/// Returns an error if Keycloak server query or file writing fails.
pub async fn run_with_ui(
    client: &KeycloakClient,
    workspace_dir: PathBuf,
    realms_to_inspect: &[String],
    yes: bool,
    ui: Arc<dyn Ui>,
) -> Result<()> {
    run_with_ui_and_secrets(client, workspace_dir, realms_to_inspect, yes, ui, None).await
}

/// Exports/inspects remote Keycloak server configuration into local workspace files,
/// writing secrets to the specified secrets file.
///
/// # Errors
/// Returns an error if Keycloak server query or file writing fails.
pub async fn run_with_ui_and_secrets(
    client: &KeycloakClient,
    workspace_dir: PathBuf,
    realms_to_inspect: &[String],
    yes: bool,
    ui: Arc<dyn Ui>,
    secrets_file: Option<&str>,
) -> Result<()> {
    fs::create_dir_all(&workspace_dir).await.with_context(|| {
        format!(
            "Failed to create the workspace directory {}",
            workspace_dir.display()
        )
    })?;

    let realms: Vec<String> = if realms_to_inspect.is_empty() {
        let all_realms = client
            .get_realms()
            .await
            .context("Failed to list the realms of the server")?;
        all_realms
            .into_iter()
            .map(|r| r.realm)
            .filter(|name| match crate::utils::validate_realm_name(name) {
                Ok(()) => true,
                Err(e) => {
                    eprintln!(
                        "{} {}",
                        WARN,
                        style(format!("Skipping realm: {}", e)).yellow()
                    );
                    false
                }
            })
            .collect()
    } else {
        for name in realms_to_inspect {
            crate::utils::validate_realm_name(name)?;
        }
        realms_to_inspect.to_vec()
    };

    let all_secrets = Arc::new(Mutex::new(BTreeMap::new()));
    let prompt_mutex = Arc::new(Mutex::new(()));

    let mut set = tokio::task::JoinSet::new();

    for realm_name in realms {
        let mut realm_client = client.clone();
        realm_client.set_target_realm(realm_name.clone());
        let realm_dir = workspace_dir.join(&realm_name);
        let all_secrets = Arc::clone(&all_secrets);
        let prompt_mutex = Arc::clone(&prompt_mutex);
        let realm_name_owned = realm_name.clone();
        let ui = Arc::clone(&ui);

        set.spawn(async move {
            {
                let _lock = prompt_mutex.lock().await;
                eprintln!(
                    "\n{} {}",
                    SEARCH,
                    style(format!("Inspecting realm: {}", realm_name_owned))
                        .cyan()
                        .bold()
                );
            }
            inspect_realm(
                &realm_client,
                &realm_name_owned,
                realm_dir,
                all_secrets,
                yes,
                prompt_mutex,
                ui,
            )
            .await
            .with_context(|| format!("Failed to inspect realm '{}'", realm_name_owned))
        });
    }

    // Exported files reference the secrets found so far: save them even if a realm failed.
    let inspected = crate::utils::join_all_tasks(set, "realms").await;

    let secrets_lock = all_secrets.lock().await;
    if !secrets_lock.is_empty() {
        let secrets_filename = secrets_file.unwrap_or(".secrets");
        let env_path = workspace_dir.join(secrets_filename);
        let existing_env = match fs::read_to_string(&env_path).await {
            Ok(c) => c,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("Failed to read secrets file {}", env_path.display())
                });
            }
        };
        let new_content =
            crate::utils::secrets::merge_secrets_content(&existing_env, &secrets_lock);
        write_if_changed_with_mutex(
            &env_path,
            &new_content,
            yes,
            Arc::clone(&prompt_mutex),
            Arc::clone(&ui),
        )
        .await?;
        eprintln!(
            "{} {}",
            CHECK,
            style(format!("Exported secrets to {}", secrets_filename)).green()
        );
    }

    inspected?;
    record_workspace_version(client, &workspace_dir).await
}

/// Records the server's Keycloak version in the workspace metadata file, since the exported
/// files now match it. Detection failures are warnings: the export itself succeeded.
async fn record_workspace_version(client: &KeycloakClient, workspace_dir: &Path) -> Result<()> {
    use crate::version::{WORKSPACE_FILE, WorkspaceMeta};
    let version = match client.server_version().await {
        Ok(version) => version,
        Err(e) => {
            eprintln!(
                "{} {}",
                WARN,
                style(format!(
                    "{} was not updated: could not detect the Keycloak server version: {:#}",
                    WORKSPACE_FILE, e
                ))
                .yellow()
            );
            return Ok(());
        }
    };
    let previous = WorkspaceMeta::read(workspace_dir)
        .await?
        .and_then(|m| m.keycloak_version);
    if previous == Some(version) {
        return Ok(());
    }
    WorkspaceMeta::for_version(Some(version))
        .write(workspace_dir)
        .await?;
    let message = match previous {
        Some(previous) => format!(
            "The workspace now targets Keycloak {} (was {}) in {}",
            version, previous, WORKSPACE_FILE
        ),
        None => format!("Recorded Keycloak {} in {}", version, WORKSPACE_FILE),
    };
    eprintln!("{} {}", CHECK, style(message).green());
    Ok(())
}

/// Exports/inspects remote Keycloak server configuration into local workspace files.
///
/// # Errors
/// Returns an error if Keycloak server query or file writing fails.
pub async fn run(
    client: &KeycloakClient,
    workspace_dir: PathBuf,
    realms_to_inspect: &[String],
    yes: bool,
) -> Result<()> {
    run_with_ui(
        client,
        workspace_dir,
        realms_to_inspect,
        yes,
        Arc::new(crate::utils::ui::DialoguerUi::default()),
    )
    .await
}

async fn write_if_changed_with_mutex(
    path: &Path,
    content: &str,
    yes: bool,
    prompt_mutex: Arc<Mutex<()>>,
    ui: Arc<dyn Ui>,
) -> Result<()> {
    if let Ok(existing) = fs::read_to_string(path).await {
        if existing == content {
            return Ok(());
        }

        if !yes {
            let _lock = prompt_mutex.lock().await;
            if !ui.confirm(
                &format!(
                    "File {:?} already exists with different content. Overwrite?",
                    path
                ),
                false,
            )? {
                eprintln!(
                    "{} {}",
                    WARN,
                    style(format!("Skipping {:?}", path)).yellow()
                );
                return Ok(());
            }
        }
    }

    crate::utils::write_secure(path, content).await?;

    Ok(())
}

async fn inspect_resources<T>(
    client: &KeycloakClient,
    realm_name: &str,
    target_dir: Arc<PathBuf>,
    all_secrets: Arc<Mutex<BTreeMap<String, String>>>,
    yes: bool,
    prompt_mutex: Arc<Mutex<()>>,
    ui: Arc<dyn Ui>,
) -> Result<()>
where
    T: KeycloakResource
        + ResourceMeta
        + crate::client::KeycloakResourceMapping
        + serde::Serialize
        + for<'de> serde::Deserialize<'de>
        + Send
        + Sync
        + 'static,
{
    let resources = client
        .get_resources::<T>()
        .await
        .with_context(|| format!("Failed to fetch {}", T::LABEL))?;

    fs::create_dir_all(&*target_dir)
        .await
        .with_context(|| format!("Failed to create directory {}", target_dir.display()))?;

    let mut set = tokio::task::JoinSet::new();
    for res in resources {
        let target_dir = Arc::clone(&target_dir);
        let all_secrets = Arc::clone(&all_secrets);
        let realm_name = realm_name.to_string();
        let prompt_mutex = Arc::clone(&prompt_mutex);
        let ui = Arc::clone(&ui);
        let client = client.clone();
        set.spawn(async move {
            let mut res = res;
            res.load_relations(&client, None).await.with_context(|| {
                format!(
                    "Failed to load relationships of {} {}",
                    T::LABEL,
                    res.get_name()
                )
            })?;
            let filename = format!("{}.yaml", sanitize(res.get_filename()));
            // Server IDs are environment specific. Components keep theirs: child components
            // (e.g. LDAP mappers) reference their parent by ID in `parentId`.
            if T::API_PATH != crate::models::ComponentRepresentation::API_PATH {
                res.clear_metadata();
            }
            let path = target_dir.join(filename);
            let mut local_secrets = BTreeMap::new();
            let prefix = format!("realm_{}_{}", realm_name, T::SECRET_PREFIX);
            let yaml = to_export_yaml(&res, &prefix, &mut local_secrets).context(format!(
                "Failed to serialize {} {}",
                T::LABEL,
                res.get_name()
            ))?;
            all_secrets.lock().await.extend(local_secrets);
            write_if_changed_with_mutex(&path, &yaml, yes, prompt_mutex, ui).await
        });
    }
    crate::utils::join_all_tasks(set, T::LABEL).await?;
    {
        let _lock = prompt_mutex.lock().await;
        eprintln!(
            "  {} {}",
            SUCCESS,
            style(format!(
                "Exported {} to {}/",
                T::LABEL,
                target_dir
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or_default()
            ))
            .green()
        );
    }

    Ok(())
}

async fn inspect_realm(
    client: &KeycloakClient,
    realm_name: &str,
    workspace_dir: PathBuf,
    all_secrets: Arc<Mutex<BTreeMap<String, String>>>,
    yes: bool,
    prompt_mutex: Arc<Mutex<()>>,
    ui: Arc<dyn Ui>,
) -> Result<()> {
    fs::create_dir_all(&workspace_dir)
        .await
        .with_context(|| format!("Failed to create directory {}", workspace_dir.display()))?;

    let mut set = tokio::task::JoinSet::new();
    let workspace_dir = Arc::new(workspace_dir);

    // Fetch realm configuration in parallel
    {
        let client = client.clone();
        let realm_name = realm_name.to_string();
        let workspace_dir = Arc::clone(&workspace_dir);
        let all_secrets = Arc::clone(&all_secrets);
        let prompt_mutex = Arc::clone(&prompt_mutex);
        let ui_realm = Arc::clone(&ui);
        set.spawn(async move {
            let mut realm = client
                .get_realm()
                .await
                .context("Failed to fetch the realm settings")?;
            realm.clear_metadata();
            // Exported to identity-providers/ instead (Keycloak 24-25 return them here too).
            for key in crate::models::REALM_KEYS_MANAGED_ELSEWHERE {
                realm.extra.remove(*key);
            }
            let mut local_secrets = BTreeMap::new();
            let realm_prefix = format!("realm_{}", realm_name);
            let realm_yaml = to_export_yaml(&realm, &realm_prefix, &mut local_secrets)
                .context("Failed to serialize the realm settings")?;
            all_secrets.lock().await.extend(local_secrets);

            let realm_path = workspace_dir.join("realm.yaml");
            write_if_changed_with_mutex(
                &realm_path,
                &realm_yaml,
                yes,
                Arc::clone(&prompt_mutex),
                ui_realm,
            )
            .await?;
            {
                let _lock = prompt_mutex.lock().await;
                eprintln!(
                    "  {} {}",
                    SUCCESS,
                    style("Exported realm configuration to realm.yaml").green()
                );
            }
            Ok::<(), anyhow::Error>(())
        });
    }

    // Fetch resources in parallel
    let ctx = InspectContext {
        client,
        realm_name,
        workspace_dir: &workspace_dir,
        all_secrets: &all_secrets,
        yes,
        prompt_mutex: &prompt_mutex,
        ui: &ui,
    };

    spawn_inspect::<ClientRepresentation>(&mut set, &ctx);
    spawn_inspect::<RoleRepresentation>(&mut set, &ctx);
    spawn_inspect::<ClientScopeRepresentation>(&mut set, &ctx);
    spawn_inspect::<IdentityProviderRepresentation>(&mut set, &ctx);
    spawn_inspect::<GroupRepresentation>(&mut set, &ctx);
    spawn_inspect::<UserRepresentation>(&mut set, &ctx);
    spawn_inspect::<AuthenticationFlowRepresentation>(&mut set, &ctx);
    spawn_inspect::<RequiredActionProviderRepresentation>(&mut set, &ctx);
    spawn_inspect::<ComponentRepresentation>(&mut set, &ctx);
    spawn_inspect::<AuthenticatorConfigRepresentation>(&mut set, &ctx);

    {
        let client = client.clone();
        let realm_name = realm_name.to_string();
        let workspace_dir = Arc::clone(&workspace_dir);
        let all_secrets = Arc::clone(&all_secrets);
        let prompt_mutex = Arc::clone(&prompt_mutex);
        let ui = Arc::clone(&ui);
        set.spawn(async move {
            inspect_client_roles(
                &client,
                &realm_name,
                &workspace_dir,
                all_secrets,
                yes,
                prompt_mutex,
                ui,
            )
            .await
        });
    }

    crate::utils::join_all_tasks(set, &format!("realm '{}'", realm_name)).await?;

    Ok(())
}

/// Exports client roles to `clients/<clientId>/roles/<role>.yaml`.
async fn inspect_client_roles(
    client: &KeycloakClient,
    realm_name: &str,
    workspace_dir: &Path,
    all_secrets: Arc<Mutex<BTreeMap<String, String>>>,
    yes: bool,
    prompt_mutex: Arc<Mutex<()>>,
    ui: Arc<dyn Ui>,
) -> Result<()> {
    use crate::client::KeycloakResourceMapping;
    let mut exported = 0usize;
    let clients = client
        .get_clients()
        .await
        .context("Failed to list clients (to export their roles)")?;
    for remote_client in clients {
        let (Some(internal_id), Some(client_id)) = (remote_client.id, remote_client.client_id)
        else {
            continue;
        };
        let roles = match client.get_client_roles(&internal_id).await {
            Ok(roles) => roles,
            // The client was deleted while inspecting (e.g. a realm removed concurrently).
            Err(e) if crate::client::is_not_found(&e) => continue,
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("Failed to fetch the roles of client '{}'", client_id)
                });
            }
        };
        if roles.is_empty() {
            continue;
        }
        let dir = workspace_dir
            .join(ClientRepresentation::DIR_NAME)
            .join(sanitize(&client_id))
            .join("roles");
        fs::create_dir_all(&dir)
            .await
            .with_context(|| format!("Failed to create directory {}", dir.display()))?;
        for mut role in roles {
            let label = format!("role '{}' of client '{}'", role.name, client_id);
            role.load_relations(client, None)
                .await
                .with_context(|| format!("Failed to load the relationships of {}", label))?;
            role.clear_metadata();
            let mut local_secrets = BTreeMap::new();
            let prefix = format!("realm_{}_client_{}_role", realm_name, client_id);
            let yaml = to_export_yaml(&role, &prefix, &mut local_secrets)
                .with_context(|| format!("Failed to serialize {}", label))?;
            all_secrets.lock().await.extend(local_secrets);
            let path = dir.join(format!("{}.yaml", sanitize(&role.name)));
            write_if_changed_with_mutex(
                &path,
                &yaml,
                yes,
                Arc::clone(&prompt_mutex),
                Arc::clone(&ui),
            )
            .await?;
            exported += 1;
        }
    }
    if exported > 0 {
        let _lock = prompt_mutex.lock().await;
        eprintln!(
            "  {} {}",
            SUCCESS,
            style(format!(
                "Exported {} client roles to clients/*/roles/",
                exported
            ))
            .green()
        );
    }
    Ok(())
}

struct InspectContext<'a> {
    client: &'a KeycloakClient,
    realm_name: &'a str,
    workspace_dir: &'a Arc<PathBuf>,
    all_secrets: &'a Arc<Mutex<BTreeMap<String, String>>>,
    yes: bool,
    prompt_mutex: &'a Arc<Mutex<()>>,
    ui: &'a Arc<dyn Ui>,
}

fn spawn_inspect<T>(set: &mut tokio::task::JoinSet<Result<()>>, ctx: &InspectContext<'_>)
where
    T: KeycloakResource
        + ResourceMeta
        + crate::client::KeycloakResourceMapping
        + serde::Serialize
        + for<'de> serde::Deserialize<'de>
        + Send
        + Sync
        + 'static,
{
    let client = ctx.client.clone();
    let realm_name = ctx.realm_name.to_string();
    let target_dir = Arc::new(ctx.workspace_dir.join(T::DIR_NAME));
    let all_secrets = Arc::clone(ctx.all_secrets);
    let prompt_mutex = Arc::clone(ctx.prompt_mutex);
    let ui = Arc::clone(ctx.ui);
    let yes = ctx.yes;

    set.spawn(async move {
        inspect_resources::<T>(
            &client,
            &realm_name,
            target_dir,
            all_secrets,
            yes,
            prompt_mutex,
            ui,
        )
        .await
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[tokio::test]
    async fn test_write_if_changed_with_mutex() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("insecure.txt");
        let prompt_mutex = Arc::new(Mutex::new(()));
        let mock_ui = Arc::new(crate::utils::ui::MockUi::new());

        // Write new file
        write_if_changed_with_mutex(
            &file_path,
            "test content",
            true,
            Arc::clone(&prompt_mutex),
            Arc::clone(&mock_ui) as Arc<dyn Ui>,
        )
        .await
        .unwrap();
        let content = fs::read_to_string(&file_path).await.unwrap();
        assert_eq!(content, "test content");

        // Overwrite file with yes=true
        write_if_changed_with_mutex(
            &file_path,
            "new content",
            true,
            Arc::clone(&prompt_mutex),
            Arc::clone(&mock_ui) as Arc<dyn Ui>,
        )
        .await
        .unwrap();
        let content = fs::read_to_string(&file_path).await.unwrap();
        assert_eq!(content, "new content");

        // Overwrite file with yes=false and user rejects prompt
        mock_ui.confirms.lock().unwrap().push(false);
        write_if_changed_with_mutex(
            &file_path,
            "rejected content",
            false,
            Arc::clone(&prompt_mutex),
            Arc::clone(&mock_ui) as Arc<dyn Ui>,
        )
        .await
        .unwrap();
        let content_after_rejection = fs::read_to_string(&file_path).await.unwrap();
        assert_eq!(content_after_rejection, "new content");

        // Overwrite file with yes=false and user accepts prompt
        mock_ui.confirms.lock().unwrap().push(true);
        write_if_changed_with_mutex(
            &file_path,
            "accepted content",
            false,
            Arc::clone(&prompt_mutex),
            Arc::clone(&mock_ui) as Arc<dyn Ui>,
        )
        .await
        .unwrap();
        let content_after_acceptance = fs::read_to_string(&file_path).await.unwrap();
        assert_eq!(content_after_acceptance, "accepted content");
    }
}
