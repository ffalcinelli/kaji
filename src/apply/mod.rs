#![allow(missing_docs)]
//! Apply module for applying local configuration changes to Keycloak.

pub mod authenticator_config;
pub mod client_roles;
pub mod components;
pub mod flow_executions;
pub mod generic;
pub mod realm;
pub mod relations;

#[cfg(test)]
pub mod test_utils;

#[macro_export]
macro_rules! handle_upsert {
    (
        client: $client:expr,
        realm: $realm_name:expr,
        rep: $rep:expr,
        id_opt: $id_expr:expr,
        id_field: $id_field:ident,
        resource_name: $resource_name:expr,
        update_call: |$update_id:ident, $update_rep:ident| $update_expr:expr,
        create_call: |$create_rep:ident| $create_expr:expr
    ) => {
        if let Some(id) = $id_expr {
            $rep.$id_field = Some(id.clone());

            let $update_id = id;
            let _ = &$update_id;
            let $update_rep = &$rep;
            $update_expr.await.with_context(|| {
                format!("Failed to update {} '{}'", $resource_name, $rep.get_name())
            })?;
            eprintln!(
                "  {} {}",
                $crate::utils::ui::SUCCESS_UPDATE,
                console::style(format!("Updated {} {}", $resource_name, $rep.get_name())).cyan()
            );
        } else {
            $rep.$id_field = None;
            let $create_rep = &$rep;
            $create_expr.await.with_context(|| {
                format!("Failed to create {} '{}'", $resource_name, $rep.get_name())
            })?;
            eprintln!(
                "  {} {}",
                $crate::utils::ui::SUCCESS_CREATE,
                console::style(format!("Created {} {}", $resource_name, $rep.get_name())).green()
            );
        }
    };
}

use crate::client::KeycloakClient;
use crate::models::{
    AuthenticationFlowRepresentation, ClientRepresentation, ClientScopeRepresentation,
    GroupRepresentation, IdentityProviderRepresentation, RequiredActionProviderRepresentation,
    RoleRepresentation, UserRepresentation,
};
use crate::utils::secrets::SecretResolver;
pub use crate::utils::ui::{ACTION, ERROR, SUCCESS_CREATE, SUCCESS_UPDATE, Ui, WARN};
use anyhow::{Context, Result};
use console::style;
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::fs as async_fs;
use tokio::task::JoinSet;

/// Reconciles local configuration files in the workspace directory with the remote Keycloak server.
///
/// # Errors
/// Returns an error if the workspace does not exist, network communication fails,
/// or authentication details are invalid.
pub struct ApplyArgs<'a> {
    pub client: &'a KeycloakClient,
    pub workspace_dir: PathBuf,
    pub realms_to_apply: &'a [String],
    pub yes: bool,
    pub review: bool,
    pub prune: bool,
    pub ui: Arc<dyn Ui>,
    pub resolver: Arc<dyn SecretResolver>,
    pub profile: Option<String>,
}

/// Reconciles local configuration files in the workspace directory with the remote Keycloak server,
/// optionally pruning orphaned remote resources.
pub async fn run(args: ApplyArgs<'_>) -> Result<()> {
    let ApplyArgs {
        client,
        workspace_dir,
        realms_to_apply,
        yes,
        review,
        prune,
        ui,
        resolver,
        profile,
    } = args;
    if !async_fs::try_exists(&workspace_dir).await? {
        return Err(anyhow::anyhow!(
            "Hint: Create the workspace directory first or use `kaji init`."
        ))
        .with_context(|| format!("Input directory {:?} does not exist", workspace_dir));
    }

    let secrets_file = if let Some(p) = &profile {
        match crate::load_profile(&workspace_dir, p).await {
            Ok(profile_obj) => profile_obj
                .secrets_file
                .clone()
                .unwrap_or_else(|| ".secrets".to_string()),
            Err(e) => {
                eprintln!(
                    "{} {}",
                    WARN,
                    style(format!(
                        "Could not load profile '{}', writing new secrets to .secrets: {:#}",
                        p, e
                    ))
                    .yellow()
                );
                ".secrets".to_string()
            }
        }
    } else {
        ".secrets".to_string()
    };
    let secrets_path = Arc::new(workspace_dir.join(secrets_file));

    // Check for .kajiplan
    let plan = crate::plan::plan_file::PlanFile::read(&workspace_dir).await?;
    let plan_path = workspace_dir.join(crate::plan::plan_file::PLAN_FILE_NAME);
    let planned_files = match plan {
        Some(plan) if !plan.files.is_empty() => {
            Arc::new(Some(plan.verify(&workspace_dir, profile.as_deref()).await?))
        }
        _ => {
            if !yes {
                let proceed = ui.confirm(
                    "No planned changes found. Send everything to Keycloak anyway?",
                    false,
                )?;
                if !proceed {
                    eprintln!("{} {}", ERROR, style("Aborted.").red());
                    return Ok(());
                }
            }
            Arc::new(None)
        }
    };

    let realms = if realms_to_apply.is_empty() {
        crate::utils::discover_realms(&workspace_dir).await?
    } else {
        realms_to_apply.to_vec()
    };

    if realms.is_empty() {
        eprintln!(
            "{} {}",
            WARN,
            style(format!("No realms found to apply in {:?}", workspace_dir)).yellow()
        );
        return Ok(());
    }

    let prompt_mutex = Arc::new(tokio::sync::Mutex::new(()));
    let mut set = tokio::task::JoinSet::new();

    for realm_name in realms {
        let mut realm_client = client.clone();
        realm_client.set_target_realm(realm_name.clone());
        let realm_dir = workspace_dir.join(&realm_name);
        let resolver = Arc::clone(&resolver);
        let planned_files = Arc::clone(&planned_files);
        let profile = profile.clone();
        let ui = Arc::clone(&ui);
        let secrets_path = Arc::clone(&secrets_path);
        let prompt_mutex = Arc::clone(&prompt_mutex);

        set.spawn(async move {
            eprintln!(
                "\n{} {}",
                ACTION,
                style(format!("Applying realm: {}", realm_name))
                    .cyan()
                    .bold()
            );

            apply_single_realm(ApplyContext {
                client: realm_client,
                workspace_dir: realm_dir,
                secrets_path,
                resolver,
                planned_files,
                realm_name: Arc::from(realm_name.as_str()),
                profile,
                review,
                ui,
                yes,
                prune,
                prompt_mutex,
            })
            .await
            .with_context(|| format!("Failed to apply realm '{}'", realm_name))
        });
    }

    crate::utils::join_all_tasks(set, "realms").await?;

    // Success - remove plan
    match async_fs::remove_file(&plan_path).await {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("Failed to remove {:?}", plan_path)),
    }

    Ok(())
}

/// Everything a reconciliation step needs. Cheap to clone (the client and the shared state are
/// reference counted), so each concurrently spawned step gets its own copy.
#[derive(Clone)]
pub struct ApplyContext {
    pub client: KeycloakClient,
    pub workspace_dir: PathBuf,
    pub secrets_path: Arc<PathBuf>,
    pub resolver: Arc<dyn SecretResolver>,
    pub planned_files: Arc<Option<HashSet<PathBuf>>>,
    pub realm_name: Arc<str>,
    pub profile: Option<String>,
    pub review: bool,
    pub ui: Arc<dyn Ui>,
    pub yes: bool,
    pub prune: bool,
    pub prompt_mutex: Arc<tokio::sync::Mutex<()>>,
}

/// Spawns the generic reconciliation of resource type `T` into a stage's task set.
fn spawn_stage<T>(set: &mut JoinSet<Result<()>>, ctx: &ApplyContext)
where
    T: crate::models::KeycloakResource
        + crate::models::ResourceMeta
        + crate::client::KeycloakResourceMapping
        + serde::Serialize
        + for<'de> serde::Deserialize<'de>
        + Send
        + Sync
        + Clone
        + 'static,
{
    set.spawn(generic::apply_resources::<T>(ctx.clone()));
}

async fn apply_single_realm(ctx: ApplyContext) -> Result<()> {
    // Stage 0: Realm (flow bindings to flows that do not exist yet are deferred to the last stage)
    let pending_realm = realm::apply_realm(ctx.clone())
        .await
        .context("Stage 0: realm settings")?;

    // Stage 1: Roles, Client Scopes, Required Actions (no dependencies besides the realm)
    let mut set = JoinSet::new();
    spawn_stage::<RoleRepresentation>(&mut set, &ctx);
    spawn_stage::<ClientScopeRepresentation>(&mut set, &ctx);
    spawn_stage::<RequiredActionProviderRepresentation>(&mut set, &ctx);
    crate::utils::join_all_tasks(set, "stage 1")
        .await
        .context("Stage 1: roles, client scopes and required actions")?;

    // Stage 2: Authentication Flows
    let mut set = JoinSet::new();
    spawn_stage::<AuthenticationFlowRepresentation>(&mut set, &ctx);
    crate::utils::join_all_tasks(set, "stage 2")
        .await
        .context("Stage 2: authentication flows")?;

    // Stage 3: Identity Providers (reference flows), Clients (reference client scopes and flows)
    let mut set = JoinSet::new();
    spawn_stage::<IdentityProviderRepresentation>(&mut set, &ctx);
    spawn_stage::<ClientRepresentation>(&mut set, &ctx);
    crate::utils::join_all_tasks(set, "stage 3")
        .await
        .context("Stage 3: identity providers and clients")?;

    // Stage 4: Client roles, then role composites (may reference any client role), then groups
    // with sub-groups and role mappings
    client_roles::apply_client_roles(ctx.clone())
        .await
        .context("Stage 4: client roles")?;
    client_roles::apply_role_composites(ctx.clone())
        .await
        .context("Stage 4: role composites")?;
    let mut set = JoinSet::new();
    spawn_stage::<GroupRepresentation>(&mut set, &ctx);
    crate::utils::join_all_tasks(set, "stage 4")
        .await
        .context("Stage 4: groups")?;

    // Stage 5: Users, Authenticator Configs, Components, Keys. Prune is not supported for
    // authenticator configs, components and keys (Known Issue #20).
    let mut set = JoinSet::new();
    spawn_stage::<UserRepresentation>(&mut set, &ctx);
    let no_prune = ApplyContext {
        prune: false,
        ..ctx.clone()
    };
    set.spawn({
        let ctx = no_prune.clone();
        async move {
            authenticator_config::apply_authenticator_configs(ctx)
                .await
                .context("Authenticator configs")
        }
    });
    set.spawn({
        let ctx = no_prune.clone();
        async move {
            components::apply_components_or_keys(ctx, "components")
                .await
                .context("Components")
        }
    });
    set.spawn(async move {
        components::apply_components_or_keys(no_prune, "keys")
            .await
            .context("Keys")
    });
    crate::utils::join_all_tasks(set, "stage 5")
        .await
        .context("Stage 5: users, authenticator configs, components and keys")?;

    // Stage 6: Realm flow bindings and local enrichment sync
    realm::finish_realm(ctx, pending_realm)
        .await
        .context("Stage 6: realm flow bindings")?;

    Ok(())
}
