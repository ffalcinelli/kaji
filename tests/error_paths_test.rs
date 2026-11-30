//! Mock-server tests for error reporting: every failure names the resource, file or request
//! involved, and safe failures are reported as warnings instead of aborting.
use axum::http::{Method, StatusCode, Uri};
use axum::response::IntoResponse;
use kaji::apply::{self, ApplyContext};
use kaji::client::{KeycloakClient, KeycloakResourceMapping};
use kaji::models::{
    AuthenticationFlowRepresentation, AuthenticatorConfigRepresentation, ClientRepresentation,
    ClientScopeRepresentation, GroupRepresentation, RequiredActionProviderRepresentation,
    RoleRepresentation, UserRepresentation,
};
use kaji::utils::secrets::{EnvResolver, SecretResolver};
use kaji::utils::ui::{MockUi, Ui};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};
use tempfile::tempdir;

/// Answers from a `(METHOD path) -> (status, body)` table. Unknown GETs return `[]`, other
/// unknown requests `204`. `{"__location": url}` answers with a Location header.
async fn start(responses: Vec<(&str, u16, Value)>) -> String {
    let responses: Arc<Mutex<HashMap<String, (u16, Value)>>> = Arc::new(Mutex::new(
        responses
            .into_iter()
            .map(|(k, s, b)| (k.to_string(), (s, b)))
            .collect(),
    ));
    let app = axum::Router::new().fallback(move |method: Method, uri: Uri| {
        let responses = Arc::clone(&responses);
        async move {
            let key = format!("{} {}", method, uri.path());
            match responses.lock().unwrap().get(&key) {
                Some((status, body)) if body.get("__location").is_some() => (
                    StatusCode::from_u16(*status).unwrap(),
                    [(
                        axum::http::header::LOCATION,
                        body["__location"].as_str().unwrap_or_default().to_string(),
                    )],
                )
                    .into_response(),
                Some((status, body)) => (
                    StatusCode::from_u16(*status).unwrap(),
                    axum::Json(body.clone()),
                )
                    .into_response(),
                None if method == Method::GET => axum::Json(json!([])).into_response(),
                None => StatusCode::NO_CONTENT.into_response(),
            }
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    url
}

fn client(url: String) -> KeycloakClient {
    let mut c = KeycloakClient::new(url);
    c.set_target_realm("r".to_string());
    c.set_token("t".to_string());
    c
}

fn ctx(client: &KeycloakClient, realm_dir: &Path) -> ApplyContext {
    ApplyContext {
        client: client.clone(),
        workspace_dir: realm_dir.to_path_buf(),
        secrets_path: Arc::new(realm_dir.join(".secrets")),
        resolver: Arc::new(EnvResolver::new(HashMap::new())) as Arc<dyn SecretResolver>,
        planned_files: Arc::new(None),
        realm_name: "r".into(),
        profile: None,
        review: false,
        ui: Arc::new(MockUi::new()) as Arc<dyn Ui>,
        yes: true,
        prune: false,
        prompt_mutex: Arc::new(tokio::sync::Mutex::new(())),
    }
}

fn write(path: &Path, content: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, content).unwrap();
}

fn chain<T>(result: anyhow::Result<T>) -> String {
    match result {
        Ok(_) => panic!("expected an error"),
        Err(e) => format!("{:#}", e),
    }
}

fn assert_contains(msg: &str, expected: &str) {
    assert!(msg.contains(expected), "expected {expected:?} in:\n{msg}");
}

// --- client ---------------------------------------------------------------------------------

#[tokio::test]
async fn realm_exists_distinguishes_a_missing_realm() {
    let found = client(start(vec![("GET /admin/realms/r", 200, json!({"realm": "r"}))]).await);
    assert!(found.realm_exists().await.unwrap());
    let missing = client(start(vec![("GET /admin/realms/r", 404, json!({}))]).await);
    assert!(!missing.realm_exists().await.unwrap());
    let broken = client(start(vec![("GET /admin/realms/r", 500, json!({}))]).await);
    assert_contains(
        &chain(broken.realm_exists().await),
        "Failed to check whether the realm exists",
    );
}

#[tokio::test]
async fn group_children_failure_names_the_group() {
    let c = client(
        start(vec![(
            "GET /admin/realms/r/groups/g1/children",
            500,
            json!({}),
        )])
        .await,
    );
    let mut group: GroupRepresentation =
        serde_json::from_value(json!({"id": "g1", "name": "eng", "path": "/eng"})).unwrap();
    assert_contains(
        &chain(c.load_group_children(&mut group).await),
        "Failed to list sub-groups of group '/eng'",
    );
}

fn top_flow(executions: Value) -> (&'static str, u16, Value) {
    (
        "GET /admin/realms/r/authentication/flows",
        200,
        json!([{"id": "f1", "alias": "top", "authenticationExecutions": executions}]),
    )
}

#[tokio::test]
async fn sub_flow_fetch_failure_names_the_sub_flow() {
    let c = client(
        start(vec![
            top_flow(json!([])),
            (
                "GET /admin/realms/r/authentication/flows/top/executions",
                200,
                json!([{"id": "e1", "authenticationFlow": true, "flowId": "sf1",
                        "displayName": "sub", "level": 0}]),
            ),
            (
                "GET /admin/realms/r/authentication/flows/sf1",
                500,
                json!({}),
            ),
        ])
        .await,
    );
    assert_contains(
        &chain(c.get_resources::<AuthenticationFlowRepresentation>().await),
        "Failed to fetch sub-flow 'sub' (sf1)",
    );
}

#[tokio::test]
async fn executions_errors_name_the_flow() {
    let c = client(
        start(vec![
            top_flow(json!([])),
            (
                "GET /admin/realms/r/authentication/flows/top/executions",
                500,
                json!({}),
            ),
        ])
        .await,
    );
    assert_contains(
        &chain(c.get_resources::<AuthenticationFlowRepresentation>().await),
        "Failed to list the executions of authentication flow 'top'",
    );

    // 404 while the provider lists cannot be read: the generic explanation is given.
    let c = client(
        start(vec![
            top_flow(json!([{"authenticator": "custom-auth", "requirement": "REQUIRED"}])),
            (
                "GET /admin/realms/r/authentication/flows/top/executions",
                404,
                json!({"error": "Could not find authenticator provider"}),
            ),
            (
                "GET /admin/realms/r/authentication/authenticator-providers",
                500,
                json!({}),
            ),
        ])
        .await,
    );
    assert_contains(
        &chain(c.get_resources::<AuthenticationFlowRepresentation>().await),
        "'top': one of its executions may use an authenticator provider that is not installed",
    );
}

#[tokio::test]
async fn authenticator_config_fetch_failure_names_the_config() {
    let c = client(
        start(vec![
            top_flow(json!([])),
            (
                "GET /admin/realms/r/authentication/flows/top/executions",
                200,
                json!([{"id": "e1", "providerId": "otp", "displayName": "OTP Form",
                        "authenticationConfig": "c1", "level": 0}]),
            ),
            (
                "GET /admin/realms/r/authentication/config/c1",
                500,
                json!({}),
            ),
        ])
        .await,
    );
    assert_contains(
        &chain(c.get_authenticator_configs_internal().await),
        "Failed to fetch authenticator config c1 (of execution 'OTP Form')",
    );
}

#[tokio::test]
async fn authenticator_config_creation_failures() {
    let config: AuthenticatorConfigRepresentation =
        serde_json::from_value(json!({"alias": "otp-config"})).unwrap();
    let failing = client(
        start(vec![(
            "POST /admin/realms/r/authentication/executions/e1/config",
            500,
            json!({}),
        )])
        .await,
    );
    assert_contains(
        &chain(
            failing
                .create_authenticator_config_for_execution("e1", &config)
                .await,
        ),
        "Failed to create authenticator config 'otp-config' for execution e1",
    );
    let no_id = client(
        start(vec![(
            "POST /admin/realms/r/authentication/executions/e1/config",
            201,
            json!({}),
        )])
        .await,
    );
    assert_contains(
        &chain(
            no_id
                .create_authenticator_config_for_execution("e1", &config)
                .await,
        ),
        "returned no config ID",
    );
}

#[tokio::test]
async fn multi_step_creations_name_the_failed_step() {
    let c = client(
        start(vec![
            ("POST /admin/realms/r/roles", 201, json!({})),
            ("GET /admin/realms/r/roles/new-role", 500, json!({})),
            (
                "PUT /admin/realms/r/authentication/required-actions/my-action",
                500,
                json!({}),
            ),
        ])
        .await,
    );
    let role: RoleRepresentation = serde_json::from_value(json!({"name": "new-role"})).unwrap();
    assert_contains(
        &chain(RoleRepresentation::create(&c, &role).await),
        "Role 'new-role' was created, but looking up its ID failed",
    );
    let action: RequiredActionProviderRepresentation =
        serde_json::from_value(json!({"alias": "my-action", "providerId": "my-action"})).unwrap();
    assert_contains(
        &chain(RequiredActionProviderRepresentation::create(&c, &action).await),
        "Required action 'my-action' was registered, but configuring it failed",
    );
}

// --- apply ----------------------------------------------------------------------------------

#[tokio::test]
async fn unknown_linked_client_scope_is_named() {
    let url = start(vec![
        (
            "POST /admin/realms/r/clients",
            201,
            json!({"__location": "http://x/admin/realms/r/clients/c1"}),
        ),
        (
            "GET /admin/realms/r/clients/c1/default-client-scopes",
            200,
            json!([{"id": "o", "name": "old"}]),
        ),
    ])
    .await;
    let c = client(url);
    let dir = tempdir().unwrap();
    write(
        &dir.path().join("clients/app.yaml"),
        "clientId: app\ndefaultClientScopes:\n- wanted\n",
    );
    let msg =
        chain(apply::generic::apply_resources::<ClientRepresentation>(ctx(&c, dir.path())).await);
    assert_contains(&msg, "clients/app.yaml");
    assert_contains(
        &msg,
        "Client scope 'old' linked to client 'app' not found on the server",
    );
}

#[tokio::test]
async fn unknown_client_in_client_roles_is_named() {
    let url = start(vec![
        (
            "POST /admin/realms/r/users",
            201,
            json!({"__location": "http://x/admin/realms/r/users/u1"}),
        ),
        ("GET /admin/realms/r/users/u1/role-mappings", 200, json!({})),
    ])
    .await;
    let c = client(url);
    let dir = tempdir().unwrap();
    write(
        &dir.path().join("users/u.yaml"),
        "username: u\nclientRoles:\n  missing-client:\n  - reader\n",
    );
    assert_contains(
        &chain(apply::generic::apply_resources::<UserRepresentation>(ctx(&c, dir.path())).await),
        "Client 'missing-client' (in the clientRoles of user u) not found on the server",
    );
}

#[tokio::test]
async fn unknown_client_in_role_composites_is_named() {
    let url = start(vec![
        (
            "GET /admin/realms/r/roles/admin",
            200,
            json!({"id": "rid", "name": "admin"}),
        ),
        (
            "GET /admin/realms/r/roles-by-id/rid/composites",
            200,
            json!([]),
        ),
    ])
    .await;
    let c = client(url);
    let dir = tempdir().unwrap();
    write(
        &dir.path().join("roles/admin.yaml"),
        "name: admin\ncomposites:\n  client:\n    missing-client:\n    - reader\n",
    );
    let msg = chain(apply::client_roles::apply_role_composites(ctx(&c, dir.path())).await);
    assert_contains(&msg, "roles/admin.yaml");
    assert_contains(
        &msg,
        "Client 'missing-client' (in the composites of realm role admin) not found on the server",
    );
}

#[tokio::test]
async fn client_role_lookup_failure_is_named() {
    let url = start(vec![
        (
            "GET /admin/realms/r/clients",
            200,
            json!([{"id": "c1", "clientId": "app"}]),
        ),
        (
            "GET /admin/realms/r/clients/c1/roles/reader",
            500,
            json!({}),
        ),
    ])
    .await;
    let c = client(url);
    let dir = tempdir().unwrap();
    write(
        &dir.path().join("clients/app/roles/reader.yaml"),
        "name: reader\ncomposites:\n  realm:\n  - offline_access\n",
    );
    assert_contains(
        &chain(apply::client_roles::apply_role_composites(ctx(&c, dir.path())).await),
        "Failed to look up role 'reader' of client 'app'",
    );
}

#[tokio::test]
async fn created_resource_missing_from_the_list_is_a_warning() {
    // No Location header and not listed afterwards: applied, but relationships are skipped.
    let url = start(vec![("POST /admin/realms/r/client-scopes", 201, json!({}))]).await;
    let c = client(url);
    let dir = tempdir().unwrap();
    write(&dir.path().join("client-scopes/s.yaml"), "name: s\n");
    apply::generic::apply_resources::<ClientScopeRepresentation>(ctx(&c, dir.path()))
        .await
        .unwrap();
}

#[tokio::test]
async fn realm_lookup_failures_are_named() {
    let url = start(vec![("GET /admin/realms/r", 500, json!({}))]).await;
    let c = client(url);
    let dir = tempdir().unwrap();
    write(&dir.path().join("realm.yaml"), "realm: r\n");
    let msg = chain(apply::realm::apply_realm(ctx(&c, dir.path())).await);
    assert_contains(&msg, "realm.yaml");
    assert_contains(&msg, "Failed to check whether the realm exists");

    // Components need the realm ID to resolve their parents.
    write(
        &dir.path().join("components/ldap.yaml"),
        "name: ldap\nproviderId: ldap\nproviderType: org.keycloak.storage.UserStorageProvider\n",
    );
    assert_contains(
        &chain(
            apply::components::apply_components_or_keys(ctx(&c, dir.path()), "components").await,
        ),
        "Failed to read the realm ID (needed to resolve components' parentId)",
    );
}

#[tokio::test]
async fn authenticator_config_errors_name_the_config_and_flow() {
    let dir = tempdir().unwrap();
    write(
        &dir.path().join("authenticator-configs/a.yaml"),
        "alias: a\n",
    );

    // Not referenced by any local execution.
    let c = client(start(vec![]).await);
    let msg =
        chain(apply::authenticator_config::apply_authenticator_configs(ctx(&c, dir.path())).await);
    assert_contains(
        &msg,
        "No local authentication execution references authenticator config 'a'",
    );
    assert_contains(&msg, "Hint: Keycloak ties a config to one execution");

    // Referenced, but the flow's executions cannot be listed.
    write(
        &dir.path().join("authentication-flows/f.yaml"),
        "alias: f\nauthenticationExecutions:\n- authenticator: otp\n  authenticatorConfig: a\n",
    );
    let c = client(
        start(vec![(
            "GET /admin/realms/r/authentication/flows/f/executions",
            500,
            json!({}),
        )])
        .await,
    );
    assert_contains(
        &chain(apply::authenticator_config::apply_authenticator_configs(ctx(&c, dir.path())).await),
        "Failed to list the executions of authentication flow 'f'",
    );

    // The execution exists, but attaching the config fails.
    let c = client(
        start(vec![
            (
                "GET /admin/realms/r/authentication/flows/f/executions",
                200,
                json!([{"id": "e1", "providerId": "otp", "level": 0}]),
            ),
            (
                "POST /admin/realms/r/authentication/executions/e1/config",
                500,
                json!({}),
            ),
        ])
        .await,
    );
    assert_contains(
        &chain(apply::authenticator_config::apply_authenticator_configs(ctx(&c, dir.path())).await),
        "Failed to attach authenticator config 'a' to execution 'otp' of flow 'f'",
    );

    // Remote config without an ID.
    let c = client(
        start(vec![
            top_flow(json!([])),
            (
                "GET /admin/realms/r/authentication/flows/top/executions",
                200,
                json!([{"id": "e1", "providerId": "otp", "authenticationConfig": "c1", "level": 0}]),
            ),
            ("GET /admin/realms/r/authentication/config/c1", 200, json!({"alias": "a"})),
        ])
        .await,
    );
    assert_contains(
        &chain(apply::authenticator_config::apply_authenticator_configs(ctx(&c, dir.path())).await),
        "Remote authenticator config 'a' has no ID",
    );
}

#[tokio::test]
async fn adding_an_execution_to_a_built_in_flow_gives_its_position_and_a_hint() {
    let url = start(vec![
        (
            "GET /admin/realms/r/authentication/flows",
            200,
            json!([{"id": "b1", "alias": "browser", "builtIn": true}]),
        ),
        (
            "GET /admin/realms/r/authentication/flows/b1",
            200,
            json!({"id": "b1", "alias": "browser", "builtIn": true}),
        ),
    ])
    .await;
    let c = client(url);
    let dir = tempdir().unwrap();
    write(
        &dir.path().join("authentication-flows/browser.yaml"),
        "alias: browser\nbuiltIn: true\nauthenticationExecutions:\n- requirement: REQUIRED\n",
    );
    let msg = chain(
        apply::generic::apply_resources::<AuthenticationFlowRepresentation>(ctx(&c, dir.path()))
            .await,
    );
    assert_contains(
        &msg,
        "Cannot add execution #1 (no 'authenticator' or 'flowAlias') to built-in flow 'browser'",
    );
    assert_contains(&msg, "Hint: copy the flow");
}

// --- plan and inspect -----------------------------------------------------------------------

fn plan_args<'a>(client: &'a KeycloakClient, workspace: &Path) -> kaji::plan::PlanArgs<'a> {
    kaji::plan::PlanArgs {
        client,
        workspace_dir: workspace.to_path_buf(),
        changes_only: false,
        interactive: false,
        realms_to_plan: &[],
        ui: Arc::new(MockUi::new()),
        resolver: Arc::new(EnvResolver::new(HashMap::new())),
        profile: None,
        verbose: false,
    }
}

#[tokio::test]
async fn plan_of_a_new_realm_creates_everything() {
    let url = start(vec![
        (
            "GET /admin/realms/r",
            404,
            json!({"error": "Realm not found."}),
        ),
        (
            "GET /admin/realms/r/roles",
            404,
            json!({"error": "Realm not found."}),
        ),
        (
            "GET /admin/realms/r/clients",
            404,
            json!({"error": "Realm not found."}),
        ),
    ])
    .await;
    let c = client(url);
    let dir = tempdir().unwrap();
    write(&dir.path().join("r/realm.yaml"), "realm: r\n");
    write(&dir.path().join("r/roles/admin.yaml"), "name: admin\n");
    write(
        &dir.path().join("r/clients/app/roles/reader.yaml"),
        "name: reader\n",
    );
    let summary = kaji::plan::run_with_outcome(plan_args(&c, dir.path()), false)
        .await
        .unwrap();
    assert_eq!(summary.created, 3);
}

#[tokio::test]
async fn plan_errors_name_the_realm_and_resource() {
    let url = start(vec![
        ("GET /admin/realms/r", 200, json!({"realm": "r"})),
        (
            "GET /admin/realms/r/clients",
            200,
            json!([{"id": "c1", "clientId": "app"}]),
        ),
        (
            "GET /admin/realms/r/clients/c1/roles",
            200,
            json!([{"id": "rid", "name": "reader"}]),
        ),
        (
            "GET /admin/realms/r/roles-by-id/rid/composites",
            500,
            json!({}),
        ),
    ])
    .await;
    let c = client(url);
    let dir = tempdir().unwrap();
    write(
        &dir.path().join("r/clients/app/roles/reader.yaml"),
        "name: reader\ncomposites:\n  realm:\n  - offline_access\n",
    );
    let msg = chain(kaji::plan::run_with_outcome(plan_args(&c, dir.path()), false).await);
    assert_contains(&msg, "Failed to plan realm 'r'");
    assert_contains(
        &msg,
        "Failed to load the relationships of role reader of client app from Keycloak",
    );
}

#[tokio::test]
async fn plan_reports_an_outdated_plan_it_cannot_remove() {
    // Nothing to plan (no server request needed), but `.kajiplan` is a directory.
    let c = client("http://127.0.0.1:9".to_string());
    let dir = tempdir().unwrap();
    fs::create_dir_all(dir.path().join("r")).unwrap();
    fs::create_dir_all(dir.path().join(".kajiplan")).unwrap();
    assert_contains(
        &chain(kaji::plan::run_with_outcome(plan_args(&c, dir.path()), true).await),
        "Failed to remove the outdated plan",
    );
}

#[tokio::test]
async fn inspect_errors_name_the_realm_and_client() {
    let url = start(vec![
        ("GET /admin/realms/r", 200, json!({"realm": "r"})),
        (
            "GET /admin/realms/r/clients",
            200,
            json!([{"id": "c1", "clientId": "app"}]),
        ),
        ("GET /admin/realms/r/clients/c1/roles", 500, json!({})),
    ])
    .await;
    let c = client(url);
    let dir = tempdir().unwrap();
    let msg = chain(
        kaji::inspect::run_with_ui(
            &c,
            dir.path().to_path_buf(),
            &["r".to_string()],
            true,
            Arc::new(MockUi::new()),
        )
        .await,
    );
    assert_contains(&msg, "Failed to inspect realm 'r'");
    assert_contains(&msg, "Failed to fetch the roles of client 'app'");

    // The workspace cannot be created (its parent is a file).
    let file = dir.path().join("file");
    fs::write(&file, "").unwrap();
    assert_contains(
        &chain(
            kaji::inspect::run_with_ui(
                &c,
                file.join("ws"),
                &["r".to_string()],
                true,
                Arc::new(MockUi::new()),
            )
            .await,
        ),
        "Failed to create the workspace directory",
    );
}

#[tokio::test]
async fn sub_group_errors_name_the_group_path() {
    let dir = tempdir().unwrap();
    write(
        &dir.path().join("groups/eng.yaml"),
        "name: eng\nsubGroups:\n- name: team\n",
    );
    let created = (
        "POST /admin/realms/r/groups",
        201,
        json!({"__location": "http://x/admin/realms/r/groups/g1"}),
    );

    // An undeclared remote sub-group without ID cannot be removed.
    let c = client(
        start(vec![
            created.clone(),
            (
                "GET /admin/realms/r/groups/g1/children",
                200,
                json!([{"name": "old"}]),
            ),
        ])
        .await,
    );
    assert_contains(
        &chain(apply::generic::apply_resources::<GroupRepresentation>(ctx(&c, dir.path())).await),
        "Sub-group 'old' of group /eng has no ID",
    );

    // A created sub-group that Keycloak does not list.
    let c = client(
        start(vec![
            created,
            ("POST /admin/realms/r/groups/g1/children", 201, json!({})),
        ])
        .await,
    );
    assert_contains(
        &chain(apply::generic::apply_resources::<GroupRepresentation>(ctx(&c, dir.path())).await),
        "Created sub-group 'team' of group /eng is not listed by Keycloak",
    );
}

#[tokio::test]
async fn client_role_id_problems_are_named() {
    let dir = tempdir().unwrap();
    write(
        &dir.path().join("clients/app/roles/reader.yaml"),
        "name: reader\n",
    );
    let app = (
        "GET /admin/realms/r/clients",
        200,
        json!([{"id": "c1", "clientId": "app"}]),
    );

    // Created, but the lookup of its ID fails.
    let c = client(
        start(vec![
            app.clone(),
            ("POST /admin/realms/r/clients/c1/roles", 201, json!({})),
            (
                "GET /admin/realms/r/clients/c1/roles/reader",
                500,
                json!({}),
            ),
        ])
        .await,
    );
    assert_contains(
        &chain(apply::client_roles::apply_client_roles(ctx(&c, dir.path())).await),
        "Created role reader of client app, but looking up its ID failed",
    );

    // Composites of a role the server returns without ID.
    write(
        &dir.path().join("clients/app/roles/reader.yaml"),
        "name: reader\ncomposites:\n  realm:\n  - offline_access\n",
    );
    let c = client(
        start(vec![
            app,
            (
                "GET /admin/realms/r/clients/c1/roles/reader",
                200,
                json!({"name": "reader"}),
            ),
        ])
        .await,
    );
    assert_contains(
        &chain(apply::client_roles::apply_role_composites(ctx(&c, dir.path())).await),
        "Role 'reader' of client 'app' has no ID",
    );
}

#[tokio::test]
async fn authenticator_configs_outside_the_plan_are_not_applied() {
    let dir = tempdir().unwrap();
    write(
        &dir.path().join("authenticator-configs/a.yaml"),
        "alias: a\n",
    );
    // No server: nothing must be requested.
    let c = client("http://127.0.0.1:9".to_string());
    let mut context = ctx(&c, dir.path());
    context.planned_files = Arc::new(Some(Default::default()));
    apply::authenticator_config::apply_authenticator_configs(context)
        .await
        .unwrap();
}

#[tokio::test]
async fn unreachable_vault_is_named() {
    use kaji::utils::secrets::vault::VaultResolver;
    let resolver = VaultResolver::new("http://127.0.0.1:9", "token").unwrap();
    assert_contains(
        &chain(resolver.resolve("vault:secret/app#password").await),
        "Failed to read secret 'secret/app' from Vault at http://127.0.0.1:9",
    );
}

#[tokio::test]
async fn client_list_failure_for_client_roles_names_the_user() {
    let url = start(vec![
        (
            "POST /admin/realms/r/users",
            201,
            json!({"__location": "http://x/admin/realms/r/users/u1"}),
        ),
        ("GET /admin/realms/r/users/u1/role-mappings", 200, json!({})),
        ("GET /admin/realms/r/clients", 500, json!({})),
    ])
    .await;
    let c = client(url);
    let dir = tempdir().unwrap();
    write(
        &dir.path().join("users/u.yaml"),
        "username: u\nclientRoles:\n  app:\n  - reader\n",
    );
    assert_contains(
        &chain(apply::generic::apply_resources::<UserRepresentation>(ctx(&c, dir.path())).await),
        "Failed to list clients (for the client roles of user u)",
    );
}

#[tokio::test]
async fn client_role_prune_and_composites_edge_cases() {
    let dir = tempdir().unwrap();
    write(
        &dir.path().join("clients/app/roles/reader.yaml"),
        "name: reader\n",
    );
    // A realm role without composites is skipped by the composites pass.
    write(&dir.path().join("roles/plain.yaml"), "name: plain\n");
    let c = client(
        start(vec![
            (
                "GET /admin/realms/r/clients",
                200,
                json!([{"id": "c1", "clientId": "app"}]),
            ),
            (
                "GET /admin/realms/r/clients/c1/roles",
                200,
                json!([{"id": "r1", "name": "reader"}, {"name": "orphan"}]),
            ),
            (
                "GET /admin/realms/r/roles-by-id/r1",
                200,
                json!({"id": "r1", "name": "reader", "clientRole": true}),
            ),
        ])
        .await,
    );
    apply::client_roles::apply_role_composites(ctx(&c, dir.path()))
        .await
        .unwrap();
    let mut context = ctx(&c, dir.path());
    context.prune = true;
    assert_contains(
        &chain(apply::client_roles::apply_client_roles(context).await),
        "Role 'orphan' of client 'app' has no ID",
    );
}

#[tokio::test]
async fn sub_flows_are_fetched_and_bad_config_responses_named() {
    let c = client(
        start(vec![
            top_flow(json!([])),
            (
                "GET /admin/realms/r/authentication/flows/top/executions",
                200,
                json!([{"id": "e1", "authenticationFlow": true, "flowId": "sf1",
                        "displayName": "sub", "level": 0}]),
            ),
            (
                "GET /admin/realms/r/authentication/flows/sf1",
                200,
                json!({"id": "sf1", "alias": "sub", "topLevel": false}),
            ),
        ])
        .await,
    );
    let flows = c
        .get_resources::<AuthenticationFlowRepresentation>()
        .await
        .unwrap();
    assert_eq!(flows.len(), 2);

    let mut server = mockito::Server::new_async().await;
    server
        .mock(
            "POST",
            "/admin/realms/r/authentication/executions/e1/config",
        )
        .with_status(201)
        .with_body("not json")
        .create_async()
        .await;
    let config: AuthenticatorConfigRepresentation =
        serde_json::from_value(json!({"alias": "otp-config"})).unwrap();
    assert_contains(
        &chain(
            client(server.url())
                .create_authenticator_config_for_execution("e1", &config)
                .await,
        ),
        "Failed to parse the response of POST",
    );
}

#[tokio::test]
async fn inspect_names_an_unreadable_secrets_file() {
    let url = start(vec![(
        "GET /admin/realms/r",
        200,
        json!({"realm": "r", "smtpServer": {"password": "s3cret"}}),
    )])
    .await;
    let c = client(url);
    let dir = tempdir().unwrap();
    fs::create_dir_all(dir.path().join(".secrets")).unwrap();
    assert_contains(
        &chain(
            kaji::inspect::run_with_ui(
                &c,
                dir.path().to_path_buf(),
                &["r".to_string()],
                true,
                Arc::new(MockUi::new()),
            )
            .await,
        ),
        "Failed to read secrets file",
    );
}

// --- 409 auto-adoption ----------------------------------------------------------------------

/// Server where the client `app` is not listed at first, creating it answers 409, and the
/// follow-up listing and adoption update answer `relisted` and `put`.
async fn conflict_server(relisted: (u16, Value), put: (u16, Value)) -> String {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let lists = Arc::new(AtomicUsize::new(0));
    let app =
        axum::Router::new()
            .route(
                "/admin/realms/r/clients",
                axum::routing::get(move || {
                    let lists = Arc::clone(&lists);
                    let relisted = relisted.clone();
                    async move {
                        if lists.fetch_add(1, Ordering::SeqCst) == 0 {
                            axum::Json(json!([])).into_response()
                        } else {
                            (
                                StatusCode::from_u16(relisted.0).unwrap(),
                                axum::Json(relisted.1),
                            )
                                .into_response()
                        }
                    }
                })
                .post(|| async {
                    (
                        StatusCode::CONFLICT,
                        axum::Json(json!({"errorMessage": "Client app already exists"})),
                    )
                        .into_response()
                }),
            )
            .route(
                "/admin/realms/r/clients/c1",
                axum::routing::put(move || {
                    let put = put.clone();
                    async move {
                        (StatusCode::from_u16(put.0).unwrap(), axum::Json(put.1)).into_response()
                    }
                }),
            )
            .fallback(|| async { axum::Json(json!([])).into_response() });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    url
}

async fn apply_conflicting_client(url: String) -> String {
    let dir = tempdir().unwrap();
    write(&dir.path().join("clients/app.yaml"), "clientId: app\n");
    let c = client(url);
    chain(apply::generic::apply_resources::<ClientRepresentation>(ctx(&c, dir.path())).await)
}

#[tokio::test]
async fn conflict_adoption_reports_a_failed_update() {
    let msg = apply_conflicting_client(
        conflict_server(
            (200, json!([{"id": "c1", "clientId": "app"}])),
            (400, json!({"errorMessage": "Invalid redirect uri"})),
        )
        .await,
    )
    .await;
    assert_contains(&msg, "Failed to create clients 'app'");
    assert_contains(
        &msg,
        "already exists (409) and updating the existing one failed",
    );
    assert_contains(&msg, "400 Bad Request - Invalid redirect uri");
}

#[tokio::test]
async fn conflict_adoption_reports_a_failed_lookup() {
    let msg = apply_conflicting_client(
        conflict_server((500, json!({"error": "boom"})), (204, json!({}))).await,
    )
    .await;
    assert_contains(&msg, "already exists (409) and looking it up failed");
    assert_contains(&msg, "500 Internal Server Error");
}

#[tokio::test]
async fn conflict_without_a_listed_resource_keeps_the_conflict() {
    let msg =
        apply_conflicting_client(conflict_server((200, json!([])), (204, json!({}))).await).await;
    assert_contains(&msg, "409 Conflict - Client app already exists");
    assert_contains(&msg, "Hint:");
}

#[tokio::test]
async fn unreachable_user_federation_is_named() {
    // Keycloak 24.0-26.0 answer this when an enabled LDAP provider cannot be reached.
    let users_error = (
        "GET /admin/realms/r/users",
        400,
        json!({"error": "unknown_error", "error_description": "Cannot parse the JSON"}),
    );
    let c = client(
        start(vec![
            users_error.clone(),
            (
                "GET /admin/realms/r/components",
                200,
                json!([
                    {"id": "l1", "name": "corp-ldap", "providerId": "ldap",
                     "providerType": "org.keycloak.storage.UserStorageProvider",
                     "config": {"enabled": ["true"]}},
                    {"id": "l2", "name": "old-ldap", "providerId": "ldap",
                     "providerType": "org.keycloak.storage.UserStorageProvider",
                     "config": {"enabled": ["false"]}},
                    {"id": "k1", "name": "rsa", "providerId": "rsa-generated",
                     "providerType": "org.keycloak.keys.KeyProvider"}
                ]),
            ),
        ])
        .await,
    );
    let err = c.get_users().await.unwrap_err();
    let msg = kaji::utils::ui::format_error(&err);
    assert_contains(
        &msg,
        "user federation providers that may be unreachable: corp-ldap",
    );
    assert!(!msg.contains("old-ldap"), "{msg}");
    assert_contains(&msg, "Cannot parse the JSON");
    assert_contains(&msg, "Hint: check that the Keycloak server can reach");

    // Without federation providers the error is left as is.
    let c = client(start(vec![users_error.clone()]).await);
    let msg = format!("{:#}", c.get_users().await.unwrap_err());
    assert!(!msg.contains("federation"), "{msg}");

    // If the components cannot be listed either (an admin without view-realm), the user list
    // error is still the one reported.
    let c = client(
        start(vec![
            users_error,
            (
                "GET /admin/realms/r/components",
                403,
                json!({"error": "HTTP 403 Forbidden"}),
            ),
        ])
        .await,
    );
    let err = c.get_users().await.unwrap_err();
    assert_eq!(
        kaji::error::http_status(&err),
        Some(reqwest::StatusCode::BAD_REQUEST)
    );
    let msg = format!("{:#}", err);
    assert_contains(&msg, "Cannot parse the JSON");
    assert!(!msg.contains("403"), "{msg}");
}

/// A server that does not reveal its version (an admin without access to the server info) is
/// not checked: plan, drift and apply warn and go on.
#[tokio::test]
async fn undetectable_server_version_is_not_checked() {
    let url = start(vec![(
        "GET /admin/serverinfo",
        403,
        json!({"error": "HTTP 403 Forbidden"}),
    )])
    .await;
    let dir = tempdir().unwrap();
    // A workspace from Keycloak 24 with a file the 25.0 rules would migrate.
    fs::write(
        dir.path().join(kaji::version::WORKSPACE_FILE),
        "format: 1\nkeycloakVersion: 24.0.5\n",
    )
    .unwrap();
    write(
        &dir.path().join("r/clients/app.yaml"),
        "clientId: app\ndefaultClientScopes:\n- email\n",
    );
    let workspace = dir.path().to_string_lossy().to_string();
    let cli = kaji::args::Cli::try_parse_from_with_sources([
        "kaji", "plan", "-w", &workspace, "--server", &url,
    ])
    .unwrap();
    let c = client(url);
    kaji::check_server_version(&cli, &c, dir.path())
        .await
        .unwrap();

    // With the version set explicitly, the same workspace is refused.
    c.set_server_version("26.8.2".parse().unwrap());
    let err = kaji::check_server_version(&cli, &c, dir.path())
        .await
        .unwrap_err();
    assert_contains(
        &kaji::utils::ui::format_error(&err),
        "kaji migrate --to 26.8.2",
    );
}

/// Keycloak 26 computes an identity provider's `types` from its provider: the enrichment
/// write-back never adds it to the file.
#[tokio::test]
async fn identity_provider_types_are_not_written_back() {
    let url = start(vec![
        (
            "GET /admin/realms/r/identity-provider/instances",
            200,
            json!([{"alias": "corp", "providerId": "oidc", "internalId": "i1"}]),
        ),
        (
            // kaji addresses identity providers by `internalId`, which Keycloak accepts in
            // place of the alias (verified on 24.0 and 26.8.2).
            "GET /admin/realms/r/identity-provider/instances/i1",
            200,
            // As returned by Keycloak 26.8.2.
            json!({"alias": "corp", "internalId": "i1", "providerId": "oidc", "enabled": true,
                   "config": {"clientId": "x"},
                   "types": ["USER_AUTHENTICATION", "CLIENT_ASSERTION", "TRUST_MATERIAL",
                             "EXCHANGE_EXTERNAL_TOKEN", "JWT_AUTHORIZATION_GRANT"]}),
        ),
    ])
    .await;
    let dir = tempdir().unwrap();
    let file = dir.path().join("identity-providers/corp.yaml");
    write(
        &file,
        "alias: corp\nproviderId: oidc\nconfig:\n  clientId: x\n",
    );
    let c = client(url);
    apply::generic::apply_resources::<kaji::models::IdentityProviderRepresentation>(ctx(
        &c,
        dir.path(),
    ))
    .await
    .unwrap();
    let written = fs::read_to_string(&file).unwrap();
    // The enrichment was written back (`enabled`), without the computed `types`.
    assert_contains(&written, "enabled: true");
    assert!(!written.contains("types"), "{written}");
    assert!(!written.contains("internalId"), "{written}");
}

#[tokio::test]
async fn conflict_adoption_updates_the_existing_resource() {
    let url = conflict_server(
        (200, json!([{"id": "c1", "clientId": "app"}])),
        (204, json!({})),
    )
    .await;
    let dir = tempdir().unwrap();
    write(&dir.path().join("clients/app.yaml"), "clientId: app\n");
    let c = client(url);
    apply::generic::apply_resources::<ClientRepresentation>(ctx(&c, dir.path()))
        .await
        .unwrap();
}

/// Keycloak 24-25 also return identity providers in the realm representation: they are exported
/// to identity-providers/ only, never duplicated into realm.yaml.
#[tokio::test]
async fn inspect_keeps_identity_providers_out_of_realm_yaml() {
    let c = client(
        start(vec![
            (
                "GET /admin/realms/r",
                200,
                json!({"realm": "r", "enabled": true,
                       "identityProviders": [{"alias": "corp", "providerId": "oidc"}],
                       "identityProviderMappers": [],
                       "defaultRole": {"id": "dr", "containerId": "c", "name": "default-roles-r"}}),
            ),
            (
                "GET /admin/realms/r/identity-provider/instances",
                200,
                json!([{"alias": "corp", "providerId": "oidc", "internalId": "i1"}]),
            ),
        ])
        .await,
    );
    let dir = tempdir().unwrap();
    kaji::inspect::run_with_ui(
        &c,
        dir.path().to_path_buf(),
        &["r".to_string()],
        true,
        Arc::new(MockUi::new()),
    )
    .await
    .unwrap();
    let realm = fs::read_to_string(dir.path().join("r/realm.yaml")).unwrap();
    assert!(!realm.contains("identityProvider"), "{realm}");
    // Nested server IDs are not exported either.
    assert!(realm.contains("name: default-roles-r"), "{realm}");
    assert!(!realm.contains("containerId"), "{realm}");
    assert!(dir.path().join("r/identity-providers/corp.yaml").exists());
}

/// A remote resource `--prune` cannot delete is reported with its name and Keycloak's answer.
#[tokio::test]
async fn failed_prune_names_the_resource() {
    let url = start(vec![
        (
            "GET /admin/realms/r/clients",
            200,
            json!([{"id": "c9", "clientId": "legacy-app"}]),
        ),
        (
            "DELETE /admin/realms/r/clients/c9",
            403,
            json!({"error": "HTTP 403 Forbidden"}),
        ),
    ])
    .await;
    let dir = tempdir().unwrap();
    fs::create_dir_all(dir.path().join("clients")).unwrap();
    let c = client(url);
    let err = apply::generic::apply_resources::<ClientRepresentation>(ApplyContext {
        prune: true,
        ..ctx(&c, dir.path())
    })
    .await
    .unwrap_err();
    assert_eq!(
        kaji::error::http_status(&err),
        Some(reqwest::StatusCode::FORBIDDEN)
    );
    assert_contains(
        &format!("{:#}", err),
        "Failed to prune clients 'legacy-app'",
    );
}

/// With a profile overlay the merged value is base + overlay: writing Keycloak's enrichment back
/// would copy profile values into the base file, so neither file is touched.
#[tokio::test]
async fn enrichment_is_not_written_back_through_an_overlay() {
    let url = start(vec![
        (
            "GET /admin/realms/r/roles",
            200,
            json!([{"id": "x1", "name": "auditor"}]),
        ),
        (
            "GET /admin/realms/r/roles-by-id/x1",
            200,
            json!({"id": "x1", "name": "auditor", "description": "Production auditors",
                   "composite": false, "clientRole": false, "containerId": "r"}),
        ),
    ])
    .await;
    let dir = tempdir().unwrap();
    let base = dir.path().join("roles/auditor.yaml");
    let overlay = dir.path().join("roles/auditor.prod.yaml");
    write(&base, "name: auditor\n");
    write(&overlay, "description: Production auditors\n");
    let c = client(url);
    let apply = |profile: Option<&str>| {
        apply::generic::apply_resources::<RoleRepresentation>(ApplyContext {
            profile: profile.map(str::to_string),
            ..ctx(&c, dir.path())
        })
    };
    apply(Some("prod")).await.unwrap();
    assert_eq!(fs::read_to_string(&base).unwrap(), "name: auditor\n");
    assert_eq!(
        fs::read_to_string(&overlay).unwrap(),
        "description: Production auditors\n"
    );

    // Without the profile the same enrichment is written back to the file.
    apply(None).await.unwrap();
    let written = fs::read_to_string(&base).unwrap();
    assert_contains(&written, "composite: false");
}

/// Realm names come from the server: one that is not a safe directory name is skipped with a
/// warning instead of being written outside the workspace.
#[tokio::test]
async fn inspect_skips_unsafe_realm_names() {
    let c = client(
        start(vec![
            (
                "GET /admin/realms",
                200,
                json!([{"realm": "r"}, {"realm": "../escape"}]),
            ),
            ("GET /admin/realms/r", 200, json!({"realm": "r"})),
        ])
        .await,
    );
    let root = tempdir().unwrap();
    let workspace = root.path().join("workspace");
    kaji::inspect::run_with_ui(&c, workspace.clone(), &[], true, Arc::new(MockUi::new()))
        .await
        .unwrap();
    assert!(workspace.join("r/realm.yaml").exists());
    assert!(!root.path().join("escape").exists());
    let realm_dirs: Vec<_> = fs::read_dir(&workspace)
        .unwrap()
        .map(|e| e.unwrap())
        .filter(|e| e.path().is_dir())
        .map(|e| e.file_name())
        .collect();
    assert_eq!(realm_dirs, vec![std::ffi::OsString::from("r")]);
}
