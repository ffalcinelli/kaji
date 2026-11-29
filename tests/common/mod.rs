#![allow(dead_code)]
use axum::{Json, Router, http::StatusCode, response::IntoResponse, routing::post};
use serde::Deserialize;
use tokio::net::TcpListener;

#[derive(Deserialize, Debug)]
#[allow(dead_code)]
pub struct TokenRequest {
    pub grant_type: String,
    pub client_id: String,
    pub username: Option<String>,
    pub password: Option<String>,
    pub client_secret: Option<String>,
}

pub async fn start_mock_server() -> String {
    let app = Router::new()
        .route(
            "/realms/master/protocol/openid-connect/token",
            post(token_handler),
        )
        .route(
            "/admin/serverinfo",
            // Trimmed `GET /admin/serverinfo` of Keycloak 26.8.2 (the real one also lists
            // providers, themes, features, ...).
            axum::routing::get(|| async {
                axum::Json(serde_json::json!({
                    "systemInfo": {"version": "26.8.2", "serverTime": "2026-11-29T10:00:00Z"},
                    "memoryInfo": {"total": 1}
                }))
            }),
        )
        .route(
            "/admin/realms",
            axum::routing::get(get_realms_handler).post(create_realm_handler),
        )
        .route(
            "/admin/realms/{realm}",
            axum::routing::get(get_realm_handler).put(generic_handler),
        )
        .route(
            "/admin/realms/{realm}/clients",
            axum::routing::get(get_clients_handler).post(generic_handler),
        )
        .route(
            "/admin/realms/{realm}/roles",
            axum::routing::get(get_roles_handler).post(generic_handler),
        )
        .route(
            "/admin/realms/{realm}/identity-provider/instances",
            axum::routing::get(get_idps_handler).post(generic_handler),
        )
        .route(
            "/admin/realms/{realm}/identity-provider/instances/{alias}",
            axum::routing::put(generic_handler).delete(generic_handler),
        )
        .route(
            "/admin/realms/{realm}/clients/{id}",
            axum::routing::get(get_single_client_handler)
                .put(generic_handler)
                .delete(generic_handler),
        )
        .route(
            "/admin/realms/{realm}/roles-by-id/{id}",
            axum::routing::put(generic_handler).delete(generic_handler),
        )
        .route(
            "/admin/realms/{realm}/client-scopes",
            axum::routing::get(get_client_scopes_handler).post(generic_handler),
        )
        .route(
            "/admin/realms/{realm}/groups",
            axum::routing::get(get_groups_handler).post(generic_handler),
        )
        .route(
            "/admin/realms/{realm}/users",
            axum::routing::get(get_users_handler).post(generic_handler),
        )
        .route(
            "/admin/realms/{realm}/authentication/flows",
            axum::routing::get(get_flows_handler).post(generic_handler),
        )
        .route(
            "/admin/realms/{realm}/authentication/required-actions",
            axum::routing::get(get_required_actions_handler).post(generic_handler),
        )
        .route(
            "/admin/realms/{realm}/authentication/register-required-action",
            axum::routing::post(generic_handler),
        )
        .route(
            "/admin/realms/{realm}/components",
            axum::routing::get(get_components_handler).post(generic_handler),
        )
        .route(
            "/admin/realms/{realm}/client-scopes/{id}",
            axum::routing::put(generic_handler).delete(generic_handler),
        )
        .route(
            "/admin/realms/{realm}/groups/{id}",
            axum::routing::put(generic_handler).delete(generic_handler),
        )
        .route(
            "/admin/realms/{realm}/users/{id}",
            axum::routing::put(generic_handler).delete(generic_handler),
        )
        .route(
            "/admin/realms/{realm}/authentication/flows/{id}",
            axum::routing::get(get_flow_by_id_handler)
                .put(generic_handler)
                .delete(generic_handler),
        )
        .route(
            "/admin/realms/{realm}/authentication/required-actions/{alias}",
            axum::routing::put(generic_handler).delete(generic_handler),
        )
        .route(
            "/admin/realms/{realm}/components/{id}",
            axum::routing::get(get_single_component_handler)
                .put(generic_handler)
                .delete(generic_handler),
        )
        .route(
            "/admin/realms/{realm}/keys",
            axum::routing::get(get_keys_handler),
        )
        .route(
            "/admin/realms/{realm}/authentication/flows/{flow}/executions",
            axum::routing::get(get_flow_executions_handler).put(generic_handler),
        )
        .route(
            "/admin/realms/{realm}/authentication/config/{id}",
            axum::routing::get(get_config_handler)
                .put(generic_handler)
                .delete(generic_handler),
        )
        .route(
            "/admin/realms/{realm}/authentication/executions/{execution}/config",
            axum::routing::post(create_config_handler),
        )
        .route(
            "/admin/realms/{realm}/authentication/executions",
            axum::routing::post(create_execution_handler),
        )
        .route(
            "/admin/realms/{realm}/roles/{name}",
            axum::routing::get(
                |axum::extract::Path((_realm, name)): axum::extract::Path<(String, String)>| async move {
                    Json(serde_json::json!({"id": format!("{}-id", name), "name": name}))
                },
            ),
        )
        .route(
            "/admin/realms/{realm}/groups/{id}/children",
            axum::routing::get(|| async { Json(serde_json::json!([])) }),
        )
        .route(
            "/admin/realms/{realm}/users/{id}/groups",
            axum::routing::get(|| async { Json(serde_json::json!([])) }),
        )
        .route(
            "/admin/realms/{realm}/users/{id}/role-mappings",
            axum::routing::get(|| async { Json(serde_json::json!({})) }),
        )
        .route(
            "/admin/realms/{realm}/authentication/executions/{execution}",
            axum::routing::delete(generic_handler),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let port = addr.port();

    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    format!("http://127.0.0.1:{}", port)
}

async fn token_handler(axum::Form(payload): axum::Form<TokenRequest>) -> impl IntoResponse {
    let is_password_grant = payload.grant_type == "password"
        && payload.username.as_deref() == Some("admin")
        && payload.password.as_deref() == Some("admin");

    let is_client_credentials_grant = payload.grant_type == "client_credentials"
        && payload.client_id == "admin-cli"
        && payload.client_secret.as_deref() == Some("secret");

    if payload.username.as_deref() == Some("bad_json") {
        return (
            StatusCode::OK,
            Json(serde_json::json!({
                "not_an_access_token": "something"
            })),
        );
    }

    if is_password_grant || is_client_credentials_grant {
        (
            StatusCode::OK,
            Json(serde_json::json!({
                "access_token": "mock_token",
                "expires_in": 300
            })),
        )
    } else {
        (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({
                "error": "invalid_grant",
                "error_description": "Invalid user credentials"
            })),
        )
    }
}

async fn create_realm_handler(Json(_body): Json<serde_json::Value>) -> impl IntoResponse {
    StatusCode::CREATED
}

async fn get_realm_handler(
    axum::extract::Path(realm): axum::extract::Path<String>,
) -> impl IntoResponse {
    if realm == "error-realm" {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": "Internal Server Error"})),
        );
    }
    let display_name = if realm == "test-realm" {
        "Test Realm".to_string()
    } else {
        format!("{} Realm", realm)
    };

    if realm == "test-realm" || realm == "master" {
        (
            StatusCode::OK,
            Json(serde_json::json!({
                "realm": realm,
                "enabled": true,
                "displayName": display_name
            })),
        )
    } else {
        (StatusCode::NOT_FOUND, Json(serde_json::json!({})))
    }
}

async fn get_clients_handler(
    axum::extract::Path(realm): axum::extract::Path<String>,
) -> impl IntoResponse {
    if realm == "error-realm" {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": "Internal Server Error"})),
        );
    }
    if realm == "test-realm" {
        (
            StatusCode::OK,
            Json(serde_json::json!([
                {
                    "id": "1",
                    "clientId": "client-1",
                    "name": "Client 1",
                    "enabled": true,
                    "secret": "client-1-secret"
                },
                {
                    "id": "2",
                    "clientId": "client-2",
                    "enabled": false
                }
            ])),
        )
    } else {
        (StatusCode::OK, Json(serde_json::json!([])))
    }
}

async fn get_client_scopes_handler(
    axum::extract::Path(realm): axum::extract::Path<String>,
) -> impl IntoResponse {
    if realm == "error-realm" {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": "Internal Server Error"})),
        );
    }
    if realm == "test-realm" {
        (
            StatusCode::OK,
            Json(serde_json::json!([
                { "id": "scope1", "name": "scope-1", "protocol": "openid-connect" }
            ])),
        )
    } else {
        (StatusCode::OK, Json(serde_json::json!([])))
    }
}

async fn get_idps_handler(
    axum::extract::Path(realm): axum::extract::Path<String>,
) -> impl IntoResponse {
    if realm == "error-realm" {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": "Internal Server Error"})),
        );
    }
    if realm == "test-realm" {
        (
            StatusCode::OK,
            Json(serde_json::json!([
                {
                    "internalId": "idp-1",
                    "alias": "google",
                    "providerId": "google",
                    "enabled": true,
                    "config": {
                        "clientSecret": "idp-secret"
                    }
                }
            ])),
        )
    } else {
        (StatusCode::OK, Json(serde_json::json!([])))
    }
}

async fn get_groups_handler(
    axum::extract::Path(realm): axum::extract::Path<String>,
) -> impl IntoResponse {
    if realm == "error-realm" {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": "Internal Server Error"})),
        );
    }
    if realm == "test-realm" {
        (
            StatusCode::OK,
            Json(serde_json::json!([
                { "id": "g1", "name": "group-1", "path": "/group-1" }
            ])),
        )
    } else {
        (StatusCode::OK, Json(serde_json::json!([])))
    }
}

async fn get_users_handler(
    axum::extract::Path(realm): axum::extract::Path<String>,
) -> impl IntoResponse {
    if realm == "error-realm" {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": "Internal Server Error"})),
        );
    }
    if realm == "test-realm" {
        (
            StatusCode::OK,
            Json(serde_json::json!([
                { "id": "u1", "username": "user-1", "enabled": true }
            ])),
        )
    } else {
        (StatusCode::OK, Json(serde_json::json!([])))
    }
}

/// A flow as returned by `GET /authentication/flows` (executions in export format).
fn mock_flow(id: &str, alias: &str, with_config: bool) -> serde_json::Value {
    let mut first = serde_json::json!({
        "authenticator": "review-profile",
        "authenticatorFlow": false,
        "autheticatorFlow": false,
        "requirement": "REQUIRED",
        "priority": 1,
        "userSetupAllowed": false
    });
    if with_config {
        first["authenticatorConfig"] = serde_json::json!("review profile config");
    }
    serde_json::json!({
        "id": id,
        "alias": alias,
        "providerId": "basic-flow",
        "topLevel": true,
        "builtIn": false,
        "authenticationExecutions": [
            first,
            {
                "authenticator": "another-authenticator",
                "authenticatorFlow": false,
                "autheticatorFlow": false,
                "requirement": "REQUIRED",
                "priority": 2,
                "userSetupAllowed": false
            }
        ]
    })
}

async fn get_flow_by_id_handler(
    axum::extract::Path((realm, id)): axum::extract::Path<(String, String)>,
) -> impl IntoResponse {
    let alias = match id.as_str() {
        "f1" => "flow-1",
        "f2" => "flow-2",
        "f3" => "flow-3",
        _ => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({"error": "Could not find flow by id"})),
            );
        }
    };
    (
        StatusCode::OK,
        Json(mock_flow(&id, alias, realm == "test-realm")),
    )
}

async fn create_execution_handler(
    axum::extract::Path(realm): axum::extract::Path<String>,
) -> impl IntoResponse {
    (
        StatusCode::CREATED,
        [(
            axum::http::header::LOCATION,
            format!(
                "http://localhost/admin/realms/{}/authentication/executions/new-exec",
                realm
            ),
        )],
    )
}

async fn get_flows_handler(
    axum::extract::Path(realm): axum::extract::Path<String>,
) -> impl IntoResponse {
    if realm == "error-realm" {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": "Internal Server Error"})),
        );
    }
    if realm == "test-realm" {
        (
            StatusCode::OK,
            Json(serde_json::json!([mock_flow("f1", "flow-1", true)])),
        )
    } else if realm == "cache-realm" {
        (
            StatusCode::OK,
            Json(serde_json::json!([
                mock_flow("f1", "flow-1", false),
                mock_flow("f2", "flow-2", false),
                mock_flow("f3", "flow-3", false)
            ])),
        )
    } else {
        (StatusCode::OK, Json(serde_json::json!([])))
    }
}

async fn get_required_actions_handler(
    axum::extract::Path(realm): axum::extract::Path<String>,
) -> impl IntoResponse {
    if realm == "error-realm" {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": "Internal Server Error"})),
        );
    }
    if realm == "test-realm" {
        (
            StatusCode::OK,
            Json(serde_json::json!([
                { "alias": "action-1", "name": "Action 1", "providerId": "action-provider", "enabled": true }
            ])),
        )
    } else {
        (StatusCode::OK, Json(serde_json::json!([])))
    }
}

async fn get_components_handler(
    axum::extract::Path(realm): axum::extract::Path<String>,
) -> impl IntoResponse {
    if realm == "error-realm" {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": "Internal Server Error"})),
        );
    }
    if realm == "test-realm" {
        (
            StatusCode::OK,
            Json(serde_json::json!([
                { "id": "c1", "name": "component-1", "providerId": "ldap", "providerType": "org.keycloak.storage.UserStorageProvider", "parentId": "test-realm" },
                { "id": "new-component-id", "name": "new-component", "providerId": "ldap", "providerType": "org.keycloak.storage.UserStorageProvider", "parentId": "test-realm" },
                { "id": "rsa-generated-id", "name": "rsa-generated", "providerId": "rsa-generated", "providerType": "org.keycloak.keys.KeyProvider", "parentId": "test-realm" }
            ])),
        )
    } else {
        (StatusCode::OK, Json(serde_json::json!([])))
    }
}

async fn get_realms_handler() -> impl IntoResponse {
    (
        StatusCode::OK,
        Json(serde_json::json!([
            {
                "realm": "master",
                "enabled": true
            },
            {
                "realm": "test-realm",
                "enabled": true
            }
        ])),
    )
}

async fn get_keys_handler(
    axum::extract::Path(realm): axum::extract::Path<String>,
) -> impl IntoResponse {
    if realm == "error-realm" {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": "Internal Server Error"})),
        );
    }
    if realm == "test-realm" {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        (
            StatusCode::OK,
            Json(serde_json::json!({
                "keys": [
                    {
                        "kid": "key-1",
                        "type": "RSA",
                        "algorithm": "RS256",
                        "publicKey": "pubkey",
                        "status": "ACTIVE",
                        "providerId": "rsa-1",
                        "validTo": now + 100000 // 100 seconds from now, will trigger warning
                    }
                ]
            })),
        )
    } else {
        (StatusCode::OK, Json(serde_json::json!({"keys": []})))
    }
}

async fn generic_handler() -> impl IntoResponse {
    StatusCode::NO_CONTENT
}

async fn get_roles_handler(
    axum::extract::Path(realm): axum::extract::Path<String>,
) -> impl IntoResponse {
    if realm == "error-realm" {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": "Internal Server Error"})),
        );
    }
    if realm == "test-realm" {
        (
            StatusCode::OK,
            Json(serde_json::json!([
                {
                    "id": "r1",
                    "name": "role-1",
                    "description": "Role 1"
                },
                {
                    "id": "r2",
                    "name": "role-2"
                }
            ])),
        )
    } else {
        (StatusCode::OK, Json(serde_json::json!([])))
    }
}

async fn get_flow_executions_handler(
    axum::extract::Path((realm, flow)): axum::extract::Path<(String, String)>,
) -> impl IntoResponse {
    if realm == "test-realm" && flow == "flow-1" {
        (
            StatusCode::OK,
            Json(serde_json::json!([
                {
                    "id": "exec-1",
                    "providerId": "review-profile",
                    "displayName": "Review Profile",
                    "alias": "review profile config",
                    "authenticationConfig": "config-1",
                    "requirement": "REQUIRED",
                    "priority": 1,
                    "level": 0,
                    "index": 0
                },
                {
                    "id": "exec-2",
                    "providerId": "another-authenticator",
                    "displayName": "Another Authenticator",
                    "requirement": "REQUIRED",
                    "priority": 2,
                    "level": 0,
                    "index": 1
                }
            ])),
        )
    } else if realm == "cache-realm" && (flow == "flow-1" || flow == "flow-2" || flow == "flow-3") {
        (
            StatusCode::OK,
            Json(serde_json::json!([
                {
                    "id": "exec-3",
                    "providerId": "review-profile",
                    "displayName": "Review Profile",
                    "requirement": "REQUIRED",
                    "priority": 1,
                    "level": 0,
                    "index": 0
                },
                {
                    "id": "exec-4",
                    "providerId": "another-authenticator",
                    "displayName": "Another Authenticator",
                    "requirement": "REQUIRED",
                    "priority": 2,
                    "level": 0,
                    "index": 1
                }
            ])),
        )
    } else {
        (StatusCode::OK, Json(serde_json::json!([])))
    }
}

async fn get_config_handler(
    axum::extract::Path((realm, id)): axum::extract::Path<(String, String)>,
) -> impl IntoResponse {
    if realm == "test-realm" && id == "config-1" {
        (
            StatusCode::OK,
            Json(serde_json::json!({
                "id": "config-1",
                "alias": "review profile config",
                "config": {
                    "loa-condition-level": "4"
                }
            })),
        )
    } else {
        (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "not found"})),
        )
    }
}

async fn create_config_handler(
    axum::extract::Path((realm, exec_id)): axum::extract::Path<(String, String)>,
    axum::Json(body): axum::Json<serde_json::Value>,
) -> impl IntoResponse {
    if (realm == "test-realm" || realm == "cache-realm")
        && (exec_id == "exec-1"
            || exec_id == "exec-2"
            || exec_id == "exec-3"
            || exec_id == "exec-4")
    {
        let mut response_body = body;
        let config_id = if exec_id == "exec-1" || exec_id == "exec-3" {
            "config-1"
        } else {
            "config-2"
        };
        if let Some(obj) = response_body.as_object_mut() {
            obj.insert("id".to_string(), serde_json::json!(config_id));
        }
        // Keycloak answers 201 with the new ID in the Location header
        (
            StatusCode::CREATED,
            [(
                axum::http::header::LOCATION,
                format!(
                    "http://localhost/admin/realms/{}/authentication/config/{}",
                    realm, config_id
                ),
            )],
            Json(response_body),
        )
            .into_response()
    } else {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "bad request"})),
        )
            .into_response()
    }
}

async fn get_single_client_handler(
    axum::extract::Path((_realm, id)): axum::extract::Path<(String, String)>,
) -> impl IntoResponse {
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "id": id,
            "clientId": format!("client-{}", id),
            "name": format!("Enriched Client {}", id),
            "enabled": true,
            "secret": "enriched-client-secret"
        })),
    )
}

async fn get_single_component_handler(
    axum::extract::Path((_realm, id)): axum::extract::Path<(String, String)>,
) -> impl IntoResponse {
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "id": id,
            "name": id,
            "providerId": "ldap",
            "providerType": "org.keycloak.storage.UserStorageProvider",
            "parentId": "test-realm",
            "config": {
                "priority": ["1"]
            }
        })),
    )
}
