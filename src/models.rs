#![allow(missing_docs)]
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;

/// Helper trait to convert various string-like types to an optional string slice.
pub trait ToOptionString {
    /// Converts the type to an Option containing a string slice.
    fn to_option_string(&self) -> Option<&str>;
}

impl ToOptionString for String {
    fn to_option_string(&self) -> Option<&str> {
        Some(self.as_str())
    }
}

impl ToOptionString for Option<String> {
    fn to_option_string(&self) -> Option<&str> {
        self.as_deref()
    }
}

/// Helper trait to assign string values to string-like optional fields.
pub trait FromOptionString {
    /// Sets the value from an optional string.
    fn set_from_option_string(&mut self, val: Option<String>);
}

impl FromOptionString for String {
    fn set_from_option_string(&mut self, val: Option<String>) {
        if let Some(v) = val {
            *self = v;
        }
    }
}

impl FromOptionString for Option<String> {
    fn set_from_option_string(&mut self, val: Option<String>) {
        if val.is_some() {
            *self = val;
        }
    }
}

/// Common trait for all Keycloak resource representations.
///
/// Defines API endpoints, identification keys, and path formatting logic.
pub trait KeycloakResource {
    /// Relative URL API path on the Keycloak server.
    const API_PATH: &'static str;
    /// Relative local directory name inside the workspace.
    const DIR_NAME: &'static str = Self::API_PATH;
    /// Gets the unique ID of the resource, if available.
    fn get_id(&self) -> Option<&str>;
    /// Sets the unique ID of the resource.
    fn set_id(&mut self, id: Option<String>);
    /// Gets the unique identity string (e.g. name or clientId) used for comparing local vs remote.
    fn get_identity(&self) -> Option<String>;
    /// Gets the display name of the resource.
    fn get_name(&self) -> String;
    /// Formats the API endpoint path for a specific resource ID.
    fn object_path(id: &str) -> String {
        format!("{}/{}", Self::API_PATH, id)
    }
    /// Gets the local filename without extension.
    fn get_filename(&self) -> String {
        self.get_name()
    }
    /// Returns true if the resource requires/has a server-assigned ID.
    fn has_id(&self) -> bool {
        false
    }
    /// Clears read-only or server-assigned metadata fields prior to export.
    fn clear_metadata(&mut self) {}
    /// True if Keycloak's update endpoint leaves fields omitted from the body unchanged
    /// (verified against Keycloak 24.0 to 26.8.2). Roles, groups and identity providers instead reset
    /// omitted fields, so a partial local file there really removes values.
    const PARTIAL_UPDATES: bool = false;
}

/// Metadata attributes for resolving and formatting secrets of a resource.
pub trait ResourceMeta {
    /// Human-readable label for the resource (e.g. "Client").
    const LABEL: &'static str;
    /// Prefix prefix used when masking credentials of this resource.
    const SECRET_PREFIX: &'static str;
}

macro_rules! impl_keycloak_resource {
    (
        $type:ty,
        api_path = $api_path:expr,
        $(dir_name = $dir_name:expr,)?
        $(id_field = $id_field:ident,)?
        identity = |$id_self:ident| $id_expr:expr,
        name = |$name_self:ident| $name_expr:expr
        $(, has_id = |$has_id_self:ident| $has_id_expr:expr)?
        $(, clear_metadata = |$clear_self:ident| $clear_expr:block)?
        $(, get_filename = |$filename_self:ident| $filename_expr:expr)?
        $(, object_path = |$obj_id:ident| $obj_path_expr:expr)?
        $(, partial_updates = $partial:expr)?
    ) => {
        impl KeycloakResource for $type {
            const API_PATH: &'static str = $api_path;
            $(const DIR_NAME: &'static str = $dir_name;)?
            $(const PARTIAL_UPDATES: bool = $partial;)?

            fn get_id(&self) -> Option<&str> {
                None $( .or(self.$id_field.to_option_string()) )?
            }

            fn set_id(&mut self, id: Option<String>) {
                let _ = &id;
                $( self.$id_field.set_from_option_string(id); )?
            }

            fn get_identity(&$id_self) -> Option<String> { ($id_expr).map(|s| s.to_string()) }
            fn get_name(&$name_self) -> String { ($name_expr).to_string() }

            $(fn has_id(&$has_id_self) -> bool { $has_id_expr })?
            $(fn clear_metadata(&mut $clear_self) $clear_expr)?
            $(fn get_filename(&$filename_self) -> String { $filename_expr })?
            $(fn object_path($obj_id: &str) -> String { $obj_path_expr })?
        }
    };
}

macro_rules! impl_resource_meta {
    ($type:ty, label = $label:expr, secret_prefix = $secret_prefix:expr) => {
        impl ResourceMeta for $type {
            const LABEL: &'static str = $label;
            const SECRET_PREFIX: &'static str = $secret_prefix;
        }
    };
}

#[derive(Serialize, Deserialize, Clone)]
pub struct RealmRepresentation {
    pub realm: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(rename = "displayName", skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(flatten)]
    pub extra: HashMap<String, Value>,
}

/// Realm keys Keycloak 24-25 include in `GET /realms/{realm}` although kaji manages them in their
/// own directories (`identity-providers/`). Keycloak 26 no longer returns them.
pub const REALM_KEYS_MANAGED_ELSEWHERE: &[&str] = &["identityProviders", "identityProviderMappers"];

impl std::fmt::Debug for RealmRepresentation {
    /// `extra` holds the whole realm (including e.g. `smtpServer.password`): only list its keys.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut keys: Vec<&String> = self.extra.keys().collect();
        keys.sort();
        f.debug_struct("RealmRepresentation")
            .field("realm", &self.realm)
            .field("enabled", &self.enabled)
            .field("display_name", &self.display_name)
            .field("extra_keys", &keys)
            .finish()
    }
}

impl_keycloak_resource!(
    RealmRepresentation,
    api_path = "realms",
    id_field = realm,
    identity = |self| Some(self.realm.as_str()),
    name = |self| self.realm.as_str(),
    clear_metadata = |self| {
        self.extra.remove("id");
    },
    partial_updates = true
);

impl_resource_meta!(
    RealmRepresentation,
    label = "realm",
    secret_prefix = "realm"
);

#[derive(Serialize, Deserialize, Clone)]
pub struct IdentityProviderRepresentation {
    #[serde(rename = "internalId", skip_serializing_if = "Option::is_none")]
    pub internal_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    #[serde(rename = "providerId", skip_serializing_if = "Option::is_none")]
    pub provider_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(
        rename = "updateProfileFirstLoginMode",
        skip_serializing_if = "Option::is_none"
    )]
    pub update_profile_first_login_mode: Option<String>,
    #[serde(rename = "trustEmail", skip_serializing_if = "Option::is_none")]
    pub trust_email: Option<bool>,
    #[serde(rename = "storeToken", skip_serializing_if = "Option::is_none")]
    pub store_token: Option<bool>,
    #[serde(
        rename = "addReadTokenRoleOnCreate",
        skip_serializing_if = "Option::is_none"
    )]
    pub add_read_token_role_on_create: Option<bool>,
    #[serde(
        rename = "authenticateByDefault",
        skip_serializing_if = "Option::is_none"
    )]
    pub authenticate_by_default: Option<bool>,
    #[serde(rename = "linkOnly", skip_serializing_if = "Option::is_none")]
    pub link_only: Option<bool>,
    #[serde(
        rename = "firstBrokerLoginFlowAlias",
        skip_serializing_if = "Option::is_none"
    )]
    pub first_broker_login_flow_alias: Option<String>,
    #[serde(
        rename = "postBrokerLoginFlowAlias",
        skip_serializing_if = "Option::is_none"
    )]
    pub post_broker_login_flow_alias: Option<String>,
    #[serde(rename = "displayName", skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config: Option<HashMap<String, String>>,
    #[serde(flatten)]
    pub extra: HashMap<String, Value>,
}

impl std::fmt::Debug for IdentityProviderRepresentation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentityProviderRepresentation")
            .field("internal_id", &self.internal_id)
            .field("alias", &self.alias)
            .field("provider_id", &self.provider_id)
            .field("enabled", &self.enabled)
            .field(
                "update_profile_first_login_mode",
                &self.update_profile_first_login_mode,
            )
            .field("trust_email", &self.trust_email)
            .field("store_token", &self.store_token)
            .field(
                "add_read_token_role_on_create",
                &self.add_read_token_role_on_create,
            )
            .field("authenticate_by_default", &self.authenticate_by_default)
            .field("link_only", &self.link_only)
            .field(
                "first_broker_login_flow_alias",
                &self.first_broker_login_flow_alias,
            )
            .field(
                "post_broker_login_flow_alias",
                &self.post_broker_login_flow_alias,
            )
            .field("display_name", &self.display_name)
            .field("config", &self.config.as_ref().map(|_| "********"))
            .field("extra", &self.extra)
            .finish()
    }
}

impl_keycloak_resource!(
    IdentityProviderRepresentation,
    api_path = "identity-provider/instances",
    dir_name = "identity-providers",
    id_field = internal_id,
    identity = |self| self.alias.as_deref().or(self.internal_id.as_deref()),
    name = |self| self.alias.as_deref().unwrap_or("unknown"),
    has_id = |self| self.internal_id.is_some(),
    clear_metadata = |self| {
        self.internal_id = None;
        // Computed by Keycloak 26.5+ from the provider (`USER_AUTHENTICATION`, ...).
        self.extra.remove("types");
    }
);

impl_resource_meta!(
    IdentityProviderRepresentation,
    label = "identity providers",
    secret_prefix = "idp"
);

#[derive(Serialize, Deserialize, Clone)]
pub struct ClientRepresentation {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(rename = "clientId", skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    #[serde(rename = "redirectUris", skip_serializing_if = "Option::is_none")]
    pub redirect_uris: Option<Vec<String>>,
    #[serde(rename = "webOrigins", skip_serializing_if = "Option::is_none")]
    pub web_origins: Option<Vec<String>>,
    #[serde(rename = "publicClient", skip_serializing_if = "Option::is_none")]
    pub public_client: Option<bool>,
    #[serde(rename = "bearerOnly", skip_serializing_if = "Option::is_none")]
    pub bearer_only: Option<bool>,
    #[serde(
        rename = "serviceAccountsEnabled",
        skip_serializing_if = "Option::is_none"
    )]
    pub service_accounts_enabled: Option<bool>,
    #[serde(flatten)]
    pub extra: HashMap<String, Value>,
}

impl std::fmt::Debug for ClientRepresentation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientRepresentation")
            .field("id", &self.id)
            .field("client_id", &self.client_id)
            .field("secret", &self.secret.as_ref().map(|_| "********"))
            .field("name", &self.name)
            .field("description", &self.description)
            .field("enabled", &self.enabled)
            .field("protocol", &self.protocol)
            .field("redirect_uris", &self.redirect_uris)
            .field("web_origins", &self.web_origins)
            .field("public_client", &self.public_client)
            .field("bearer_only", &self.bearer_only)
            .field("service_accounts_enabled", &self.service_accounts_enabled)
            .field("extra", &"********")
            .finish()
    }
}

impl_keycloak_resource!(
    ClientRepresentation,
    api_path = "clients",
    id_field = id,
    identity = |self| self.client_id.as_deref().or(self.id.as_deref()),
    name = |self| self
        .client_id
        .as_deref()
        .or(self.name.as_deref())
        .unwrap_or("unknown"),
    has_id = |self| self.id.is_some(),
    clear_metadata = |self| {
        self.extra.remove("access");
        self.id = None;
    },
    partial_updates = true
);

impl ClientRepresentation {
    /// The client ID, or `unknown` (for messages).
    pub fn get_client_id_or_unknown(&self) -> &str {
        self.client_id.as_deref().unwrap_or("unknown")
    }
}

impl_resource_meta!(
    ClientRepresentation,
    label = "clients",
    secret_prefix = "client"
);

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct RoleRepresentation {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(rename = "containerId", skip_serializing_if = "Option::is_none")]
    pub container_id: Option<String>,
    #[serde(default)]
    pub composite: bool,
    #[serde(rename = "clientRole", default)]
    pub client_role: bool,
    #[serde(flatten)]
    pub extra: HashMap<String, Value>,
}

impl_keycloak_resource!(
    RoleRepresentation,
    api_path = "roles",
    id_field = id,
    identity = |self| Some(self.name.as_str()).or(self.id.as_deref()),
    name = |self| self.name.as_str(),
    has_id = |self| self.id.is_some(),
    clear_metadata = |self| {
        self.id = None;
        self.container_id = None;
    },
    object_path = |id| format!("roles-by-id/{}", id)
);

impl_resource_meta!(RoleRepresentation, label = "roles", secret_prefix = "role");

/// Client role mappings of one client (`GET .../role-mappings`).
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct ClientMappingsRepresentation {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
    #[serde(default)]
    pub mappings: Vec<RoleRepresentation>,
}

/// Direct role mappings of a user or group (`GET .../role-mappings`).
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct MappingsRepresentation {
    #[serde(rename = "realmMappings", default)]
    pub realm_mappings: Vec<RoleRepresentation>,
    /// Keyed by client ID.
    #[serde(rename = "clientMappings", default)]
    pub client_mappings: HashMap<String, ClientMappingsRepresentation>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ClientScopeRepresentation {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attributes: Option<HashMap<String, String>>,
    #[serde(flatten)]
    pub extra: HashMap<String, Value>,
}

impl_keycloak_resource!(
    ClientScopeRepresentation,
    api_path = "client-scopes",
    id_field = id,
    identity = |self| self.name.as_deref().or(self.id.as_deref()),
    name = |self| self.name.as_deref().unwrap_or("unknown"),
    has_id = |self| self.id.is_some(),
    clear_metadata = |self| {
        self.id = None;
    },
    partial_updates = true
);

impl_resource_meta!(
    ClientScopeRepresentation,
    label = "client scopes",
    secret_prefix = "client_scope"
);

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct GroupRepresentation {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(rename = "subGroups", skip_serializing_if = "Option::is_none")]
    pub sub_groups: Option<Vec<GroupRepresentation>>,
    #[serde(flatten)]
    pub extra: HashMap<String, Value>,
}

impl_keycloak_resource!(
    GroupRepresentation,
    api_path = "groups",
    id_field = id,
    identity = |self| self
        .path
        .as_deref()
        .map(|p| p.trim_start_matches('/'))
        .or(self.id.as_deref())
        .or(self.name.as_deref().map(|n| n.trim_start_matches('/'))),
    name = |self| self
        .name
        .as_deref()
        .or_else(|| self.path.as_deref().map(|p| p.trim_start_matches('/')))
        .unwrap_or("unknown"),
    has_id = |self| self.id.is_some(),
    clear_metadata = |self| {
        self.clear_server_fields();
    },
    get_filename = |self| format!(
        "{}-{}",
        self.get_name(),
        self.id.as_deref().unwrap_or("unknown")
    )
);

impl GroupRepresentation {
    /// The group name, or `unknown` (for messages).
    pub fn get_name_or_unknown(&self) -> &str {
        self.name.as_deref().unwrap_or("unknown")
    }

    /// Removes server-assigned and derived fields, recursively for sub-groups.
    pub fn clear_server_fields(&mut self) {
        self.id = None;
        self.path = None;
        for key in ["access", "subGroupCount", "parentId"] {
            self.extra.remove(key);
        }
        if let Some(children) = self.sub_groups.as_mut() {
            for child in children {
                child.clear_server_fields();
            }
        }
    }
}

impl_resource_meta!(
    GroupRepresentation,
    label = "groups",
    secret_prefix = "group"
);

#[derive(Serialize, Deserialize, Clone)]
pub struct CredentialRepresentation {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub type_: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub temporary: Option<bool>,
    #[serde(flatten)]
    pub extra: HashMap<String, Value>,
}

impl std::fmt::Debug for CredentialRepresentation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialRepresentation")
            .field("id", &self.id)
            .field("type", &self.type_)
            .field("value", &self.value.as_ref().map(|_| "********"))
            .field("temporary", &self.temporary)
            .field("extra", &self.extra)
            .finish()
    }
}

#[derive(Serialize, Deserialize, Clone)]
pub struct UserRepresentation {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(rename = "firstName", skip_serializing_if = "Option::is_none")]
    pub first_name: Option<String>,
    #[serde(rename = "lastName", skip_serializing_if = "Option::is_none")]
    pub last_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(rename = "emailVerified", skip_serializing_if = "Option::is_none")]
    pub email_verified: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credentials: Option<Vec<CredentialRepresentation>>,
    #[serde(flatten)]
    pub extra: HashMap<String, Value>,
}

impl std::fmt::Debug for UserRepresentation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserRepresentation")
            .field("id", &self.id)
            .field("username", &self.username)
            .field("enabled", &self.enabled)
            .field("first_name", &self.first_name)
            .field("last_name", &self.last_name)
            .field("email", &self.email)
            .field("email_verified", &self.email_verified)
            .field(
                "credentials",
                &self.credentials.as_ref().map(|_| "********"),
            )
            .field("extra", &self.extra)
            .finish()
    }
}

impl_keycloak_resource!(
    UserRepresentation,
    api_path = "users",
    id_field = id,
    identity = |self| self.username.as_deref().or(self.id.as_deref()),
    name = |self| self.username.as_deref().unwrap_or("unknown"),
    has_id = |self| self.id.is_some(),
    clear_metadata = |self| {
        self.extra.remove("access");
        self.extra.remove("createdTimestamp");
        self.id = None;
    },
    partial_updates = true
);

impl_resource_meta!(UserRepresentation, label = "users", secret_prefix = "user");

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct AuthenticationExecutionExportRepresentation {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authenticator: Option<String>,
    #[serde(
        rename = "authenticatorConfig",
        skip_serializing_if = "Option::is_none"
    )]
    pub authenticator_config: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requirement: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub priority: Option<i32>,
    #[serde(
        rename = "authenticatorFlow",
        alias = "authenticationFlow",
        skip_serializing_if = "Option::is_none"
    )]
    pub authenticator_flow: Option<bool>,
    #[serde(rename = "flowAlias", skip_serializing_if = "Option::is_none")]
    pub flow_alias: Option<String>,
    #[serde(rename = "userSetupAllowed", skip_serializing_if = "Option::is_none")]
    pub user_setup_allowed: Option<bool>,
    #[serde(flatten, deserialize_with = "without_misspelled_flow_flag")]
    pub extra: HashMap<String, Value>,
}

/// Keycloak returns a misspelled duplicate of `authenticatorFlow` (`autheticatorFlow`) on every
/// execution; drop it so it never ends up in local files or diffs.
fn without_misspelled_flow_flag<'de, D>(deserializer: D) -> Result<HashMap<String, Value>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let mut map = HashMap::<String, Value>::deserialize(deserializer)?;
    map.remove("autheticatorFlow");
    Ok(map)
}

impl AuthenticationExecutionExportRepresentation {
    /// Returns true if this execution runs a sub-flow rather than an authenticator.
    pub fn is_subflow(&self) -> bool {
        self.authenticator_flow == Some(true) || self.flow_alias.is_some()
    }
}

/// Row returned by `GET /authentication/flows/{alias}/executions`.
///
/// Rows are flattened across nesting levels (`level` 0 = direct child of the flow). Unlike the
/// export format used in local files, the provider is `providerId`, the linked config is its ID
/// (`authenticationConfig`) and sub-flows are only identified by `displayName`/`flowId`.
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct AuthenticationExecutionInfoRepresentation {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requirement: Option<String>,
    #[serde(rename = "displayName", skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// Alias of the linked authenticator config.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    #[serde(rename = "providerId", skip_serializing_if = "Option::is_none")]
    pub provider_id: Option<String>,
    /// ID of the linked authenticator config.
    #[serde(
        rename = "authenticationConfig",
        skip_serializing_if = "Option::is_none"
    )]
    pub authentication_config: Option<String>,
    #[serde(rename = "authenticationFlow", skip_serializing_if = "Option::is_none")]
    pub authentication_flow: Option<bool>,
    #[serde(rename = "flowId", skip_serializing_if = "Option::is_none")]
    pub flow_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub level: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub index: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub priority: Option<i32>,
    #[serde(flatten)]
    pub extra: HashMap<String, Value>,
}

impl AuthenticationExecutionInfoRepresentation {
    /// Returns true if this row is a sub-flow execution.
    pub fn is_subflow(&self) -> bool {
        self.authentication_flow == Some(true)
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct AuthenticationFlowRepresentation {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(rename = "providerId", skip_serializing_if = "Option::is_none")]
    pub provider_id: Option<String>,
    #[serde(rename = "topLevel", skip_serializing_if = "Option::is_none")]
    pub top_level: Option<bool>,
    #[serde(rename = "builtIn", skip_serializing_if = "Option::is_none")]
    pub built_in: Option<bool>,
    #[serde(
        rename = "authenticationExecutions",
        skip_serializing_if = "Option::is_none"
    )]
    pub authentication_executions: Option<Vec<AuthenticationExecutionExportRepresentation>>,
    #[serde(flatten)]
    pub extra: HashMap<String, Value>,
}

impl AuthenticationFlowRepresentation {
    pub fn subflow_aliases(&self) -> Vec<String> {
        let mut subflows = Vec::new();
        if let Some(execs) = &self.authentication_executions {
            for alias in execs.iter().filter_map(|e| e.flow_alias.as_deref()) {
                if !subflows.iter().any(|s| s == alias) {
                    subflows.push(alias.to_string());
                }
            }
        }
        subflows
    }

    pub fn is_subflow(&self) -> bool {
        self.top_level == Some(false)
    }
}

impl_keycloak_resource!(
    AuthenticationFlowRepresentation,
    api_path = "authentication/flows",
    dir_name = "authentication-flows",
    id_field = id,
    identity = |self| self.alias.as_deref().or(self.id.as_deref()),
    name = |self| self.alias.as_deref().unwrap_or("unknown"),
    has_id = |self| self.id.is_some(),
    clear_metadata = |self| {
        self.id = None;
    }
);

impl_resource_meta!(
    AuthenticationFlowRepresentation,
    label = "authentication flows",
    secret_prefix = "flow"
);

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct RequiredActionProviderRepresentation {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(rename = "providerId", skip_serializing_if = "Option::is_none")]
    pub provider_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(rename = "defaultAction", skip_serializing_if = "Option::is_none")]
    pub default_action: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub priority: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config: Option<HashMap<String, String>>,
    #[serde(flatten)]
    pub extra: HashMap<String, Value>,
}

impl_keycloak_resource!(
    RequiredActionProviderRepresentation,
    api_path = "authentication/required-actions",
    dir_name = "required-actions",
    id_field = alias,
    identity = |self| self.alias.as_deref(),
    name = |self| self.alias.as_deref().unwrap_or("unknown")
);

impl_resource_meta!(
    RequiredActionProviderRepresentation,
    label = "required actions",
    secret_prefix = "action"
);

#[derive(Serialize, Deserialize, Clone)]
pub struct ComponentRepresentation {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(rename = "providerId", skip_serializing_if = "Option::is_none")]
    pub provider_id: Option<String>,
    #[serde(rename = "providerType", skip_serializing_if = "Option::is_none")]
    pub provider_type: Option<String>,
    #[serde(rename = "parentId", skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
    #[serde(rename = "subType", skip_serializing_if = "Option::is_none")]
    pub sub_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config: Option<HashMap<String, Value>>,
    #[serde(flatten)]
    pub extra: HashMap<String, Value>,
}

impl std::fmt::Debug for ComponentRepresentation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ComponentRepresentation")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("provider_id", &self.provider_id)
            .field("provider_type", &self.provider_type)
            .field("parent_id", &self.parent_id)
            .field("sub_type", &self.sub_type)
            .field("config", &self.config.as_ref().map(|_| "********"))
            .field("extra", &self.extra)
            .finish()
    }
}

impl_keycloak_resource!(
    ComponentRepresentation,
    api_path = "components",
    id_field = id,
    identity = |self| self.id.as_deref().or(self.name.as_deref()),
    name = |self| self.name.as_deref().unwrap_or("unknown"),
    has_id = |self| self.id.is_some(),
    clear_metadata = |self| {
        self.id = None;
    },
    get_filename = |self| format!(
        "{}-{}",
        self.get_name(),
        self.id.as_deref().unwrap_or("unknown")
    )
);

impl_resource_meta!(
    ComponentRepresentation,
    label = "components",
    secret_prefix = "component"
);

#[derive(Serialize, Deserialize, Clone)]
pub struct AuthenticatorConfigRepresentation {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config: Option<HashMap<String, Value>>,
    #[serde(flatten)]
    pub extra: HashMap<String, Value>,
}

impl std::fmt::Debug for AuthenticatorConfigRepresentation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthenticatorConfigRepresentation")
            .field("id", &self.id)
            .field("alias", &self.alias)
            .field("config", &self.config.as_ref().map(|_| "********"))
            .field("extra", &self.extra)
            .finish()
    }
}

impl_keycloak_resource!(
    AuthenticatorConfigRepresentation,
    api_path = "authentication/config",
    dir_name = "authenticator-configs",
    id_field = id,
    identity = |self| self.alias.as_deref(),
    name = |self| self.alias.as_deref().unwrap_or("unknown"),
    has_id = |self| self.id.is_some(),
    clear_metadata = |self| {
        self.id = None;
    },
    get_filename = |self| format!(
        "{}-{}",
        self.get_name(),
        self.id.as_deref().unwrap_or("unknown")
    )
);

impl_resource_meta!(
    AuthenticatorConfigRepresentation,
    label = "authenticator configs",
    secret_prefix = "authenticatorconfig"
);

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct KeyMetadataRepresentation {
    #[serde(rename = "providerId")]
    pub provider_id: Option<String>,
    #[serde(rename = "providerPriority")]
    pub provider_priority: Option<i64>,
    pub kid: Option<String>,
    pub status: Option<String>,
    #[serde(rename = "type")]
    pub key_type: Option<String>,
    pub algorithm: Option<String>,
    #[serde(rename = "publicKey")]
    pub public_key: Option<String>,
    pub certificate: Option<String>,
    #[serde(rename = "use")]
    pub use_: Option<String>,
    #[serde(rename = "validTo")]
    pub valid_to: Option<i64>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct KeysMetadataRepresentation {
    pub active: Option<HashMap<String, String>>,
    pub keys: Option<Vec<KeyMetadataRepresentation>>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::de::DeserializeOwned;
    use serde_json::json;

    fn test_serialize_deserialize<T: Serialize + DeserializeOwned>(obj: &T) -> (Value, T) {
        let json_str = serde_json::to_string(obj).expect("Failed to serialize object");
        let json_val: Value = serde_json::from_str(&json_str).expect("Failed to parse json");
        let deserialized: T =
            serde_json::from_str(&json_str).expect("Failed to deserialize object");
        (json_val, deserialized)
    }

    #[test]
    fn test_realm_serialization() {
        let mut extra = HashMap::new();
        extra.insert("someExtraField".to_string(), json!("someValue"));

        let realm = RealmRepresentation {
            realm: "myrealm".to_string(),
            enabled: Some(true),
            display_name: Some("My Realm".to_string()),
            extra,
        };

        let (json_val, deserialized) = test_serialize_deserialize(&realm);

        assert_eq!(json_val["realm"], "myrealm");
        assert_eq!(json_val["displayName"], "My Realm");
        assert_eq!(json_val["someExtraField"], "someValue");

        assert_eq!(deserialized.realm, "myrealm");
        assert_eq!(deserialized.display_name, Some("My Realm".to_string()));
        assert_eq!(
            deserialized.extra.get("someExtraField"),
            Some(&json!("someValue"))
        );
    }

    #[test]
    fn test_identity_provider_serialization() {
        let idp = IdentityProviderRepresentation {
            internal_id: None,
            alias: Some("google".to_string()),
            provider_id: Some("google".to_string()),
            enabled: Some(true),
            update_profile_first_login_mode: Some("on".to_string()),
            trust_email: None,
            store_token: None,
            add_read_token_role_on_create: None,
            authenticate_by_default: None,
            link_only: None,
            first_broker_login_flow_alias: None,
            post_broker_login_flow_alias: None,
            display_name: None,
            config: None,
            extra: HashMap::new(),
        };

        let (json_val, deserialized) = test_serialize_deserialize(&idp);

        assert_eq!(json_val["providerId"], "google");
        assert_eq!(json_val["updateProfileFirstLoginMode"], "on");

        assert_eq!(
            deserialized.update_profile_first_login_mode,
            Some("on".to_string())
        );
    }

    #[test]
    fn test_client_serialization() {
        let client = ClientRepresentation {
            id: None,
            client_id: Some("my-client".to_string()),
            secret: None,
            name: None,
            description: None,
            enabled: None,
            protocol: None,
            redirect_uris: Some(vec!["http://localhost/*".to_string()]),
            web_origins: None,
            public_client: Some(true),
            bearer_only: None,
            service_accounts_enabled: None,
            extra: HashMap::new(),
        };

        let (json_val, deserialized) = test_serialize_deserialize(&client);

        assert_eq!(json_val["clientId"], "my-client");
        assert_eq!(json_val["publicClient"], true);
        assert_eq!(json_val["redirectUris"][0], "http://localhost/*");

        assert_eq!(deserialized.client_id, Some("my-client".to_string()));
        assert_eq!(
            deserialized.redirect_uris,
            Some(vec!["http://localhost/*".to_string()])
        );
    }

    #[test]
    fn test_role_serialization() {
        let role = RoleRepresentation {
            id: None,
            name: "admin".to_string(),
            description: None,
            container_id: Some("realm-id".to_string()),
            composite: false,
            client_role: true,
            extra: HashMap::new(),
        };

        let (json_val, deserialized) = test_serialize_deserialize(&role);

        assert_eq!(json_val["containerId"], "realm-id");
        assert_eq!(json_val["clientRole"], true);

        assert_eq!(deserialized.container_id, Some("realm-id".to_string()));
    }

    #[test]
    fn test_group_serialization() {
        let sub_group = GroupRepresentation {
            id: None,
            name: Some("subgroup".to_string()),
            path: None,
            sub_groups: None,
            extra: HashMap::new(),
        };

        let group = GroupRepresentation {
            id: None,
            name: Some("group".to_string()),
            path: None,
            sub_groups: Some(vec![sub_group]),
            extra: HashMap::new(),
        };

        let (json_val, deserialized) = test_serialize_deserialize(&group);

        assert_eq!(json_val["subGroups"][0]["name"], "subgroup");

        assert_eq!(
            deserialized.sub_groups.expect("Failed to get sub_groups")[0].name,
            Some("subgroup".to_string())
        );
    }

    #[test]
    fn test_user_serialization() {
        let user = UserRepresentation {
            id: None,
            username: Some("jdoe".to_string()),
            enabled: None,
            first_name: Some("John".to_string()),
            last_name: Some("Doe".to_string()),
            email: None,
            email_verified: Some(true),
            credentials: None,
            extra: HashMap::new(),
        };

        let (json_val, deserialized) = test_serialize_deserialize(&user);

        assert_eq!(json_val["firstName"], "John");
        assert_eq!(json_val["lastName"], "Doe");
        assert_eq!(json_val["emailVerified"], true);

        assert_eq!(deserialized.first_name, Some("John".to_string()));
    }

    #[test]
    fn test_debug_implementations() {
        let mut config = HashMap::new();
        config.insert("clientSecret".to_string(), "sensitive".to_string());
        let idp = IdentityProviderRepresentation {
            internal_id: None,
            alias: Some("google".to_string()),
            provider_id: Some("google".to_string()),
            enabled: Some(true),
            update_profile_first_login_mode: None,
            trust_email: None,
            store_token: None,
            add_read_token_role_on_create: None,
            authenticate_by_default: None,
            link_only: None,
            first_broker_login_flow_alias: None,
            post_broker_login_flow_alias: None,
            display_name: None,
            config: Some(config),
            extra: HashMap::new(),
        };
        let debug_str = format!("{:?}", idp);
        assert!(debug_str.contains("********"));

        let cred = CredentialRepresentation {
            id: Some("id".to_string()),
            type_: Some("password".to_string()),
            value: Some("mypassword".to_string()),
            temporary: Some(false),
            extra: HashMap::new(),
        };
        assert!(format!("{:?}", cred).contains("********"));

        let mut comp_config = HashMap::new();
        comp_config.insert("secret".to_string(), serde_json::json!("sensitive"));
        let comp = ComponentRepresentation {
            id: Some("id".to_string()),
            name: Some("comp".to_string()),
            provider_id: Some("p".to_string()),
            provider_type: Some("t".to_string()),
            parent_id: None,
            sub_type: None,
            config: Some(comp_config),
            extra: HashMap::new(),
        };
        assert!(format!("{:?}", comp).contains("********"));
    }

    #[test]
    fn test_to_option_string() {
        let s = "test".to_string();
        assert_eq!(s.to_option_string(), Some("test"));

        let os: Option<String> = Some("test".to_string());
        assert_eq!(os.to_option_string(), Some("test"));

        let os_none: Option<String> = None;
        assert_eq!(os_none.to_option_string(), None);
    }

    #[test]
    fn test_from_option_string_for_string() {
        let mut s = "old".to_string();

        // Updating with Some should change the value
        s.set_from_option_string(Some("new".to_string()));
        assert_eq!(s, "new");

        // Updating with None should keep the existing value
        s.set_from_option_string(None);
        assert_eq!(s, "new");
    }

    #[test]
    fn test_from_option_string_for_option_string() {
        let mut os: Option<String> = Some("old".to_string());

        // Updating with Some should change the value
        os.set_from_option_string(Some("new".to_string()));
        assert_eq!(os, Some("new".to_string()));

        // Updating with None should keep the existing value
        os.set_from_option_string(None);
        assert_eq!(os, Some("new".to_string()));

        let mut os_none: Option<String> = None;

        // Updating None with Some should set the value
        os_none.set_from_option_string(Some("init".to_string()));
        assert_eq!(os_none, Some("init".to_string()));

        // Updating None with None should keep it None
        let mut os_none2: Option<String> = None;
        os_none2.set_from_option_string(None);
        assert_eq!(os_none2, None);
    }

    #[test]
    fn test_execution_drops_misspelled_flow_flag() {
        let exec: AuthenticationExecutionExportRepresentation = serde_json::from_value(json!({
            "authenticator": "auth-cookie",
            "authenticatorFlow": false,
            "autheticatorFlow": false,
            "custom": 1
        }))
        .unwrap();
        assert!(!exec.extra.contains_key("autheticatorFlow"));
        assert_eq!(exec.extra.get("custom"), Some(&json!(1)));
        assert!(!exec.is_subflow());
    }

    #[test]
    fn test_realm_debug_hides_extra_values() {
        let realm: RealmRepresentation = serde_json::from_value(json!({
            "realm": "r",
            "smtpServer": {"password": "smtp-secret"}
        }))
        .unwrap();
        let debug = format!("{:?}", realm);
        assert!(debug.contains("smtpServer"));
        assert!(!debug.contains("smtp-secret"));
    }

    #[test]
    fn test_key_metadata_use_field() {
        let key: KeyMetadataRepresentation =
            serde_json::from_value(json!({"kid": "k", "use": "SIG"})).unwrap();
        assert_eq!(key.use_.as_deref(), Some("SIG"));
        assert_eq!(serde_json::to_value(&key).unwrap()["use"], "SIG");
    }

    #[test]
    fn test_object_path() {
        assert_eq!(
            ClientRepresentation::object_path("123-abc"),
            "clients/123-abc"
        );
        assert_eq!(
            RoleRepresentation::object_path("456-def"),
            "roles-by-id/456-def"
        );
    }

    #[test]
    fn test_group_identity_normalization() {
        let remote_group = GroupRepresentation {
            id: Some("uuid-123".to_string()),
            name: Some("my-group".to_string()),
            path: Some("/my-group".to_string()),
            sub_groups: None,
            extra: HashMap::new(),
        };

        let local_group = GroupRepresentation {
            id: None,
            name: Some("my-group".to_string()),
            path: None,
            sub_groups: None,
            extra: HashMap::new(),
        };

        assert_eq!(remote_group.get_identity(), Some("my-group".to_string()));
        assert_eq!(local_group.get_identity(), Some("my-group".to_string()));
        assert_eq!(remote_group.get_identity(), local_group.get_identity());
        assert_eq!(remote_group.get_name(), "my-group");
        assert_eq!(local_group.get_name(), "my-group");
    }
}
