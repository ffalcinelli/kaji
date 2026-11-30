//! Migration rules: how workspace files change between Keycloak versions.
//!
//! Every rule mirrors what Keycloak's own database migration does to an existing realm when the
//! server is upgraded in place, so that a migrated workspace matches an upgraded server: after
//! `kaji migrate`, `kaji drift` against the upgraded server reports no change. Verified with
//! in-place upgrades on PostgreSQL (24.0 → 25.0, 24.0 → 26.8.2, 25.0 → 26.0, 26.0 → 26.8.2), and
//! `since` was bisected over 26.x releases. New realms sometimes get a change earlier than
//! upgraded ones (e.g. the browser flow's Organization sub-flow): `since` is the upgrade's.
//!
//! Rules are idempotent and only touch what a file declares: a file that already has the new
//! shape is left as is.

use crate::version::KeycloakVersion;
use serde_json::{Value, json};

/// Which workspace files a rule applies to (relative to a realm directory).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    /// `realm.yaml` / `realm.yml`.
    Realm,
    /// Resource files of a directory (e.g. `clients`).
    Dir(&'static str),
    /// Role files of a client (`clients/<clientId>/roles/`).
    ClientRoles(&'static str),
}

/// A change Keycloak made to existing configuration in version `since`.
pub struct Rule {
    /// Stable identifier, shown in `kaji migrate` output.
    pub id: &'static str,
    /// First Keycloak version with the change: the rule applies when migrating from a version
    /// before it to this version or later.
    pub since: KeycloakVersion,
    /// Files the rule applies to.
    pub target: Target,
    /// What the rule does and why.
    pub description: &'static str,
    /// Edits `file` (a base file or an overlay) and returns true if it changed. `context` is the
    /// resource the file describes (for an overlay: base merged with the overlay), used for
    /// conditions such as the client ID.
    pub apply: fn(file: &mut Value, context: &Value) -> bool,
}

/// Clients of the admin console and admin CLI, changed by Keycloak itself.
const ADMIN_CLIENTS: &[&str] = &["admin-cli", "security-admin-console"];

/// Every rule, ordered by version.
pub static RULES: &[Rule] = &[
    Rule {
        id: "basic-client-scope",
        since: KeycloakVersion::new(25, 0, 0),
        target: Target::Dir("clients"),
        description: "OpenID Connect clients (except bearer-only ones) get the new `basic` default client scope, which adds the `sub` and `auth_time` claims: without it, tokens lose `sub`",
        apply: basic_client_scope,
    },
    Rule {
        id: "realm-identity-providers",
        since: KeycloakVersion::new(26, 0, 0),
        target: Target::Realm,
        description: "Identity providers and their mappers are no longer part of the realm representation (they are managed in identity-providers/)",
        apply: realm_identity_providers,
    },
    Rule {
        id: "idp-hide-on-login",
        since: KeycloakVersion::new(26, 0, 0),
        target: Target::Dir("identity-providers"),
        description: "`config.hideOnLoginPage` became the top-level `hideOnLogin` flag",
        apply: idp_hide_on_login,
    },
    Rule {
        id: "admin-clients-lightweight-tokens",
        since: KeycloakVersion::new(26, 0, 0),
        target: Target::Dir("clients"),
        description: "admin-cli and security-admin-console use lightweight access tokens with full scope",
        apply: admin_clients_lightweight_tokens,
    },
    Rule {
        id: "idp-update-profile-first-login-mode",
        since: KeycloakVersion::new(26, 5, 0),
        target: Target::Dir("identity-providers"),
        description: "Identity providers no longer have `updateProfileFirstLoginMode`",
        apply: idp_update_profile_first_login_mode,
    },
    Rule {
        id: "browser-organization-flow",
        since: KeycloakVersion::new(26, 6, 0),
        target: Target::Dir("authentication-flows"),
        description: "The built-in browser flow runs the built-in Organization sub-flow (new realms have it since 26.0, upgraded ones since 26.6)",
        apply: browser_organization_flow,
    },
    Rule {
        id: "required-action-priorities",
        since: KeycloakVersion::new(26, 7, 0),
        target: Target::Dir("required-actions"),
        description: "Configure OTP (10 → 54) and Update Password (30 → 57) run after Verify Email; customized priorities are kept",
        apply: required_action_priorities,
    },
    Rule {
        id: "realm-admin-organization-roles",
        since: KeycloakVersion::new(26, 7, 0),
        target: Target::ClientRoles("realm-management"),
        description: "The realm-admin role includes the manage-, query- and view-organizations roles",
        apply: realm_admin_organization_roles,
    },
    Rule {
        id: "kc-admin-api-scope",
        since: KeycloakVersion::new(26, 8, 2),
        target: Target::Dir("clients"),
        description: "admin-cli and security-admin-console get the new `kc-admin-api` default client scope (the admin API audience)",
        apply: kc_admin_api_scope,
    },
];

/// Rules that apply when migrating files written for `from` to `to`, in version order.
pub fn between(from: KeycloakVersion, to: KeycloakVersion) -> Vec<&'static Rule> {
    RULES
        .iter()
        .filter(|rule| from < rule.since && rule.since <= to)
        .collect()
}

/// Adds `item` to the string list `file[key]` if the file declares the list and lacks it. A
/// sorted list stays sorted.
fn add_to_list(file: &mut Value, key: &str, item: &str) -> bool {
    let Some(list) = file.get_mut(key).and_then(Value::as_array_mut) else {
        return false;
    };
    if list.iter().any(|v| v.as_str() == Some(item)) {
        return false;
    }
    let sorted = list
        .windows(2)
        .all(|w| w[0].as_str().unwrap_or_default() <= w[1].as_str().unwrap_or_default());
    let position = if sorted {
        list.iter()
            .position(|v| v.as_str().is_some_and(|s| s > item))
            .unwrap_or(list.len())
    } else {
        list.len()
    };
    list.insert(position, json!(item));
    true
}

fn str_field<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value.get(key).and_then(Value::as_str)
}

fn is_admin_client(context: &Value) -> bool {
    str_field(context, "clientId").is_some_and(|id| ADMIN_CLIENTS.contains(&id))
}

fn basic_client_scope(file: &mut Value, context: &Value) -> bool {
    let protocol = str_field(context, "protocol").unwrap_or("openid-connect");
    let bearer_only = context.get("bearerOnly").and_then(Value::as_bool) == Some(true);
    protocol == "openid-connect"
        && !bearer_only
        && add_to_list(file, "defaultClientScopes", "basic")
}

fn realm_identity_providers(file: &mut Value, _context: &Value) -> bool {
    let Some(map) = file.as_object_mut() else {
        return false;
    };
    let mut changed = false;
    for key in crate::models::REALM_KEYS_MANAGED_ELSEWHERE {
        changed |= map.remove(*key).is_some();
    }
    changed
}

fn idp_hide_on_login(file: &mut Value, _context: &Value) -> bool {
    let Some(old) = file
        .get_mut("config")
        .and_then(Value::as_object_mut)
        .and_then(|config| config.remove("hideOnLoginPage"))
    else {
        return false;
    };
    let hidden = match &old {
        Value::Bool(b) => *b,
        Value::String(s) => s == "true",
        _ => false,
    };
    if let Some(map) = file.as_object_mut() {
        map.entry("hideOnLogin").or_insert(json!(hidden));
    }
    true
}

fn admin_clients_lightweight_tokens(file: &mut Value, context: &Value) -> bool {
    if !is_admin_client(context) {
        return false;
    }
    let mut changed = false;
    if file.get("fullScopeAllowed") == Some(&json!(false)) {
        file["fullScopeAllowed"] = json!(true);
        changed = true;
    }
    if let Some(attributes) = file.get_mut("attributes").and_then(Value::as_object_mut)
        && !attributes.contains_key("client.use.lightweight.access.token.enabled")
    {
        attributes.insert(
            "client.use.lightweight.access.token.enabled".to_string(),
            json!("true"),
        );
        changed = true;
    }
    changed
}

fn realm_admin_organization_roles(file: &mut Value, context: &Value) -> bool {
    if str_field(context, "name") != Some("realm-admin") {
        return false;
    }
    let Some(roles) = file
        .get_mut("composites")
        .and_then(|c| c.get_mut("client"))
        .and_then(|c| c.get_mut("realm-management"))
    else {
        return false;
    };
    let mut holder = json!({ "roles": roles.take() });
    let mut changed = false;
    for role in [
        "manage-organizations",
        "query-organizations",
        "view-organizations",
    ] {
        changed |= add_to_list(&mut holder, "roles", role);
    }
    *roles = holder["roles"].take();
    changed
}

fn browser_organization_flow(file: &mut Value, context: &Value) -> bool {
    if str_field(context, "alias") != Some("browser")
        || context.get("builtIn").and_then(Value::as_bool) != Some(true)
    {
        return false;
    }
    let Some(executions) = file
        .get_mut("authenticationExecutions")
        .and_then(Value::as_array_mut)
    else {
        return false;
    };
    if executions
        .iter()
        .any(|e| str_field(e, "flowAlias") == Some("Organization"))
    {
        return false;
    }
    // As added by Keycloak's migration (verified on an upgraded 26.8.2 realm).
    const PRIORITY: i64 = 26;
    let position = executions
        .iter()
        .position(|e| {
            e.get("priority")
                .and_then(Value::as_i64)
                .is_some_and(|p| p > PRIORITY)
        })
        .unwrap_or(executions.len());
    executions.insert(
        position,
        json!({
            "authenticatorFlow": true,
            "flowAlias": "Organization",
            "priority": PRIORITY,
            "requirement": "ALTERNATIVE",
            "userSetupAllowed": false
        }),
    );
    true
}

fn idp_update_profile_first_login_mode(file: &mut Value, _context: &Value) -> bool {
    file.as_object_mut()
        .is_some_and(|map| map.remove("updateProfileFirstLoginMode").is_some())
}

fn required_action_priorities(file: &mut Value, context: &Value) -> bool {
    // Keycloak's migration moves the two actions from their old default priorities.
    let (old, new) = match str_field(context, "alias") {
        Some("CONFIGURE_TOTP") => (10, 54),
        Some("UPDATE_PASSWORD") => (30, 57),
        _ => return false,
    };
    if file.get("priority").and_then(Value::as_i64) != Some(old) {
        return false;
    }
    file["priority"] = json!(new);
    true
}

fn kc_admin_api_scope(file: &mut Value, context: &Value) -> bool {
    is_admin_client(context) && add_to_list(file, "defaultClientScopes", "kc-admin-api")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> KeycloakVersion {
        s.parse().unwrap()
    }

    fn run(id: &str, mut file: Value) -> (bool, Value) {
        let rule = RULES.iter().find(|r| r.id == id).unwrap();
        let context = file.clone();
        let changed = (rule.apply)(&mut file, &context);
        (changed, file)
    }

    #[test]
    fn rules_are_ordered_and_selected_by_version() {
        assert!(RULES.windows(2).all(|w| w[0].since <= w[1].since));
        let ids = |from: &str, to: &str| -> Vec<&str> {
            between(v(from), v(to)).iter().map(|r| r.id).collect()
        };
        assert_eq!(ids("24.0.5", "25.0.6"), vec!["basic-client-scope"]);
        assert!(ids("25.0.6", "25.0.6").is_empty());
        assert_eq!(ids("26.8.0", "26.8.2"), vec!["kc-admin-api-scope"]);
        assert_eq!(ids("24.0.5", "26.8.2").len(), RULES.len());
        assert!(ids("26.8.2", "24.0.5").is_empty());
    }

    #[test]
    fn basic_scope_is_added_to_oidc_clients_only() {
        let (changed, file) = run(
            "basic-client-scope",
            json!({"clientId": "app", "defaultClientScopes": ["acr", "email", "profile"]}),
        );
        assert!(changed);
        assert_eq!(
            file["defaultClientScopes"],
            json!(["acr", "basic", "email", "profile"])
        );
        // Idempotent.
        assert!(!run("basic-client-scope", file).0);
        // Bearer-only, SAML, or no declared list: untouched.
        for file in [
            json!({"clientId": "broker", "bearerOnly": true, "defaultClientScopes": ["acr"]}),
            json!({"clientId": "sp", "protocol": "saml", "defaultClientScopes": ["role_list"]}),
            json!({"clientId": "app"}),
        ] {
            assert!(!run("basic-client-scope", file).0);
        }
        // An unsorted list gets the scope at the end.
        let (_, file) = run(
            "basic-client-scope",
            json!({"defaultClientScopes": ["roles", "acr"]}),
        );
        assert_eq!(
            file["defaultClientScopes"],
            json!(["roles", "acr", "basic"])
        );
    }

    #[test]
    fn identity_provider_rules() {
        let (changed, file) = run(
            "idp-hide-on-login",
            json!({"alias": "corp", "config": {"hideOnLoginPage": "true", "clientId": "kc"}}),
        );
        assert!(changed);
        assert_eq!(
            file,
            json!({"alias": "corp", "hideOnLogin": true, "config": {"clientId": "kc"}})
        );
        assert!(!run("idp-hide-on-login", file).0);
        // Older exports may hold a boolean; an unexpected value counts as not hidden. A
        // `hideOnLogin` the file already declares wins.
        for (old, hidden) in [
            (json!(true), true),
            (json!(false), false),
            (json!(1), false),
        ] {
            let (changed, file) = run(
                "idp-hide-on-login",
                json!({"alias": "corp", "config": {"hideOnLoginPage": old}}),
            );
            assert!(changed);
            assert_eq!(
                file,
                json!({"alias": "corp", "hideOnLogin": hidden, "config": {}})
            );
        }
        let (_, file) = run(
            "idp-hide-on-login",
            json!({"alias": "corp", "hideOnLogin": false, "config": {"hideOnLoginPage": "true"}}),
        );
        assert_eq!(
            file,
            json!({"alias": "corp", "hideOnLogin": false, "config": {}})
        );

        let (changed, file) = run(
            "idp-update-profile-first-login-mode",
            json!({"alias": "corp", "updateProfileFirstLoginMode": "on", "storeToken": false}),
        );
        assert!(changed);
        // Upgraded servers still return flags that are false.
        assert_eq!(file, json!({"alias": "corp", "storeToken": false}));

        let (changed, file) = run(
            "realm-identity-providers",
            json!({"realm": "r", "identityProviders": [], "identityProviderMappers": []}),
        );
        assert!(changed);
        assert_eq!(file, json!({"realm": "r"}));
    }

    #[test]
    fn admin_client_rules() {
        let (changed, file) = run(
            "admin-clients-lightweight-tokens",
            json!({"clientId": "admin-cli", "fullScopeAllowed": false, "attributes": {}}),
        );
        assert!(changed);
        assert_eq!(file["fullScopeAllowed"], json!(true));
        assert_eq!(
            file["attributes"]["client.use.lightweight.access.token.enabled"],
            json!("true")
        );
        assert!(!run("admin-clients-lightweight-tokens", file).0);
        assert!(
            !run(
                "admin-clients-lightweight-tokens",
                json!({"clientId": "app", "fullScopeAllowed": false})
            )
            .0
        );

        let (changed, file) = run(
            "kc-admin-api-scope",
            json!({"clientId": "security-admin-console", "defaultClientScopes": ["basic", "roles"]}),
        );
        assert!(changed);
        assert_eq!(
            file["defaultClientScopes"],
            json!(["basic", "kc-admin-api", "roles"])
        );
    }

    #[test]
    fn required_action_priority_rule_keeps_custom_priorities() {
        let (changed, file) = run(
            "required-action-priorities",
            json!({"alias": "CONFIGURE_TOTP", "priority": 10}),
        );
        assert!(changed);
        assert_eq!(file["priority"], json!(54));
        assert!(
            !run(
                "required-action-priorities",
                json!({"alias": "CONFIGURE_TOTP", "priority": 15})
            )
            .0
        );
        assert!(
            !run(
                "required-action-priorities",
                json!({"alias": "VERIFY_EMAIL", "priority": 50})
            )
            .0
        );
    }

    #[test]
    fn built_in_rules() {
        let (changed, file) = run(
            "realm-admin-organization-roles",
            json!({"name": "realm-admin", "composites": {"client": {"realm-management": [
                "create-client", "manage-users", "view-users"]}}}),
        );
        assert!(changed);
        assert_eq!(
            file["composites"]["client"]["realm-management"],
            json!([
                "create-client",
                "manage-organizations",
                "manage-users",
                "query-organizations",
                "view-organizations",
                "view-users"
            ])
        );
        assert!(!run("realm-admin-organization-roles", file).0);
        // Other realm-management roles, and a realm-admin file (or overlay) that does not
        // declare its realm-management composites, are left alone.
        for role in [
            json!({"name": "manage-users", "composites": {"client": {"realm-management": []}}}),
            json!({"name": "realm-admin", "composites": {"realm": ["offline_access"]}}),
            json!({"name": "realm-admin", "description": "Admin"}),
        ] {
            let (changed, file) = run("realm-admin-organization-roles", role.clone());
            assert!(!changed);
            assert_eq!(file, role);
        }

        let browser = json!({"alias": "browser", "builtIn": true, "authenticationExecutions": [
            {"authenticator": "auth-cookie", "priority": 10},
            {"authenticator": "identity-provider-redirector", "priority": 25},
            {"authenticatorFlow": true, "flowAlias": "forms", "priority": 30}
        ]});
        let (changed, file) = run("browser-organization-flow", browser);
        assert!(changed);
        let aliases: Vec<_> = file["authenticationExecutions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["priority"].clone())
            .collect();
        assert_eq!(aliases, vec![json!(10), json!(25), json!(26), json!(30)]);
        assert!(!run("browser-organization-flow", file).0);
        // A profile overlay of the built-in flow that does not declare executions.
        let overlay = json!({"description": "prod browser"});
        let mut file = overlay.clone();
        let context = json!({"alias": "browser", "builtIn": true, "description": "prod browser"});
        let rule = RULES
            .iter()
            .find(|r| r.id == "browser-organization-flow")
            .unwrap();
        assert!(!(rule.apply)(&mut file, &context));
        assert_eq!(file, overlay);
        // A copy of the browser flow is the user's own.
        assert!(
            !run(
                "browser-organization-flow",
                json!({"alias": "browser", "builtIn": false, "authenticationExecutions": []})
            )
            .0
        );
    }
}
