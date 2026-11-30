mod common;
use anyhow::Result;
use kaji::args::{Cli, Commands};
use kaji::run_app;
use tempfile::tempdir;

static RUN_APP_TEST_MUTEX: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test]
async fn test_run_app_validate() -> Result<()> {
    let _lock = RUN_APP_TEST_MUTEX.lock().await;
    let dir = tempdir().unwrap();
    let workspace = dir.path().to_path_buf();

    let cli = Cli {
        command: Commands::Validate {
            workspace: Some(workspace),
        },
        server: Some("http://localhost:8080".to_string()),
        realms: vec![],
        user: None,
        password: None,
        client_id: Some("admin-cli".to_string()),
        client_secret: None,
        profile: None,
        timeout: None,
        vault_addr: None,
        vault_token: None,
        config: None,
        concurrency: None,
        auth_realm: None,
        allow_insecure_http: false,
        keycloak_version: None,
        allow_version_mismatch: false,
        explicit_args: vec![],
    };

    run_app(cli).await?;
    Ok(())
}

#[tokio::test]
async fn test_run_app_inspect() -> Result<()> {
    let _lock = RUN_APP_TEST_MUTEX.lock().await;
    use common::start_mock_server;
    let mock_url = start_mock_server().await;

    let dir = tempdir().unwrap();
    let workspace = dir.path().to_path_buf();

    let cli = Cli {
        command: Commands::Inspect {
            workspace: Some(workspace),
            yes: true,
        },
        server: Some(mock_url),
        realms: vec!["test-realm".to_string()],
        user: None,
        password: None,
        client_id: Some("admin-cli".to_string()),
        client_secret: Some("secret".to_string()),
        profile: None,
        timeout: None,
        vault_addr: None,
        vault_token: None,
        config: None,
        concurrency: None,
        auth_realm: None,
        allow_insecure_http: false,
        keycloak_version: None,
        allow_version_mismatch: false,
        explicit_args: vec![],
    };

    run_app(cli).await?;
    Ok(())
}

#[tokio::test]
async fn test_run_app_apply() -> Result<()> {
    let _lock = RUN_APP_TEST_MUTEX.lock().await;
    use common::start_mock_server;
    let mock_url = start_mock_server().await;

    let dir = tempdir().unwrap();
    let workspace = dir.path().to_path_buf();
    let realm_dir = workspace.join("test-realm");
    std::fs::create_dir_all(&realm_dir).unwrap();
    std::fs::write(realm_dir.join("realm.yaml"), "realm: test-realm\n").unwrap();

    let cli = Cli {
        command: Commands::Apply {
            workspace: Some(workspace),
            yes: true,
            review: false,
            prune: false,
        },
        server: Some(mock_url),
        realms: vec!["test-realm".to_string()],
        user: None,
        password: None,
        client_id: Some("admin-cli".to_string()),
        client_secret: Some("secret".to_string()),
        profile: None,
        timeout: None,
        vault_addr: None,
        vault_token: None,
        config: None,
        concurrency: None,
        auth_realm: None,
        allow_insecure_http: false,
        keycloak_version: None,
        allow_version_mismatch: false,
        explicit_args: vec![],
    };

    run_app(cli).await?;
    Ok(())
}

#[tokio::test]
async fn test_run_app_plan() -> Result<()> {
    let _lock = RUN_APP_TEST_MUTEX.lock().await;
    use common::start_mock_server;
    let mock_url = start_mock_server().await;

    let dir = tempdir().unwrap();
    let workspace = dir.path().to_path_buf();

    let cli = Cli {
        command: Commands::Plan {
            workspace: Some(workspace),
            changes_only: false,
            interactive: false,
            verbose: false,
        },
        server: Some(mock_url),
        realms: vec![],
        user: None,
        password: None,
        client_id: Some("admin-cli".to_string()),
        client_secret: Some("secret".to_string()),
        profile: None,
        timeout: None,
        vault_addr: None,
        vault_token: None,
        config: None,
        concurrency: None,
        auth_realm: None,
        allow_insecure_http: false,
        keycloak_version: None,
        allow_version_mismatch: false,
        explicit_args: vec![],
    };

    run_app(cli).await?;
    Ok(())
}

#[tokio::test]
async fn test_run_app_clean() -> Result<()> {
    let _lock = RUN_APP_TEST_MUTEX.lock().await;
    let dir = tempdir().unwrap();
    let workspace = dir.path().to_path_buf();

    let cli = Cli {
        command: Commands::Clean {
            workspace: Some(workspace),
            yes: true,
        },
        server: Some("http://localhost:8080".to_string()),
        realms: vec![],
        user: None,
        password: None,
        client_id: Some("admin-cli".to_string()),
        client_secret: None,
        profile: None,
        timeout: None,
        vault_addr: None,
        vault_token: None,
        config: None,
        concurrency: None,
        auth_realm: None,
        allow_insecure_http: false,
        keycloak_version: None,
        allow_version_mismatch: false,
        explicit_args: vec![],
    };

    run_app(cli).await?;
    Ok(())
}

#[tokio::test]
async fn test_run_app_drift() -> Result<()> {
    let _lock = RUN_APP_TEST_MUTEX.lock().await;
    // We need a mock server for drift because it calls init_client
    use common::start_mock_server;
    let mock_url = start_mock_server().await;

    let dir = tempdir().unwrap();
    let workspace = dir.path().to_path_buf();

    let cli = Cli {
        command: Commands::Drift {
            workspace: Some(workspace),
            verbose: false,
        },
        server: Some(mock_url),
        realms: vec![],
        user: None,
        password: None,
        client_id: Some("admin-cli".to_string()),
        client_secret: Some("secret".to_string()),
        profile: None,
        timeout: None,
        vault_addr: None,
        vault_token: None,
        config: None,
        concurrency: None,
        auth_realm: None,
        allow_insecure_http: false,
        keycloak_version: None,
        allow_version_mismatch: false,
        explicit_args: vec![],
    };

    run_app(cli).await?;
    Ok(())
}

#[tokio::test]
async fn test_run_app_with_config_toml() -> Result<()> {
    let _lock = RUN_APP_TEST_MUTEX.lock().await;
    let dir = tempdir().unwrap();
    let workspace = dir.path().to_path_buf();

    // Write a custom config toml file
    let config_path = dir.path().join("my_config.toml");
    let toml_content = format!(
        r#"
workspace = {:?}
server = "http://localhost:8080"
realms = ["master"]
client_id = "toml-client-id"
"#,
        workspace.to_string_lossy()
    );
    std::fs::write(&config_path, toml_content)?;

    // We pass None for workspace, server, and client_id,
    // and let them resolve from the configuration file.
    let cli = Cli {
        command: Commands::Clean {
            workspace: None,
            yes: true,
        },
        server: None,
        realms: vec![],
        user: None,
        password: None,
        client_id: None,
        client_secret: None,
        profile: None,
        timeout: None,
        vault_addr: None,
        vault_token: None,
        config: Some(config_path),
        concurrency: None,
        auth_realm: None,
        allow_insecure_http: false,
        keycloak_version: None,
        allow_version_mismatch: false,
        explicit_args: vec![],
    };

    run_app(cli).await?;
    Ok(())
}

#[tokio::test]
async fn test_run_app_init() -> Result<()> {
    if std::env::var("RUN_TEST_RUN_APP_INIT").is_ok() {
        let dir = tempdir().unwrap();
        let config_path = dir.path().join("my_scaffolded_kaji.toml");

        let cli = Cli {
            command: Commands::Init {
                interactive: false,
                output: Some(config_path.clone()),
            },
            server: None,
            realms: vec![],
            user: None,
            password: None,
            client_id: None,
            client_secret: None,
            profile: None,
            timeout: None,
            vault_addr: None,
            vault_token: None,
            config: None,
            concurrency: None,
            auth_realm: None,
            allow_insecure_http: false,
            keycloak_version: None,
            allow_version_mismatch: false,
            explicit_args: vec![],
        };

        run_app(cli).await.unwrap();

        assert!(config_path.exists());
        let content = std::fs::read_to_string(&config_path)?;
        assert!(content.contains("server = \"http://myhost:8080\""));
        std::process::exit(0);
    }

    let exe = std::env::current_exe().unwrap();
    let output = std::process::Command::new(exe)
        .arg("test_run_app_init")
        .arg("--exact")
        .arg("--nocapture")
        .env("RUN_TEST_RUN_APP_INIT", "1")
        .env("KEYCLOAK_URL", "http://myhost:8080")
        .output()
        .unwrap();

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("running 1 test"),
        "Subprocess didn't run the test. Output: {}",
        stdout
    );
    assert!(output.status.success(), "Subprocess failed: {:?}", output);
    Ok(())
}

#[tokio::test]
async fn test_run_app_cli_errors_non_tty() -> Result<()> {
    let _lock = RUN_APP_TEST_MUTEX.lock().await;
    if std::env::var("RUN_TEST_RUN_APP_CLI_ERRORS_NON_TTY").is_ok() {
        let dir = tempdir().unwrap();
        let workspace = dir.path().to_path_buf();

        let cli = Cli {
            command: Commands::Cli {
                workspace: Some(workspace),
            },
            server: None,
            realms: vec![],
            user: None,
            password: None,
            client_id: None,
            client_secret: None,
            profile: None,
            timeout: None,
            vault_addr: None,
            vault_token: None,
            config: None,
            concurrency: None,
            auth_realm: None,
            allow_insecure_http: false,
            keycloak_version: None,
            allow_version_mismatch: false,
            explicit_args: vec![],
        };

        let result = run_app(cli).await;
        assert!(result.is_ok());
        std::process::exit(0);
    }

    let exe = std::env::current_exe().unwrap();
    let output = std::process::Command::new(exe)
        .arg("test_run_app_cli_errors_non_tty")
        .arg("--exact")
        .arg("--nocapture")
        .env("RUN_TEST_RUN_APP_CLI_ERRORS_NON_TTY", "1")
        .env("KAJI_TEST", "true")
        .output()
        .unwrap();

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("running 1 test"),
        "Subprocess didn't run the test. Output: {}",
        stdout
    );
    assert!(output.status.success(), "Subprocess failed: {:?}", output);
    Ok(())
}

#[tokio::test]
async fn test_run_app_clean_interactive_abort() -> Result<()> {
    if std::env::var("RUN_TEST_RUN_APP_CLEAN_INTERACTIVE_ABORT").is_ok() {
        let dir = tempdir().unwrap();
        let workspace = dir.path().to_path_buf();
        // A realm directory to clean, so the (non-interactive) confirmation prompt is reached
        std::fs::create_dir(workspace.join("some-realm")).unwrap();

        let cli = Cli {
            command: Commands::Clean {
                workspace: Some(workspace),
                yes: false,
            },
            server: Some("http://localhost:8080".to_string()),
            realms: vec![],
            user: None,
            password: None,
            client_id: Some("admin-cli".to_string()),
            client_secret: None,
            profile: None,
            timeout: None,
            vault_addr: None,
            vault_token: None,
            config: None,
            concurrency: None,
            auth_realm: None,
            allow_insecure_http: false,
            keycloak_version: None,
            allow_version_mismatch: false,
            explicit_args: vec![],
        };

        let result = run_app(cli).await;
        assert!(result.is_err());
        std::process::exit(0);
    }

    let exe = std::env::current_exe().unwrap();
    let output = std::process::Command::new(exe)
        .arg("test_run_app_clean_interactive_abort")
        .arg("--exact")
        .arg("--nocapture")
        .env("RUN_TEST_RUN_APP_CLEAN_INTERACTIVE_ABORT", "1")
        .env("KAJI_TEST", "true")
        .output()
        .unwrap();

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("running 1 test"),
        "Subprocess didn't run the test. Output: {}",
        stdout
    );
    assert!(output.status.success(), "Subprocess failed: {:?}", output);
    Ok(())
}

#[tokio::test]
async fn test_load_config_file_from_cwd_kaji() -> Result<()> {
    let _lock = RUN_APP_TEST_MUTEX.lock().await;
    if std::env::var("RUN_TEST_LOAD_CONFIG_CWD_KAJI").is_ok() {
        let dir = tempdir().unwrap();
        let config_path = dir.path().join("kaji.toml");
        let toml_content = r#"
server = "http://localhost:8080"
"#;
        std::fs::write(&config_path, toml_content)?;
        std::env::set_current_dir(dir.path())?;

        let config = kaji::load_config_file(None).await.unwrap();
        assert_eq!(config.server, Some("http://localhost:8080".to_string()));
        std::process::exit(0);
    }

    let exe = std::env::current_exe().unwrap();
    let output = std::process::Command::new(exe)
        .arg("test_load_config_file_from_cwd_kaji")
        .arg("--exact")
        .arg("--nocapture")
        .env("RUN_TEST_LOAD_CONFIG_CWD_KAJI", "1")
        .output()
        .unwrap();

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("running 1 test"),
        "Subprocess didn't run the test. Output: {}",
        stdout
    );
    assert!(output.status.success(), "Subprocess failed: {:?}", output);
    Ok(())
}

#[tokio::test]
async fn test_load_config_file_from_cwd_dot_kaji() -> Result<()> {
    let _lock = RUN_APP_TEST_MUTEX.lock().await;
    if std::env::var("RUN_TEST_LOAD_CONFIG_CWD_DOT_KAJI").is_ok() {
        let dir = tempdir().unwrap();
        let config_path = dir.path().join(".kaji.toml");
        let toml_content = r#"
server = "http://localhost:9090"
"#;
        std::fs::write(&config_path, toml_content)?;
        std::env::set_current_dir(dir.path())?;

        let config = kaji::load_config_file(None).await.unwrap();
        assert_eq!(config.server, Some("http://localhost:9090".to_string()));
        std::process::exit(0);
    }

    let exe = std::env::current_exe().unwrap();
    let output = std::process::Command::new(exe)
        .arg("test_load_config_file_from_cwd_dot_kaji")
        .arg("--exact")
        .arg("--nocapture")
        .env("RUN_TEST_LOAD_CONFIG_CWD_DOT_KAJI", "1")
        .output()
        .unwrap();

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("running 1 test"),
        "Subprocess didn't run the test. Output: {}",
        stdout
    );
    assert!(output.status.success(), "Subprocess failed: {:?}", output);
    Ok(())
}

/// Plan against the mock server (Keycloak 26.8.2) with a workspace that targets `recorded`.
async fn plan_with_recorded_version(recorded: &str, extra_args: &[&str]) -> Result<()> {
    use common::start_mock_server;
    let mock_url = start_mock_server().await;
    let dir = tempdir().unwrap();
    std::fs::write(
        dir.path().join(kaji::version::WORKSPACE_FILE),
        format!("format: 1\nkeycloakVersion: \"{}\"\n", recorded),
    )?;
    let workspace = dir.path().to_string_lossy().to_string();
    let mut args = vec![
        "kaji",
        "plan",
        "-w",
        &workspace,
        "--server",
        &mock_url,
        "--client-secret",
        "secret",
    ];
    args.extend_from_slice(extra_args);
    let cli = Cli::try_parse_from_with_sources(args)?;
    run_app(cli).await
}

#[tokio::test]
async fn test_run_app_plan_checks_the_keycloak_version() -> Result<()> {
    let _lock = RUN_APP_TEST_MUTEX.lock().await;
    // Same release line, or an older workspace: fine (the latter with a warning).
    plan_with_recorded_version("26.8.0", &[]).await?;
    plan_with_recorded_version("25.0.6", &[]).await?;

    // A workspace written for a newer Keycloak than the server: refused.
    let err = plan_with_recorded_version("27.0.0", &[]).await.unwrap_err();
    let msg = kaji::utils::ui::format_error(&err);
    assert!(
        msg.contains("targets Keycloak 27.0.0 but the server runs the older 26.8.2"),
        "{msg}"
    );
    assert!(msg.contains("--allow-version-mismatch"), "{msg}");

    // ... unless explicitly allowed, or the server version is overridden.
    plan_with_recorded_version("27.0.0", &["--allow-version-mismatch"]).await?;
    plan_with_recorded_version("27.0.0", &["--keycloak-version", "27.0.1"]).await?;

    let err = plan_with_recorded_version("26.8.0", &["--keycloak-version", "latest"])
        .await
        .unwrap_err();
    assert!(
        format!("{:#}", err).contains("Invalid --keycloak-version"),
        "{err:#}"
    );
    Ok(())
}

/// A workspace exported from Keycloak 24 with a client that lacks the `basic` scope.
fn keycloak_24_workspace() -> tempfile::TempDir {
    let dir = tempdir().unwrap();
    let realm = dir.path().join("test-realm");
    std::fs::create_dir_all(realm.join("clients")).unwrap();
    std::fs::write(
        dir.path().join(kaji::version::WORKSPACE_FILE),
        "format: 1\nkeycloakVersion: 24.0.5\n",
    )
    .unwrap();
    std::fs::write(
        realm.join("realm.yaml"),
        "realm: test-realm\nenabled: true\n",
    )
    .unwrap();
    std::fs::write(
        realm.join("clients/app.yaml"),
        "clientId: app\ndefaultClientScopes:\n- email\n- profile\n",
    )
    .unwrap();
    dir
}

#[tokio::test]
async fn test_run_app_migrate() -> Result<()> {
    let _lock = RUN_APP_TEST_MUTEX.lock().await;
    let dir = keycloak_24_workspace();
    let workspace = dir.path().to_string_lossy().to_string();

    // Without --to nor a server there is no target version.
    let cli = Cli::try_parse_from_with_sources(["kaji", "migrate", "-w", &workspace, "-y"])?;
    let err = run_app(cli).await.unwrap_err();
    assert!(
        kaji::utils::ui::format_error(&err).contains("pass --to <version>"),
        "{err:#}"
    );

    let cli = Cli::try_parse_from_with_sources([
        "kaji", "migrate", "-w", &workspace, "--to", "26.8.2", "-y",
    ])?;
    run_app(cli).await?;
    let app = std::fs::read_to_string(dir.path().join("test-realm/clients/app.yaml"))?;
    assert!(app.contains("- basic"), "{app}");
    let meta = kaji::version::WorkspaceMeta::read(dir.path())
        .await?
        .unwrap();
    assert_eq!(
        meta.keycloak_version,
        Some(kaji::version::KeycloakVersion::new(26, 8, 2))
    );

    let cli =
        Cli::try_parse_from_with_sources(["kaji", "migrate", "-w", &workspace, "--to", "x", "-y"])?;
    assert!(format!("{:#}", run_app(cli).await.unwrap_err()).contains("Invalid --to"));
    Ok(())
}

#[tokio::test]
async fn test_run_app_plan_requires_pending_migrations() -> Result<()> {
    let _lock = RUN_APP_TEST_MUTEX.lock().await;
    use common::start_mock_server;
    let mock_url = start_mock_server().await;
    let dir = keycloak_24_workspace();
    let workspace = dir.path().to_string_lossy().to_string();
    let plan = |extra: &'static [&'static str]| {
        let mut args = vec![
            "kaji",
            "plan",
            "-w",
            &workspace,
            "--server",
            &mock_url,
            "--client-secret",
            "secret",
            "--realms",
            "test-realm",
        ];
        args.extend_from_slice(extra);
        Cli::try_parse_from_with_sources(args)
    };
    let err = run_app(plan(&[])?).await.unwrap_err();
    let msg = kaji::utils::ui::format_error(&err);
    assert!(msg.contains("need migrating (basic-client-scope)"), "{msg}");
    assert!(msg.contains("kaji migrate --to 26.8.2"), "{msg}");

    // `kaji migrate` with the server's version as target, then plan runs.
    let cli = Cli::try_parse_from_with_sources([
        "kaji",
        "migrate",
        "-w",
        &workspace,
        "--server",
        &mock_url,
        "--client-secret",
        "secret",
        "-y",
    ])?;
    run_app(cli).await?;
    run_app(plan(&[])?).await?;
    Ok(())
}

/// `--profile` takes the connection from `profiles/<name>.yaml`, resolving its placeholders
/// from the profile's secrets file.
#[tokio::test]
async fn test_run_app_plan_with_a_profile() -> Result<()> {
    let _lock = RUN_APP_TEST_MUTEX.lock().await;
    let mock_url = common::start_mock_server().await;
    let dir = tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("profiles"))?;
    std::fs::write(
        dir.path().join("profiles/prod.yaml"),
        format!(
            "server_url: \"{}\"\nclient_id: admin-cli\nclient_secret: \"${{PROD_KAJI_SECRET}}\"\nsecrets_file: .secrets.prod\n",
            mock_url
        ),
    )?;
    let workspace = dir.path().to_string_lossy().to_string();
    let plan = || async {
        let cli = Cli::try_parse_from_with_sources([
            "kaji",
            "plan",
            "-w",
            &workspace,
            "--profile",
            "prod",
        ])?;
        run_app(cli).await
    };

    // The mock only accepts the client secret `secret`.
    std::fs::write(
        dir.path().join(".secrets.prod"),
        "PROD_KAJI_SECRET=secret\n",
    )?;
    plan().await?;

    std::fs::write(dir.path().join(".secrets.prod"), "PROD_KAJI_SECRET=wrong\n")?;
    let err = plan().await.unwrap_err();
    assert_eq!(
        kaji::error::http_status(&err),
        Some(reqwest::StatusCode::UNAUTHORIZED),
        "{err:#}"
    );

    let cli = Cli::try_parse_from_with_sources([
        "kaji",
        "plan",
        "-w",
        &workspace,
        "--profile",
        "staging",
    ])?;
    let msg = kaji::utils::ui::format_error(&run_app(cli).await.unwrap_err());
    assert!(
        msg.contains("staging.yaml") && msg.contains("does not exist"),
        "{msg}"
    );
    Ok(())
}
