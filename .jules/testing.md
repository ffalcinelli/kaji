# 🧪 Testing Guidelines for kaji

This document provides context and guidelines for Google Jules when writing, refactoring, or running tests in the `kaji` codebase.

## Test Directory Structure

*   **Unit & Model Tests**: Located within specific source modules or in `tests/models_coverage_test.rs`, `tests/validate_test.rs`, and `tests/ui_coverage_test.rs`.
*   **Mocked Integration Tests**: Located in `tests/`. These tests simulate Keycloak API interactions using a local mock server.
    *   Example: [plan_test.rs](tests/plan_test.rs), [apply_test.rs](tests/apply_test.rs), [coverage_improvement_test.rs](tests/coverage_improvement_test.rs).
*   **Real Integration Tests**: [real_integration_test.rs](tests/real_integration_test.rs) runs against a live Keycloak (**26.8.2** by default in `docker-compose.yml`; `KAJI_IT_IMAGE=quay.io/keycloak/keycloak:24.0` selects another version) when `KAJI_IT_URL` is set, and is skipped otherwise. Start Keycloak with `KAJI_IT_PORT=8180 KAJI_IT_MGMT_PORT=9180 docker compose up -d --wait`, then run `KAJI_IT_URL=http://localhost:8180 cargo test --test real_integration_test -- --test-threads=1`. CI runs it on every supported release line (24.0, 25.0, 26.0, 26.8.2): Keycloak behavior differs between them (e.g. execution rows have no `priority` on 24, user federation errors fail user lists before 26.8, new built-in client scopes), so check new API usage on the oldest and the newest version. Each test uses its own `kaji-it-*` realm and deletes it afterwards. Confirmed-but-unfixed defects are `#[ignore = "known bug: #N ..."]` tests that reference the Known Issues in [AGENTS.md](AGENTS.md); run them with `-- --ignored`.
*   **Migration checks**: [`scripts/migration-check.sh FROM TO`](scripts/migration-check.sh) upgrades a realm in place (PostgreSQL) from one Keycloak version to another and expects `kaji migrate` + `kaji drift` to report no change. CI runs it for 24.0→25.0, 25.0→26.0, 26.0→26.8.2 and 24.0→26.8.2. Run it after changing a migration rule (`src/migrate/rules.rs`).
*   **Benchmarks**: Located in the [benches/](benches) folder.

## Key Testing Tools & Frameworks

1.  **Axum-based Mock Server**:
    *   Instead of calling a live Keycloak instance, integration tests spin up a mock server using `start_mock_server()` defined in [tests/common/mod.rs](tests/common/mod.rs).
    *   This server listens on an ephemeral port on `127.0.0.1` and mocks the Keycloak Admin HTTP endpoints (OIDC tokens, realms, clients, roles, groups, users, authentication flows, components, etc.).
    *   When writing new tests that involve API endpoints, extend the mock server in `tests/common/mod.rs` to support any additional HTTP routes/methods.
2.  **Tokio for Async Tests**:
    *   Use `#[tokio::test]` for asynchronous test cases.
3.  **Mockito**:
    *   Optionally used in older tests to mock external HTTP responses (though Axum is preferred for Keycloak API mocking). Can also be used to test request timeout scenarios by using `with_chunked_body` to introduce simulated response delays.
4.  **Tempfile**:
    *   Use `tempfile::tempdir()` to create temporary workspaces for reading/writing configuration files during tests to avoid polluting the host system.
5.  **Cargo Tarpaulin**:
    *   Used to measure test coverage. The codebase maintains a strict **95% minimum code coverage** policy. Run coverage checks with:
        ```bash
        cargo tarpaulin
        ```
    *   Tarpaulin's default (ptrace) engine does not attribute some executed lines: arguments of a multi-line `format!`, `..` in a destructuring pattern, a bare `let x;`, empty `_ => {}` arms. Before adding a test for an "uncovered" line, check whether an existing test already runs it; do not reshape code or add tests only to satisfy the tool. It can also crash (`A segfault occurred while executing tests`) on a run that passes when repeated.

## Guidelines for Writing Tests

*   **Mock Behavior**: When adding support for a new resource or Keycloak API endpoint, you **must** update the Axum mock server in [tests/common/mod.rs](tests/common/mod.rs) to handle the new routes and return expected mock responses.
*   **Match the real API**: Mock payloads must mirror what Keycloak actually returns. Check new endpoints against the live harness before encoding their shape in mocks; mocks that copy wrong assumptions hide real bugs (see Known Issue #11).
*   **Assert on errors through their chain**: errors carry layered context (realm, stage, file, operation), so the top-level `to_string()` rarely holds the detail. Assert with `format!("{:#}", err)`, `kaji::utils::ui::format_error(&err)`, or the typed helpers (`kaji::error::http_status`, `is_not_found`, `is_conflict`, downcasting to `MultiError`).
*   **Never mutate the process environment**: tests run in parallel threads, and `std::env::set_var`/`remove_var` race with every other test reading the environment (they are `unsafe` in Rust 2024 for that reason). Pass values explicitly instead (e.g. `init::run_with_env` with an `EnvDefaults`, `EnvResolver::new` with a map), or run the binary as a subprocess with `assert_cmd`'s `.env(...)`.
*   **Isolate Filesystem Side Effects**: Always use `tempdir()` for testing file I/O operations (e.g. testing `plan`, `apply`, `inspect`, profile configuration parsing).
*   **Validate Model Debug Obfuscation**: If you introduce sensitive fields to models, write a test in [coverage_improvement_test.rs](tests/coverage_improvement_test.rs) (specifically under `test_models_debug_obfuscation`) to verify that `format!("{:?}", model)` obfuscates the sensitive values with `********`.
*   **Coverage Rules**: Every new feature or resource support should come with:
    1.  A validation test in [validate_test.rs](tests/validate_test.rs).
    2.  An integration test verifying planning and reconciliation in [plan_test.rs](tests/plan_test.rs) or [apply_test.rs](tests/apply_test.rs).
    3.  A model coverage test in [models_coverage_test.rs](tests/models_coverage_test.rs).
    4.  Verification that total project code coverage meets the **95% threshold**. Avoid writing "fake" or empty test cases to inflate coverage; all tests must validate realistic execution, errors, or configuration edge cases. A test must assert an outcome (a written file, a request, an error with its context), and it should fail when the behavior it covers is removed: check this by temporarily disabling the code under test.
