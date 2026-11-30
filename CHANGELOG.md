# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.0.5] - 2026-11-30
### Security
- **No retried POST/DELETE after gateway errors**: HTTP 502/504 and connection failures are only retried for idempotent requests (GET, HEAD, PUT). A gateway error may arrive after Keycloak processed the request, and repeating a POST could e.g. add a flow execution twice. 429/503 are still retried for every method.
- **No insecure HTTP client fallback**: when the HTTP client cannot be built, requests fail with the reason instead of falling back to a client without the HTTPS-only policy and timeout.
- **Dependency updates**: `rustls` 0.23.46 (RUSTSEC-2026-0346 to -0349), `rustls-webpki`, `webpki-roots` and `tokio` (#243, #244); `quinn-udp` 0.5.16 (RUSTSEC-2026-0538) and `url` 2.5.9 (RUSTSEC-2026-0592).
- **Secrets file isolation**: a `.secrets` file in the current directory no longer pollutes the process environment (#244).

### Fixed
- **Portable workspaces**: server IDs nested in resources (protocol mapper IDs, a realm's default role, ...) are no longer exported, compared or written back. They made every resource with protocol mappers look changed on another server.
- `inspect` no longer copies identity providers into `realm.yaml` (Keycloak 24-25 return them in the realm too); identity providers' server-computed `types` (Keycloak 26.5+) are not exported or compared.
- **Keycloak 24 flow executions**: updating an execution sent a `priority`, which Keycloak 24 rejects (`400`); the declared order is now applied with `raise-priority` there.
- `--prune` no longer deletes the `kc-admin-api` client scope that Keycloak 26.8.2 creates in every realm.
- **Cross-realm cache leak**: realm clients cloned from one client shared the resource cache, so a run with several realms could read another realm's authentication flows and authenticator configs.
- **409 auto-adoption errors**: when a create answers 409 and adopting the existing resource fails, the lookup or update error is reported instead of only the original conflict. A conflict with a resource Keycloak does not list (e.g. a user with the same email) explains itself with a hint.
- **Profile and config lookup**: `profiles/<name>.yml` and `.kaji.toml` are only tried when the preferred file is missing; I/O errors such as permission problems are reported instead of being skipped.
- **Reliable reconciliation verified against Keycloak 26.8.0** (#238): realm creation, required action registration, flow execution reconciliation, sub-flow discovery, authenticator configs, user/group pagination, relationship management, token refresh, request retries and `--prune` protection of built-in resources.
- Interactive "Show Full Diff" respects partial updates, client role diffs are normalized, and `realm.yml` is supported everywhere (#244).
- Secrets files are no longer silently treated as empty on I/O errors (#241).

### Added
- **`kaji migrate`**: rewrites a workspace for a newer Keycloak version the way Keycloak's own upgrade changes an existing realm (9 rules from 25.0 to 26.8.2, e.g. the `basic` client scope, `hideOnLogin`, `kc-admin-api`), base files and profile overlays separately, with `--dry-run`. `plan`, `drift` and `apply` refuse a workspace that still needs migrating. Each rule is verified by upgrading a realm in place (`scripts/migration-check.sh`, run in CI for 24.0→25.0, 25.0→26.0, 26.0→26.8.2 and 24.0→26.8.2): the migrated workspace shows no drift.
- **Keycloak version awareness**: kaji supports Keycloak 24 and later, and is tested on 24.0, 25.0, 26.0 and 26.8.2 (live CI matrix). `inspect` records the server version in `kaji.workspace.yaml`. `plan`, `drift` and `apply` compare it with the server's: they warn when the server is newer and refuse downgrades or servers older than 24 (`--allow-version-mismatch` overrides). The server version is read from `/admin/serverinfo`, or set with `--keycloak-version` / `KAJI_KEYCLOAK_VERSION` / `keycloak_version` in profiles and `kaji.toml`.
- A failed user list names the realm's enabled user federation providers: Keycloak 26.0 and older answer `400` for the whole list when an LDAP server is unreachable.
- **Explicit errors** (#245): typed `HttpError`s name the method and URL of every failed request, independent failures are aggregated and rendered as a tree with hints, and `validate` reports every problem at once with its file.
- `validate` checks client roles under `clients/<clientId>/roles/` and duplicate identities across files (#244).
- Release workflow publishes to crates.io with trusted publishing (#242).

### Changed
- Fewer allocations when extracting and masking secrets (#237).
- Colorized UI messages, including "Aborted" and "No changes" (#235, #236).
- CI runs Clippy on all targets (tests and benches included).
- `ApplyContext` is owned and `Clone` (no lifetime): the apply stages spawn steps with `ctx.clone()` instead of a macro and hand-written per-field clones.
- Tests no longer mutate the process environment (`init::run_with_env` takes the environment defaults explicitly).

## [0.0.4] - 2026-09-24
### Security
- **TOCTOU Vulnerability Fixes & Filesystem Hardening**: Removed redundant `fs::try_exists` checks across all file read, directory creation, and file deletion operations in favor of direct operations with explicit `ErrorKind::NotFound` matching, eliminating race conditions.
- **Data Race Elimination in Tests**: Replaced `unsafe { std::env::set_var/remove_var }` calls with isolated subprocess test runners to eliminate multithreaded environment mutation races.
- **Safe Secret Loading**: Loaded environment secrets in `EnvResolver` using scoped `dotenvy::from_path_iter` instead of mutating the process environment.
- **Inspect Secret Masking**: Added `hashedValue` to the secret field masking heuristic during Keycloak inspection.
- **Vault Path Sanitization**: Stripped leading slashes in Vault secret paths to prevent false-positive path traversal rejections.
- **Dependency Security Update**: Updated `rustls` dependency to resolve security advisory.

### Added
- **Authentication Flow Topological Staging & Auto-Adoption**:
  - Implemented topological dependency ordering (Tier 0 leaf/shared flows, Tier 1+ parent flows) to ensure correct creation sequence.
  - Added graceful HTTP 409 Conflict auto-adoption for auto-generated or shared sub-flows in Keycloak.
  - Added cycle detection (DFS), execution reference integrity checks (`flowAlias`), and requirement enum validation before API execution.
  - Added sub-flow check in `plan` to visualize topological dependencies and shared flows.
- **Compound & Embedded Secret Placeholders**: Added support for embedded and multi-variable placeholders (e.g. `"${HOST}:${PORT}"`) in secret resolution.
- **Cross-Extension Profile Overlays**: Unified `.yaml` and `.yml` extension handling across resource loaders, overlays, and pruning, allowing cross-extension overlay deep-merging (`name.{profile}.yaml` on `name.yml` and vice versa).
- **Interactive Review Mode for Components & Authenticator Configs**: Added interactive review mode support and prompt mutex synchronization across concurrent tasks during component and authenticator configuration reconciliation.
- **Key Rotation in `components/`**: Added key rotation support for both `keys/` and `components/` directories.
- **Workspace Pre-Validation in `plan` & `drift`**: Added automated workspace pre-validation with credential checks prior to initiating Keycloak API calls.
- **Actionable CLI Hints**: Added contextual guidance with recommended resolution steps when Keycloak authentication credentials or workspace directories are missing (suggesting `kaji init`).
- **Global CLI Flag Ergonomics**: Added `global = true` to top-level CLI flags, allowing options like `--server` or credentials to be placed after subcommands (e.g. `kaji plan --server ...`) and surfacing them in subcommand help menus.

### Changed
- **Workspace Scan & File I/O Optimization**: Parallelized directory metadata scanning using `tokio::task::JoinSet`, reducing workspace scan latency on large directories.
- **Memory & Allocation Efficiency**: Eliminated intermediate string allocations in `append_secrets` and switched from eager `format!` to lazy `.with_context(|| ...)` throughout error paths.

## [0.0.3] - 2026-08-11
### Security
- **Strict File Permissions**: Guaranteed restrictive file permissions on exported configuration files by removing `fs::write` fallbacks in `write_if_changed_with_mutex`.
- **Vault Path Traversal Prevention**: Fixed path traversal vulnerability in `VaultResolver` by implementing a chroot-style base URL containment check.

### Changed
- **N+1 API Call Optimization**: Eliminated N+1 request spikes when retrieving authenticator configurations by using a cached, stream-buffered (`buffered(10)`) approach for `AuthenticationFlow` execution fetching.
- **Redundant Disk I/O Reduction**: Optimized `append_secrets` performance by eliminating redundant file existence checks and disk re-reads.
- **Code Health & Refactoring**: Streamlined `authenticator_config` execution linking with idiomatic Rust iterators (`.is_some_and`, `.any`), replaced raw `unwrap()` calls in `generic.rs` with descriptive `expect()` messages, and cleaned up macro hygiene.

### Added
- **Test Suite Expansion**: Added comprehensive unit tests for `is_overlay_file` edge cases, `print_diff`, component indexing, primitive array sorting, and secret extraction within arrays.

## [0.0.2] - 2026-08-09
### Security
- **Secure File Writes**: Fixed TOCTOU race condition vulnerability on Unix systems in `write_secure` by setting permissions directly on open file descriptors.
- **Cross-Platform Security**: Enforced restricted file permissions on Windows during secure file writing.
- **TLS Enforcement**: Enforced HTTPS for all `KeycloakClient` and `VaultResolver` connections by default (except for `localhost` and `127.0.0.1`).
- **Credential Protection**: Redacted sensitive fields in `UserRepresentation` and `ClientRepresentation` `Debug` implementations to prevent accidental secret exposure in logs.
- **CLI Secret Safety**: Masked secret values in `clap` CLI environment variable displays.
- **Path Traversal Protection**: Sanitized path parsing in `VaultResolver`.

### Added
- **Project-Level Configuration (`kaji.toml` / `.kaji.toml`)**: Added support for local configuration files in project root or via `--config` / `KAJI_CONFIG`.
- **Collapsed & Interactive Diffs**: Unified diffs default to collapsed view (3 context lines) in `kaji plan` / `kaji drift`, with a `--verbose` flag for full diffs and interactive expansion choices during confirmation.
- **Graceful Timeout Handling**: Added configurable timeouts for unreachable Keycloak server instances.
- **CLI Visual Enhancements**: Standardized error display with `anyhow` context chains, routed progress/UI logs to `stderr`, and added visual hints.

### Changed
- **Performance Optimizations**: Added concurrent fetching of authentication flows and authenticator configs, generic resource caching in `KeycloakClient`, and optimized string/heap allocations in secret placeholder replacement.
- **Code Health & Refactoring**: Consolidated `plan::run` and `apply::run` parameters into structured context structs (`PlanArgs`, `ApplyArgs`, `ApplyContext`).
- **Test Coverage Expansion**: Added isolated unit and integration tests for client methods, identity providers, authentication flows, secrets appending, and edge cases.

## [0.0.1] - 2026-07-10
### Changed
- **Project Rebrand**: Renamed from `kcd` (Keycloak Configuration Drive) to `kaji` (舵, Japanese for *helm/rudder*). The new name reflects the tool's purpose — steering Keycloak configuration to a stable, declared state.
- Binary renamed from `kcd` to `kaji`.
- Plan artifact renamed from `.kcdplan` to `.kajiplan`.

## [2606.1.0] - 2026-06-05
### Added
- **Generic Reconciliation Engine**: Consolidated reconciliation logic for all resource types into a single, maintainable generic engine.
- **Environment Profiles**: Support for multiple environments (Dev, Staging, Prod) via `--profile` flag and `profiles/` directory.
- **Resource Overlays**: Support for `resource.{profile}.yaml` overlays with deep-merging.
- **Dependency-Aware (Staged) Application**: Ensured correct resource application order (Stages 0-3) to prevent race conditions.
- **Interactive Review Mode**: Added `--review` flag to `apply` command for granular change confirmation.
- **Enhanced UX**: Integrated `indicatif` for high-quality progress bars and spinners.
- **Plan Summary**: Added a concise summary of actions to the `plan` command.

### Changed
- Refactored `src/apply/` to remove hundreds of lines of redundant boilerplate code.
- Enhanced `KeycloakResource` trait to support generic ID management.
- Updated `plan` and `apply` command signatures to support profiles and enhanced UX.

## [2603.1.0] - 2026-03-22
### Added
- Adopted Calendar Versioning (CalVer).
- Added pre-built binary installation scripts (`install.sh`, `install.ps1`).
