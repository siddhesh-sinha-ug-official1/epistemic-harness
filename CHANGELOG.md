# Changelog

All notable changes to Epistemic Harness are documented here in [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) style, following [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed
- Split the monolithic `.github/workflows/ci.yml` matrix into 4 independent SHA-pinned platform workflows (`ci-ubuntu-310.yml`, `ci-ubuntu-312.yml`, `ci-windows-312.yml`, `ci-macos-312.yml`) with `.github/ci-channels.json`.
- Gated macOS behind a rolling `macos-verified` Git tag (currently pinned to `v0.5.0`, the last verified macOS run); `ci-macos-312.yml` verifies pending `vX.Y.Z` tags on `tags: v*.*.*`, every 6 hours, or via `workflow_dispatch` (selectable `macos-15`/`macos-26`/`macos-15-intel`/`macos-26-intel`) and fast-forwards `macos-verified` strictly after `verify` succeeds.

## [0.5.1] - 2026-12-29

### Security & Reliability
- **VaultLock Concurrency (`scripts/session_state.py`)**: Serialized stale-lock recovery under an atomic `.vault.lock.gc` mutex, wrote `owner.json` via temp file + `os.replace`, and required acquired state, matching `st_ino`, and matching `owner.json` token before deleting `.vault.lock` in `__exit__`.
- **PreToolUse MCP & Router-Only Guards (`scripts/hook_pre_tool_use.py`)**: Added server-namespaced `read_only_mcp_tools` (`server::tool`), camelCase `serverName`/`toolName` handling, removed the empty-`ServerName` `"jetbrains-router"` fallback, and unwrapped JetBrains Router-only `execute_tool` payloads against `NO_VERIFY_RE`, P10 AST checks, `setup-jetbrains --apply`, `scratch/` session-state/lock paths, and protected `.epistemic/` paths (`atlas.json`, `sub_atlases/`, `raw/`, `decisions/`, `model_policy.json`, `runtime/`).
- **Shell Wrapper Expansion (`scripts/hook_pre_tool_use.py`)**: Iteratively expanded flagged and path-qualified `cmd`, `pwsh`, `powershell`, `bash`, `sh`, and `zsh` invocations (including multi-segment `-c`/`-Command` chains) for P10 AST and `setup-jetbrains --apply` checks.
- **Session-State & Protected Vault Writes**: Blocked direct writes to `scratch/.session_lock` subpaths, core `.epistemic/` files, and enforced dialect-correct fail-closed `PreToolUse` with stderr error logging.
- **Loopback Proxy & Restricted-ACL Resilience (`scripts/ide_workspace.py`)**: Bypassed ambient `HTTP_PROXY`/`HTTPS_PROXY` on loopback JetBrains MCP probes via `ProxyHandler({})`, explicitly closed `HTTPError` responses, handled `OSError`/`PermissionError` in `_latest_jetbrains_dirs()`, and updated `clientInfo.version` to `0.5.1`.
- **Untrusted `.mcp.json` Isolation (`scripts/changelist_ledger.py`)**: Scanned user MCP configs before repo-local `.mcp.json`, restricted repo-local HTTP loopback probes strictly to trusted user-config ports without shadowing existing servers, and guarded cache directory reads against `OSError`.
- **Anti-Goodhart Verifier Guards**: Blocked `--no-verify` / `HUSKY=0`, tracked verifier file edits and suppression markers (`# noqa`, `# nosec`, `@unittest.skip`, `@pytest.mark.skip`, `eslint-disable`, `@ts-ignore`, `cleanroom:allow-fixture`) in `PostToolUse`/`Stop`, and added opt-in `lock_verifier_files`.

### Changed
- Added NFKC and bidi/zero-width Unicode stripping in `sanitize_untrusted_summary()`.
- Restricted model calibration updates exclusively to explicit verified runs (removed RPC non-crash auto-passes).
- Preserved negation handling on already-approved Roadmaps and enforced strict-mode mutating `run_command` gating.
- Hardened P10 AST checks (`from google import antigravity`, `import_module`, negative/non-positive-step slices, CRLF edits, `pwsh`/`bash -c`/`uv run --env-file`) and `cleanroom_audit.py` double-backslash Windows home path detection + `audit` subparser.
- Added `harness_audit.py doctor` with 7 live adversarial self-tests, reordered `SessionStart` for a cache-stable static prefix, trimmed `rules/AGENTS.md` to 2,251 bytes (`<= 2.5 KB`), added Complexity Contracts to all `SKILL.md` files, and bumped hook timeouts to `12s` with `swarm` `PostToolUse` tracking.
- Aligned suppression reminders to Rule 5, fixed `vault_cli.py <cmd> --root` in `SessionStart`, and clarified default adaptive mode vs `--strict` in `skills/epistemic-vault/SKILL.md`.

### Tests
- Added `test_f_v051_cleanroom_redteam_hardening` covering loopback proxy bypass, unreadable JetBrains config dirs, Router-only `execute_tool` defenses, flagged/path-qualified shell wrappers, `.session_lock` subpath denial, `VaultLock` safe release, and `.mcp.json` isolation (`59/59` passing).

## [0.5.0] - 2026-12-28

### Added
- One-Shot Roadmap Approval with closed-off `<artifactDirectoryPath>/scratch/` sandbox recon and presence-calibrated pacing (`INTERACTIVE` vs `OVERNIGHT`).
- `scripts/ide_workspace.py`: Live JetBrains 2026.3 `*Home` placeholder filtering, polyglot sub-root detection, single-JVM leases (`mount`/`release`), and dry-run-first `setup-jetbrains`.
- `scripts/harness_audit.py`: Zero-token transcript compliance scorecard.

## [0.4.1] - 2026-12-28

### Added
- Initial public multi-OS release with L1/L2 `.epistemic/` vault, ALCOA+ verbatim quote linting, generalized N-model Pareto allocator (`scripts/model_allocator.py`), 3-tier IDE MCP/Git changelist bridge (`scripts/changelist_ledger.py`), Power-of-10 orchestration linter (`scripts/p10_orchestration_lint.py`), and Cleanroom public-release auditor (`scripts/cleanroom_audit.py`).
