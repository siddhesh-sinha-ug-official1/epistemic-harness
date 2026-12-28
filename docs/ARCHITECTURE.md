# Epistemic Harness Architecture (`v0.4.1`)

`epistemic-harness` is a zero-dependency Python 3.10+ multi-harness plugin and verification toolkit that pairs grounded workspace memory with scope-bound lifecycle gates, policy-driven model allocation, IDE MCP changelist isolation, NASA JPL Power-of-10 orchestration checks, and cleanroom public-release auditing.

## Design Principles

1. **Primary-Source Grounding Over Parametric Recall**: Pre-training priors are treated as `UNVERIFIED_PRIOR`. Durable claims are stored as immutable verbatim `ALCOA+` cards (`.epistemic/raw/SRC-*.md`) with optional offline snapshots for deterministic substring verification, explicit conflict tags (`ALIGNED`, `TEMPORAL_UPDATE`, `SOURCE_CONFLICT`, `PREMISE_CONFLICT`), and a 4-state audit taxonomy (`VERIFIED_THEOREM`, `VALID_SPEC_OR_DEFINITION`, `REFUTED_CLAIM`, `OPEN_FRONTIER`).
2. **Zero-Dependency Deterministic Enforcement**: Mechanical invariants (JSONC parsing, path containment, secret redaction, AST safety, cleanroom privacy scanning, and policy validation) run in Python 3.10+ stdlib scripts (`0` LLM tokens, zero third-party `pip` packages).
3. **Zero-Fork Multi-Harness Composition**: One canonical `rules/AGENTS.md`, one progressive-disclosure `skills/` directory, one `eval/model_policy.json`, and one CLI suite serve **Google Antigravity**, **Claude Code**, **OpenAI Codex**, **Cursor**, and web-chat relays. Cold specification/design review delegates to the official **Elephant-Goldfish Model (`egm`)** when installed without duplicating its personas.
4. **Two-Mode Lifecycle Isolation**: Private prototyping (`in-house-build`) keeps `.epistemic/` memory, design drafts, and calibration records strictly separated from external publishing (`cleanroom-ship`), which exports and audits an isolated release tree in a fresh chat.

## System Data Flow

```mermaid
flowchart TD
    Boot["SessionStart Hook"] -->|"Injects vault_cli path & compact L1 index"| Agent["Main Agent Context"]
    User["User Request"] --> PreInv["PreInvocation Hook"]
    PreInv <-->|"Redacts secrets; matches delta aliases; updates scope state"| Vault[".epistemic/ Vault & Session State"]
    PreInv -->|"Injects <untrusted_vault_entry> handles"| Agent
    Agent -->|"Speculative Read-Only Discovery"| Read["Read Tools, IDE MCP PSI & epistemic-librarian"]
    Read -->|"Verbatim quotes + URIs + snapshots"| Vault
    Agent -->|"Commits SRC/DEC & proposes allowed_globs"| Vault
    Agent -->|"Mutating Tool / Subagent / Workflow"| PreTool["PreToolUse Gate (Dual-Dialect)"]
    PreTool -->|"Model Policy + P10 AST deny OR force_ask"| Exec["Approved Execution"]
    Exec --> Alloc["model_allocator.py & changelist_ledger.py"]
    Exec --> PostTool["PostToolUse Hook (Promotes scope & tracks edits)"]
    PostTool --> Vault
    Exec --> Stop["Stop Hook (1-shot vault_lint & omission check)"]
    Stop -->|"Checks vault when idle"| Vault
    Vault -->|"cleanroom_audit.py export"| Stage["Isolated Public Release Tree"]
```

## Core Subsystems

### 1. Lifecycle Hooks & Dual-Dialect Adapter (`scripts/hook_*.py`, `scripts/session_state.py`)
- **`hooks.json`** (Antigravity) and **`.claude-plugin/hooks/hooks.json`** (Claude Code) share the same Python entrypoints via `normalize_hook_payload` and `format_pre_tool_response` in `session_state.py`, invoking `python -B ... || python3 -B ... || py -3 -B ...` for cross-OS portability.
- **`SessionStart`** never auto-creates `.epistemic/`; when an opted-in vault exists it injects a compact L1 Atlas directory (or multi-vault index when multiple workspaces are open).
- **`PreInvocation`** runs on turn entry, deduplicates injected atlas handles per session inside `<untrusted_vault_entry>` tags, redacts secrets before prompt logging, and supports `O(1)` cross-chat UUID vault resolution.
- **`PreToolUse`** enforces model allocation policy, NASA JPL Power-of-10 AST validation on `run_workflow` and Python orchestration scripts, `runtime/` write denial, immutable `raw/` overwrite protection, and Backbrief scope gating (`force_ask`) while allowing read-only discovery, bookkeeping CLIs, and read-only verification commands (`SAFE_VERIFY_CMD_RE`).
- **`PostToolUse`** promotes approved Backbrief scopes without widening narrow globs and tracks mutated files per turn.
- **`Stop`** performs single-shot vault linting and milestone documentation checks when idle, halting cleanly when continuation or non-idle guards apply.

### 2. JSONC L1/L2 Vault & ALCOA+ Verbatim Linter (`scripts/vault_cli.py`, `scripts/vault_lint.py`)
- `.epistemic/atlas.json` uses JSONC-tolerant parsing (`//`, `#`, block comments, and trailing commas), capped at `64` active L1 entries and `24,000` bytes (`vault_template/atlas.json`).
- Atomic directory locking (`.epistemic/.vault.lock`) supports collision-free `--id auto` allocation across concurrent writes, with `.epistemic/.gitignore` excluding transient `runtime/` and `prompts/` logs.
- `vault_cli.py` manages `init`, `lookup`, `add-source` (single or batch array + offline snapshots in `raw/snapshots/`), `add-decision` (recording rejected options in `negative_results`), `supersede` (MESI invalidation without overwriting `raw/`), `propose-backbrief`, `set-state`, and `compact` (spilling cold or superseded entries into L2 `sub_atlases/`).
- `vault_lint.py` enforces ID/alias integrity, metadata drift checks (`VLT-METADATA-DRIFT`), workspace path containment (`VLT-PATH-ESCAPE`), decision wikilink and superseded-citation checks, ALCOA+ section headers, and whitespace-normalized verbatim quote checks against local files or offline snapshots (`--verify-local-quotes`).

### 3. Generalized $N$-Model Pareto Allocator (`scripts/model_allocator.py`, `eval/`)
- Reads configurable candidate pools, capability tags, relative costs, and hard policy bans from `eval/model_policy.json` (with optional per-project override at `.epistemic/model_policy.json`). Default profiles cover `antigravity_gen4`, `claude_code`, and `codex_cli`.
- Blocks omitted `Model`, `inherit`, policy-denied patterns (e.g., `flash`, `flash_lite`, generic `pro`, Gemini-3-era patterns in `antigravity_gen4`), missing `[MODEL_REASON: ...]` justifications, and monoculture `type="self"` independent-audit calls.
- Supports online Bayesian calibration (`eval/calibration_store.json`), small-chunk canary probing (`canary`), one-off net-utility routing (`route`), Pareto frontier pruning (`pareto`), sandbox-verified Failure Packets, clean-slate rollback escalation (`escalate`), and diminishing-returns stopping.
- `eval/benchmark_allocator.py` validates policy blocks, canary lock-in, and escalation/stopping deterministically; `eval/score_traces.py` scores native JSONL transcripts and tagged web transcripts.

### 4. 3-Tier IDE MCP & Snapshot Changelist Bridge (`scripts/changelist_ledger.py`)
- `detect` probes local MCP configurations and CLI binaries to classify the active environment into:
  - **`LEVEL_1_JETBRAINS_NATIVE_CHANGELIST`**: Live JetBrains MCP exposing native `create_changelist`/`get_changelists` plus PSI tools (`search_symbol`, `analyze_calls`, `get_file_problems`) and Router-only `execute_tool`.
  - **`LEVEL_2_IDE_PSI_WITH_LEDGER`**: Live IDE MCP PSI tools (such as `flutter_dart-mcp-server`) paired with local ledger snapshots.
  - **`LEVEL_3_CLI_GIT_SNAPSHOT_LEDGER`**: Headless CLI environments backed by baseline file snapshots, `git`, and local linters.
- `begin`, `record`, and `rollback` maintain per-task change isolation and instant clean-slate revert on verifier failure, rejecting path-traversal targets.

### 5. NASA JPL Power-of-10 AST Linter & SDK Runner (`scripts/p10_orchestration_lint.py`, `orchestration/safe_agy_runner.py`)
- `p10_orchestration_lint.py` audits `run_workflow` scripts and transitive local imports of `google.antigravity` orchestration code across eight rules: `P10-R1` (no recursion), `P10-R2` (bounded loops), `P10-R3` (compile-time budget ceilings), `P10-R4` (bounded fan-out and subagent depth), `P10-R5` (function size and assertion density), `P10-R6` (safe cancellation unwinding), `P10-R7` (await, return, schema, and `stop_reason` checks), and `P10-R8` (no dynamic exec and least privilege).
- `orchestration/safe_agy_runner.py` supplies standalone SDK wrappers (`OrchestrationBudget`, `estimate_dry_run`, `clamp_fanout`, `StagnationCircuitBreaker`, `IdempotencyLedger`, `check_stop_reason`, `build_safe_sdk_config`), kept separate from `run_workflow`'s sandbox.

### 6. Cleanroom Exporter & Pre-Release Auditor (`scripts/cleanroom_audit.py`)
- `export` copies a source tree strictly outside the repository, excluding `.epistemic/`, internal planning/review filenames, and sensitive credential filenames, with optional external `--handoff-out` export.
- Audit mode (`--profile public-release` or `plugin-dev`, optional `--run-ruff`) checks for `.epistemic/` presence, leaked internal docs, Git commit-history leaks (`CLN-GIT-HISTORY-LEAK`), sensitive files (`CLN-SECRET-FILE`), credential patterns (`CLN-SECRET`), workstation home paths (`CLN-HOME-PATH`), conversation UUIDs (`CLN-CHAT-UUID`), Lean `sorry`/`admit` stubs (`CLN-LEAN-SORRY`), unpinned GitHub Actions (`CLN-UNPINNED-ACTION`), and Python/JSON/PowerShell AST validity.

## Security & Privacy Model

- **Untrusted Context Boundaries**: Injected vault handles and excerpts are fenced inside `<untrusted_vault_entry>` tags so stored notes cannot spoof system instructions.
- **Secret Redaction & Git Hygiene**: Prompt logs strip API key/token patterns before persistence and are gitignored via `.epistemic/.gitignore`.
- **Immutability & Path Containment**: Existing `.epistemic/raw/` source cards are immutable against overwrites and direct edits; `vault_lint.py` and `changelist_ledger.py` reject paths escaping the workspace root.
- **Zero Auth-Store Inspection**: Tooling operates strictly on the target workspace and configured IDE MCP endpoints; it never reads or scrapes user AI/CLI credential stores.
- **Supply-Chain Pinning**: GitHub Actions workflows run with `permissions: contents: read` and pin every third-party action to a full 40-character commit SHA.
