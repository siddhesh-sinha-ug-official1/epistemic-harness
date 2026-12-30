# Epistemic Harness (`v0.5.1`)

[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-blue.svg)](LICENSE)
[![CI (Ubuntu 3.10)](https://github.com/siddhesh-sinha-ug-official1/epistemic-harness/actions/workflows/ci-ubuntu-310.yml/badge.svg)](https://github.com/siddhesh-sinha-ug-official1/epistemic-harness/actions/workflows/ci-ubuntu-310.yml)
[![CI (Ubuntu 3.12)](https://github.com/siddhesh-sinha-ug-official1/epistemic-harness/actions/workflows/ci-ubuntu-312.yml/badge.svg)](https://github.com/siddhesh-sinha-ug-official1/epistemic-harness/actions/workflows/ci-ubuntu-312.yml)
[![CI (Windows 3.12)](https://github.com/siddhesh-sinha-ug-official1/epistemic-harness/actions/workflows/ci-windows-312.yml/badge.svg)](https://github.com/siddhesh-sinha-ug-official1/epistemic-harness/actions/workflows/ci-windows-312.yml)
[![CI (macOS 3.12 Gate)](https://github.com/siddhesh-sinha-ug-official1/epistemic-harness/actions/workflows/ci-macos-312.yml/badge.svg)](https://github.com/siddhesh-sinha-ug-official1/epistemic-harness/actions/workflows/ci-macos-312.yml)

An open-source, zero-fork multi-harness plugin and zero-dependency Python 3.10+ safety toolkit for **Google Antigravity**, **Claude Code**, **OpenAI Codex**, **Cursor**, and web chats. Composes cleanly with the official **Elephant-Goldfish Model (`egm`)** without duplicating its reviewer personas.

In short, Epistemic Harness stops long AI coding sessions from losing constraints, overwriting facts from memory, or burning expensive frontier models on routine lookups: it keeps verified decisions in a plain-text `.epistemic/` workspace folder, gates risky edits and subagent calls with deterministic Python hooks, and separates private prototyping from clean public GitHub releases.

## Core Capabilities

1. **Epistemic Grounding & 4-State Audit Hygiene**: Pre-training weights are treated strictly as `UNVERIFIED_PRIOR`. Claims are verified against primary sources stored as immutable verbatim `ALCOA+` cards (`.epistemic/raw/SRC-*.md` + offline snapshots), surfacing `PRIOR vs. EVIDENCE` tensions (`ALIGNED`, `TEMPORAL_UPDATE`, `SOURCE_CONFLICT`, `PREMISE_CONFLICT`) and classifying audited artifacts into `VERIFIED_THEOREM`, `VALID_SPEC_OR_DEFINITION`, `REFUTED_CLAIM`, or `OPEN_FRONTIER` so valid definitions are never discarded alongside failed claims.
2. **L1 Atlas Demand Paging & Multi-App Isolation**: `.epistemic/atlas.json` (JSONC-tolerant, `<= 64` entries / `<= 24,000` bytes) maps canonical IDs and synonym aliases with lockfile auto-IDs, per-app sticky Backbrief scopes (`vault_scopes`), and `O(1)` cross-chat UUID vault resolution.
3. **One-Shot Roadmap Approval, Sandbox Recon & Presence-Calibrated Pacing**: Before workspace mutations, intake separates **Hard Constraints** from **Cross-Domain Analogies** and allows read-only inspection plus closed-off `<artifactDirectoryPath>/scratch/` probe scripts immediately. Once you approve the Roadmap once (`propose-backbrief`, or `[fast]`/`[auto]`), edits, `run_command`, `run_workflow`, MCP tools, and compliant subagents run **popup-free** (Turbo-compatible), adapting smoothly to new empirical findings and surfacing path expansions or forks in one batched Checkpoint (`--strict` opts into hard glob fencing; host `setup-jetbrains --apply` always confirms). Presence cues (`/goal`, `[overnight]`) shift pacing to front-load upfront questions and defer only irreversible forks to a Morning Checkpoint.
4. **Generalized $N$-Model Pareto Capability Allocator (`scripts/model_allocator.py`)**:
   - Policy-driven hard enforcement (`eval/model_policy.json`) banning omitted `Model`, `model="inherit"`, configurable denied legacy model patterns, and monoculture `type="self"` "independent" audits, while requiring explicit `[MODEL_REASON: ...]` justifications.
   - Online Bayesian calibration (`eval/calibration_store.json`), small-chunk **Canary Calibration** with multi-family Pareto equivalence pruning for recurring batches, utility pre-routing (`arXiv:2410.10347` + `AutoMix` $R = P - \lambda C$) for one-off tasks, clean-slate rollback + sandbox-verified Failure Packets (`SuperScout`), and diminishing-returns / `2-strike` optimal stopping.
5. **Live Multi-Project IDE MCP Pooling & Anti-Fallback Guards (`scripts/ide_workspace.py`, `scripts/changelist_ledger.py`, `scripts/harness_audit.py`)**: Queries running JetBrains 2026.3 MCP HTTP servers (`RustRover`, `PyCharm`, `IntelliJ IDEA`) for exact open projects (distinguishing real mounted roots from `*Home` placeholders like `PyCharmHome`/`RustRoverHome`), detects polyglot sub-roots (`native/Cargo.toml` + `pubspec.yaml` for `flutter_dart-mcp-server` dynamic `roots`), manages single-JVM per-conversation leases (`mount`/`release`), offers dry-run-first `setup-jetbrains`, enforces mid-turn anti-fallback alerts, and scores real chat compliance via `harness_audit.py`.
6. **Two-Mode Lifecycle Isolation (`in-house-build` vs. `cleanroom-ship`)**: Keeps private prototyping (`.epistemic/` memory, prior-chat handoffs, EGM spec-hardening, vertical-slice torture tests) strictly separated from final public GitHub release (`cleanroom-ship` in a fresh chat gated by 0-token `scripts/cleanroom_audit.py`).
7. **NASA JPL Power-of-10 Orchestration Safety (`scripts/p10_orchestration_lint.py` + `orchestration/safe_agy_runner.py`)**: Static AST verification + runtime circuit breakers and idempotency ledgers for Python SDK and `run_workflow` scripts.

---

## Repository Layout

```text
epistemic-harness/
├── .github/
│   ├── ci-channels.json                # Independent per-platform verified channel manifest
│   └── workflows/
│       ├── ci-ubuntu-310.yml           # SHA-pinned Ubuntu Python 3.10 CI
│       ├── ci-ubuntu-312.yml           # SHA-pinned Ubuntu Python 3.12 CI
│       ├── ci-windows-312.yml          # SHA-pinned Windows Python 3.12 CI
│       └── ci-macos-312.yml            # Gated macOS Python 3.12 promotion workflow (`macos-verified`)
├── plugin.json                         # Antigravity plugin manifest (v0.5.1)
├── hooks.json                          # Antigravity lifecycle hooks
├── LICENSE                             # GNU Affero General Public License v3.0
├── LICENSE-EXCEPTIONS.md               # User Workspace & Generated Output Exception + Commercial License
├── NOTICE                              # Copyright & fork attribution notice
├── CITATION.cff                        # Citation metadata
├── CONTRIBUTING.md                     # Contributor & verification guide
├── pyproject.toml                      # Zero-token ruff lint configuration
├── .claude-plugin/                     # Claude Code zero-fork plugin, hooks & agent adapter
├── .codex-plugin/ & .agents/plugins/   # OpenAI Codex / ChatGPT zero-fork manifests
├── .cursor/rules/                      # Cursor .mdc rule adapter
├── rules/AGENTS.md                     # Lean always-on behavioral contract (< 65 lines)
├── AGENTS.md                           # Cross-harness root instructions entry
├── vault_template/                     # Starter atlas.json & active_state.md templates
├── agents/epistemic-librarian.md       # Read-only primary-source extraction subagent
├── skills/
│   ├── in-house-build/SKILL.md         # Mode 1: Private prototyping, canary calibration & IDE MCP
│   ├── cleanroom-ship/SKILL.md         # Mode 2: Separate-chat Cleanroom GitHub Release gate
│   ├── epistemic-vault/SKILL.md        # .epistemic/ vault & shift-handoff runbook
│   └── p10-orchestration/SKILL.md      # Power-of-10 & model policy safety runbook
├── scripts/
│   ├── session_state.py                # JSONC parser, .vault.lock, multi-app scope machine
│   ├── vault_cli.py & vault_lint.py    # Deterministic vault CLI & ALCOA+ verbatim/snapshot linter
│   ├── model_allocator.py              # Generalized N-model Pareto allocator & policy validator
│   ├── changelist_ledger.py            # 3-tier IDE MCP & Git/snapshot changelist bridge
│   ├── ide_workspace.py                # Live JetBrains/Dart MCP discovery, leases & setup-jetbrains
│   ├── harness_audit.py                # Zero-token transcript scorecard for hook/MCP compliance
│   ├── cleanroom_audit.py              # 0-token pre-release privacy/AST/license/no-sorry gate
│   ├── p10_orchestration_lint.py       # Static Python AST verifier for SDK & run_workflow
│   ├── install_plugin.py               # Deterministic global installer + SHA-256 verifier
│   └── hook_*.py                       # Lifecycle hook entrypoints (Python 3.10+ stdlib only)
├── eval/
│   ├── model_policy.json               # Configurable N-model pools, bans & read-only MCP allowlist
│   ├── calibration_store.json          # Persistent online Bayesian pass-rate/cost ledger
│   ├── benchmark_allocator.py          # Deterministic small-task calibration benchmark
│   └── score_traces.py                 # Dual-format 4x6 trajectory + spend/policy scorer
├── orchestration/safe_agy_runner.py    # Standalone SDK BudgetConfig, dry-run & circuit breakers
├── portable_gem/                       # Universal Production Prompt v5 + hookless web-chat pack
├── docs/
│   ├── ARCHITECTURE.md                 # System data flow, subsystems & security model
│   └── harnesses.md                    # Cross-harness install & IDE MCP setup guide
└── tests/test_epistemic_harness.py     # End-to-end deterministic unit & subprocess test suite
```

---

## Platform Verified Branches

Each platform target has its own independent CI workflow and rolling **`verified/*` Git branch** that fast-forwards strictly after that platform's checks pass — so hosted macOS runner queues never block Linux/Windows branches or move macOS onto an unverified release:

| Platform Target | Workflow | Rolling Branch | Current Verified Commit / Tag |
| :--- | :--- | :--- | :--- |
| **Ubuntu (Python 3.10)** | `ci-ubuntu-310.yml` | `verified/ubuntu-3.10` | `v0.5.1` (`main` @ `ff94e2e`) |
| **Ubuntu (Python 3.12)** | `ci-ubuntu-312.yml` | `verified/ubuntu-3.12` | `v0.5.1` (`main` @ `ff94e2e`) |
| **Windows (Python 3.12)** | `ci-windows-312.yml` | `verified/windows-3.12` | `v0.5.1` (`main` @ `ff94e2e`) |
| **macOS (Python 3.12)** | `ci-macos-312.yml` | `verified/macos-3.12` | `v0.5.0` (`e449f14`, tag `macos-verified`) — advances to `v0.5.1` once `ci-macos-312.yml` passes |

Pull the latest **CI-verified** branch for any platform:

```bash
git clone --branch verified/macos-3.12 https://github.com/siddhesh-sinha-ug-official1/epistemic-harness.git
# Or: verified/ubuntu-3.10 | verified/ubuntu-3.12 | verified/windows-3.12
```

Machine-readable channel metadata lives in [`.github/ci-channels.json`](.github/ci-channels.json).

## Quickstart & Verification

Requires **Python 3.10+ standard library only** (zero third-party `pip` packages):

```bash
# 1. Run unit & subprocess test suite
python -B -m unittest discover -s tests -v

# 2. Initialize & lint a workspace vault (with offline/local verbatim quote checks)
python scripts/vault_cli.py init --root ./my-project
python scripts/vault_lint.py --root ./my-project --verify-local-quotes

# 3. Run allocator calibration benchmark & IDE MCP detection
python eval/benchmark_allocator.py
python scripts/ide_workspace.py inspect --root ./my-project
python scripts/changelist_ledger.py detect
python scripts/harness_audit.py doctor
python scripts/harness_audit.py --recent 10

# 4. Run 0-token cleanroom hygiene audit (public-release or plugin-dev)
python scripts/cleanroom_audit.py audit --root . --profile public-release

# 5. Install / update globally for Google Antigravity (use --help or --dry-run to preview)
python scripts/install_plugin.py
```

## Documentation & Feedback

- Architecture and security model: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- **Claude Code**, **OpenAI Codex**, **Cursor**, **EGM** composition, and **JetBrains / Dart MCP** setup: [docs/harnesses.md](docs/harnesses.md)
- Contributing & verification checklist: [CONTRIBUTING.md](CONTRIBUTING.md)
- Bug reports and feature requests: [GitHub Issues](https://github.com/siddhesh-sinha-ug-official1/epistemic-harness/issues)

---

## License

Licensed under the **GNU Affero General Public License v3.0** ([`LICENSE`](LICENSE)) with the **User Workspace & Generated Output Exception** ([`LICENSE-EXCEPTIONS.md`](LICENSE-EXCEPTIONS.md)) and attribution notice ([`NOTICE`](NOTICE)): codebases, projects, `.epistemic/` vaults, and outputs you build using Epistemic Harness remain yours under any license without AGPL restrictions, while redistributed forks or hosted/SaaS deployments adapting the harness, prompts, hooks, or scripts must retain [`NOTICE`](NOTICE) (crediting Siddhesh Sinha, `@siddhesh-sinha-ug-official1`) and share source under AGPL-3.0. For commercial licensing inquiries, email `siddhesh.sinha.ug.official1@gmail.com`.
