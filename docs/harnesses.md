# Cross-Harness Compatibility & IDE MCP Guide

`epistemic-harness` follows the **zero-fork single-repository** pattern (matching `google/elephant-goldfish-model`): one canonical `rules/AGENTS.md`, one `skills/` tree (`agentskills.io` progressive disclosure), one `eval/model_policy.json`, and one zero-dependency Python 3.10+ CLI suite (`scripts/`) serve every supported AI coding harness.

## Supported Harnesses

| Harness | Manifest / Rules Entry | Skills Path | Enforcement & Hooks | Model Policy Profile |
| :--- | :--- | :--- | :--- | :--- |
| **Google Antigravity** (App / CLI / IDE Ext) | `plugin.json`, `hooks.json`, `rules/AGENTS.md` | `skills/` | Full native lifecycle hooks (`SessionStart`, `PreInvocation`, `PreToolUse`, `PostToolUse`, `Stop`) | `antigravity_gen4` (bans `inherit`, `Flash`, `Flash Lite`, generic `pro`, Gemini-3-era) |
| **Claude Code** (`v2.1.277+`) | `.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json`, root `AGENTS.md` | `skills/` (via manifest) | `.claude-plugin/hooks/hooks.json` (`SessionStart`, `UserPromptSubmit`, `PreToolUse`, `PostToolUse`, `Stop`) + `.claude-plugin/agents/` | `claude_code` (`haiku` / `sonnet` / `opus` — edit `eval/model_policy.json`) |
| **OpenAI Codex** | `.codex-plugin/plugin.json`, `.agents/plugins/marketplace.json`, `AGENTS.md` | `skills/` (`.agents/skills/` compatible) | CLI scripts invoked directly (`vault_cli.py`, `model_allocator.py`, `cleanroom_audit.py`) | `codex_cli` |
| **Cursor** | `.cursor/rules/epistemic-harness.mdc`, `AGENTS.md` | `skills/` (`.agents/skills/` compatible) | CLI scripts + Cursor rule contract | Customize in `eval/model_policy.json` |
| **Web Chats (Gems / ChatGPT / Claude.ai)** | `portable_gem/` | `universal_production_prompt_v5.md` + `01_system_gem_instruction.md` | Prompt-level Mode 3 User-Relay Loop | Manual model selection |

## Quick Activation by Harness

- **Google Antigravity**: Run `python scripts/install_plugin.py` (use `--dry-run` or `--dest <dir>` to preview; verifies SHA-256 without modifying `config.json`).
- **Claude Code**: Load directly with `claude --plugin-dir .` (or register `.claude-plugin/marketplace.json` as a local marketplace).
- **OpenAI Codex**: Register the repository root via `.agents/plugins/marketplace.json` (`source: local`, `installation: AVAILABLE`).
- **Cursor**: Open the repository so `.cursor/rules/epistemic-harness.mdc` applies automatically, and invoke `scripts/*.py` as needed.

## Composing with Official `egm` (Elephant-Goldfish Model)

Install `egm` alongside `epistemic-harness` with **zero persona duplication**:
- **`egm`** owns stateless cold spec/design reviews (`/egm-brainstorm`, `/egm-draft`, `/egm-review-loop`, `/egm-drift-report`).
- **`epistemic-harness`** owns persistent `.epistemic/` memory, Analogy De-Literalization in Backbrief intake, policy-enforced $N$-model Pareto allocation (`model_allocator.py`), IDE MCP/Git Changelists (`changelist_ledger.py`), Power-of-10 orchestration gates, and Two-Mode isolation (`in-house-build` vs. `cleanroom-ship`).

## IDE MCP Server Setup (PyCharm, IntelliJ IDEA, RustRover, Dart/Flutter)

IDE MCP servers let lower-cost models navigate codebases semantically (`search_symbol`, `analyze_calls`, `get_symbol_info`, `get_file_problems`, `rename_refactoring`) and isolate per-task mutations (`create_changelist`, `get_changelists`) without burning context tokens on blind chunked file reads.

1. **JetBrains IDEs (2025.2+ / 2026+)**:
   - Enable the built-in MCP server in `Settings | Tools | MCP Server` (or `Settings | AI | MCP Server`).
   - Enable **Router-only mode** (`execute_tool`) for low-cost executors so unused tool schemas do not bloat context windows.
   - Verify live detection and capability tier:
     ```powershell
     python scripts/changelist_ledger.py detect
     ```
2. **Fallback Levels (`changelist_ledger.py`)**:
   - **Level 1 (`LEVEL_1_JETBRAINS_NATIVE_CHANGELIST`)**: Live JetBrains MCP exposing `create_changelist`/`get_changelists` + PSI tools.
   - **Level 2 (`LEVEL_2_IDE_PSI_WITH_LEDGER`)**: Live IDE MCP with PSI tools (e.g., JetBrains 2025.2+ or `flutter_dart-mcp-server`) paired with `changelist_ledger.py` snapshot/Git isolation.
   - **Level 3 (`LEVEL_3_CLI_GIT_SNAPSHOT_LEDGER`)**: Headless CLI environments (Claude Code, Codex, Cursor) using `changelist_ledger.py` baseline file snapshots + `git` + local linters (`ruff`, `cargo check`, `dart analyze`).

## Customizing `eval/model_policy.json`

Edit `eval/model_policy.json` (or drop a project override at `.epistemic/model_policy.json`) to:
- Switch `"active_profile"` (`antigravity_gen4`, `claude_code`, `codex_cli`, or your own arbitrary $N$-model candidate pool).
- Tune `"denied_model_patterns"` (Antigravity default bans `inherit`, `flash`, `flash_lite`, generic `pro`, and `gemini-3*`/`2*`/`1*`).
- Toggle `"require_justification"` (enforces `[MODEL_REASON: ...]` in every subagent prompt).
