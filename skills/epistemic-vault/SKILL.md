---
name: epistemic-vault
description: >-
  Manages the workspace .epistemic/ external memory vault, including L1 Atlas
  alias lookups, verbatim ALCOA+ primary-source registration, decision &
  negative-result notebooks, MESI fact invalidation, L2 sub-atlas compaction,
  and lossless shift-handoff state resets. Use when initializing or updating
  .epistemic/ memory, recording architectural decisions, or preparing a clean
  session reset instead of lossy compaction.
---

# Epistemic Vault Runbook

> **Complexity Contract** — *When to skip:* trivial 1–2 file scratch scripts. *Expected overhead:* minimal (0-token stdlib CLI). *Lightweight fallback:* call `vault_cli.py lookup` / `set-state` directly without creating full source batches.

Use `vault_cli.py`, `vault_lint.py`, `model_allocator.py`, `changelist_ledger.py`, and `cleanroom_audit.py` (resolved path injected at `SessionStart`, or `<plugin_dir>/scripts/`) to manage externalized working memory without third-party dependencies.

## 1. Initialize or Inspect a Workspace Vault

```powershell
python "<plugin_dir>/scripts/vault_cli.py" init --root "<workspace>"
python "<plugin_dir>/scripts/vault_cli.py" lookup --root "<workspace>" --query "hook timeout schema"
```

- `init` creates `.epistemic/{raw,raw/snapshots,decisions,prompts,sub_atlases,runtime}`, `.epistemic/.gitignore` (excluding `runtime/` and `prompts/` from Git), `atlas.json`, and `active_state.md`.
- `atlas.json` accepts JSONC (`//` and `#` comments + trailing commas), capped at `64` active L1 entries and `24,000` bytes. `SessionStart` injects a compact `<= 2,500`-char `<l1_atlas_directory>` table of contents (or `<multi_vault_workspace_index>` when multiple app vaults are open simultaneously).
- **Concurrent Multi-App & Previous-Chat UUID Routing**: Multiple apps and chats can run concurrently without interference—each app vault keeps isolated sticky Backbrief globs (`vault_scopes[app_root]`) routed from the target file path, and referencing any previous conversation UUID (`<8-4-4-4-12>`) in a prompt resolves `brain/<uuid>/` in `O(1)` and pages in that app's `.epistemic/` vault automatically even when no sidebar workspace is active.

## 2. Commit Verbatim Primary Sources (`--json-file` Single or Batch Array + Snapshots)

Write a single JSON object **or a JSON array of source objects** (from a batched `epistemic-librarian` run on the cheapest policy-eligible extraction model in `eval/model_policy.json`, e.g. `Gemini Hydrogen (Low)` — never `inherit` or denied legacy/Flash models) to `<artifactDirectoryPath>/scratch/src_payload.json` via `write_file` and commit via `--json-file` (`"id": "auto"` allocates collision-free `SRC-NNN` IDs under `.vault.lock`). Pass `"snapshot"` (or `--snapshot-file`) for both `https://` URIs and cross-chat local `file:///` URIs so `.epistemic/raw/snapshots/<SRC-ID>.txt` guarantees portable offline `--verify-local-quotes` verification even inside sandboxed shells:

```powershell
python "<plugin_dir>/scripts/vault_cli.py" add-source --root "<workspace>" --json-file "<scratch_dir>/src_payload.json"
```

## 3. Log Contemporaneous ALCOA+ Decisions & Negative Results

Stage decision JSON to `<scratch_dir>/dec_payload.json` and run `add-decision --json-file` so rejected options automatically enter `negative_results`:

```powershell
python "<plugin_dir>/scripts/vault_cli.py" add-decision --root "<workspace>" --json-file "<scratch_dir>/dec_payload.json"
```

## 4. Sticky Scoped Backbriefs, Supersede, Compact, Calibration & Lint

- **Register Sticky Scoped Backbrief before mutations** (clicking **Proceed** on an artifact or replying affirmatively unlocks approved execution until `[reset-scope]`; adaptive expansions are logged for Checkpoint, while `--strict` enforces hard glob fencing):
  `python "<plugin_dir>/scripts/vault_cli.py" propose-backbrief --root "<workspace>" --conversation-id "<id>" --summary "Update parser and add unit tests" --paths "src/**,tests/**"`
- **MESI Invalidation (never overwrite `raw/SRC-*.md`)**:
  `python "<plugin_dir>/scripts/vault_cli.py" supersede --root "<workspace>" --old-id SRC-001 --new-id SRC-006`
- **Spill `SUPERSEDED` or cold entries to L2 Sub-Atlas**:
  `python "<plugin_dir>/scripts/vault_cli.py" compact --root "<workspace>" --domain "legacy-auth" --aliases "oauth1,legacy token"`
- **Update Shift-Handoff State before Milestone / Session Reset**:
  `python "<plugin_dir>/scripts/vault_cli.py" set-state --root "<workspace>" --objective "Phase 2 parser complete; run integration benchmarks next" --handles "SRC-006,DEC-002"`
- **Validate Vault, Metadata Sync (`VLT-METADATA-DRIFT`), and Local/Snapshot Verbatim Spans**:
  `python "<plugin_dir>/scripts/vault_lint.py" --root "<workspace>" --verify-local-quotes`
- **Subprocess / Test Isolation**: Set `EPISTEMIC_DISABLE_SESSION_BIND=1` when running automated test suites that call `vault_cli.py` against temporary directories so live session state is never polluted.
