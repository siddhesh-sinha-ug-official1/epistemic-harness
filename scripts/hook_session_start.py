"""SessionStart lifecycle hook: injects vault L1 Atlas or non-vault multi-file IDE MCP workspace status."""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from ide_workspace import inspect_workspace_ides
from session_state import (
    classify_model_tier,
    discover_active_project_roots,
    discover_all_vault_workspaces,
    format_session_start_response,
    load_jsonc_file,
    load_session_state,
    normalize_hook_payload,
    register_vault_roots,
    resolve_session_file,
    sanitize_untrusted_summary,
    save_session_state,
)

MAX_DIRECTORY_CHARS = 2500
READ_DO_CONTRACT = (
    "Read-Do Contract: (1) Recon & closed-off scratch/ sandbox probes allowed first; "
    "propose ONE concise Roadmap (propose-backbrief; front-load questions when presence=OVERNIGHT) before real workspace edits. "
    "Once approved once, execution runs popup-free and adapts within the workspace (batch trade-offs in Checkpoint). "
    "(2) Verify claims via primary sources; flag PRIOR vs EVIDENCE tension. "
    "(3) Log architectural dilemmas + rejected options to decisions/. "
    "(4) Orchestration Python/workflows must pass P10 static bounds. "
    "(5) Never silently abandon mounted or required IDE/Dart MCP tools; ask user or mount explicitly."
)


def _safe_ide_probe(ws: Path, shared_cache: dict[str, dict[str, Any]] | None = None) -> dict[str, Any]:
    try:
        return inspect_workspace_ides(ws, live_probe=True, http_timeout=0.3, shared_probe_cache=shared_cache)
    except Exception:
        return {"is_multi_file_repo": False, "ide_statuses": [], "compact_summary": "", "needs_user_action": False}


def _build_l1_directory_block(entries: list[dict], negs: list[dict]) -> str:
    """Render a prefix-cached <= 2,500-char L1 Atlas table of contents for semantic synonym resolution."""
    header = "<l1_atlas_directory>"
    footer = "</l1_atlas_directory>"
    body_lines: list[str] = []
    for entry in entries:
        eid = sanitize_untrusted_summary(str(entry.get("id", "")), max_len=24)
        kind = sanitize_untrusted_summary(str(entry.get("kind", "source")), max_len=16)
        term = sanitize_untrusted_summary(str(entry.get("term", "")), max_len=90)
        raw_aliases = [sanitize_untrusted_summary(str(a), max_len=36) for a in (entry.get("aliases") or [])[:6]]
        alias_str = ", ".join(a for a in raw_aliases if a) or "-"
        body_lines.append(f"{eid} | {kind} | {term} | aliases: {alias_str}")
    for neg in negs:
        nid = sanitize_untrusted_summary(str(neg.get("id", "")), max_len=24)
        idea = sanitize_untrusted_summary(str(neg.get("rejected_idea", "")), max_len=85)
        rsn = sanitize_untrusted_summary(str(neg.get("reason", "")), max_len=95)
        body_lines.append(f"{nid} | negative | Avoid: {idea} ({rsn})")

    if not body_lines:
        return f"{header}\n(empty vault — add primary sources via vault_cli.py add-source)\n{footer}"

    kept: list[str] = []
    used = len(header) + len(footer) + 2
    reserve_suffix = 72
    total_items = len(body_lines)
    for idx, line in enumerate(body_lines):
        projected = used + len(line) + 1
        remaining = total_items - (idx + 1)
        budget = MAX_DIRECTORY_CHARS - (reserve_suffix if remaining > 0 else 0)
        if projected > budget:
            omitted = total_items - idx
            kept.append(f"... (+{omitted} more L1 items; query via vault_cli.py lookup)")
            break
        kept.append(line)
        used = projected

    block = f"{header}\n" + "\n".join(kept) + f"\n{footer}"
    return block[:MAX_DIRECTORY_CHARS]


def _extract_one_line_objective(vault_dir: Path) -> str:
    state_md = vault_dir / "active_state.md"
    if not state_md.is_file():
        return "No active objective recorded."
    txt = state_md.read_text(encoding="utf-8", errors="ignore")
    m = re.search(r"Current Objective\*\*:\s*(.+)", txt)
    if m:
        return sanitize_untrusted_summary(m.group(1).strip(), max_len=130)
    lines = [ln.strip() for ln in txt.splitlines() if ln.strip() and not ln.startswith("#")]
    return sanitize_untrusted_summary(lines[0], max_len=130) if lines else "Ready."


def build_single_vault_boot_summary(
    workspace: Path,
    cli_path: str,
    tier: str,
    include_contract: bool = True,
    ide_summary: str = "",
) -> tuple[str | None, str | None]:
    """Build (boot_text, parse_warning) for a single .epistemic/ vault."""
    vault = workspace / ".epistemic"
    atlas_path = vault / "atlas.json"
    try:
        atlas = load_jsonc_file(atlas_path)
    except Exception as exc:
        warn = f"**Epistemic Harness Warning**: Failed to parse `{atlas_path.as_posix()}` (`{exc}`). Fix JSONC syntax."
        return None, warn

    entries = [e for e in (atlas.get("entries") or []) if e.get("status") == "VALID"]
    negs = list(atlas.get("negative_results") or [])
    state_md = vault / "active_state.md"
    handoff = ""
    if state_md.is_file():
        lines = state_md.read_text(encoding="utf-8", errors="ignore").splitlines()[:20]
        handoff = "\n".join(lines).strip()

    msg_lines: list[str] = []
    if include_contract:
        msg_lines.append(READ_DO_CONTRACT)
    msg_lines.append(f"Vault root: {vault.as_posix()} | CLI: python \"{cli_path}\" <cmd> --root \"{workspace.as_posix()}\"")
    msg_lines.append(f"[EPISTEMIC_HARNESS_BOOT app={workspace.name} tier={tier} active_l1_entries={len(entries)}/{atlas.get('max_l1_entries', 64)}]")
    msg_lines.append(_build_l1_directory_block(entries, negs))
    if handoff:
        msg_lines.append(f"<shift_handoff_state>\n{handoff}\n</shift_handoff_state>")
    if ide_summary:
        msg_lines.append(ide_summary)
    return "\n".join(msg_lines), None


def handle_session_start(payload: dict) -> dict:
    cli_path = (SCRIPT_DIR / "vault_cli.py").resolve().as_posix()
    workspaces = discover_all_vault_workspaces(payload)
    if not workspaces:
        proj_roots = discover_active_project_roots(payload)
        if not proj_roots:
            return {}
        multi_roots: list[tuple[Path, dict[str, Any]]] = []
        shared_cache: dict[str, dict[str, Any]] = {}
        for pr in proj_roots[:3]:
            info = _safe_ide_probe(pr, shared_cache=shared_cache)
            if info.get("is_multi_file_repo"):
                multi_roots.append((pr, info))
        if not multi_roots:
            return {}

        primary, p_info = multi_roots[0]
        sfile = resolve_session_file(payload, None, allow_temp_fallback=True)
        conv_id = str(payload.get("conversationId") or "")
        sstate = load_session_state(sfile, conv_id)
        tier = classify_model_tier(payload.get("modelName"), int(sstate.get("fault_count", 0)))
        sstate["non_vault_project_roots"] = [pr.as_posix() for pr, _ in multi_roots]
        cache = dict(sstate.get("ide_probe_cache") or {})
        for pr, info in multi_roots:
            cache[pr.as_posix()] = {
                "ide_statuses": info.get("ide_statuses") or [],
                "needs_user_action": bool(info.get("needs_user_action")),
            }
        sstate["ide_probe_cache"] = cache
        save_session_state(sfile, sstate)

        ide_block = str(p_info.get("compact_summary") or "")
        msg = "\n".join(
            part for part in (
                f"[EPISTEMIC_WORKSPACE_BOOT app={primary.name} vault=UNINITIALIZED tier={tier}]",
                f'Multi-file repository detected without `.epistemic/`. Initialize via: python "{cli_path}" init --root "{primary.as_posix()}"',
                "Anti-Fallback Mandate: Never silently abandon IDE/Dart MCP tools when a project is unmounted, at Home, or errors — ask the user to mount/switch or waive explicitly. Use model_allocator.py for subagent routing and changelist_ledger.py/create_changelist for multi-file edits.",
                ide_block,
            ) if part
        )
        return {"injectSteps": [{"systemMessage": {"systemMessage": msg}}]}

    sfile = resolve_session_file(payload, workspaces[0])
    sstate = load_session_state(sfile, str(payload.get("conversationId") or ""))
    register_vault_roots(sstate, workspaces)
    tier = classify_model_tier(payload.get("modelName"), int(sstate.get("fault_count", 0)))

    ide_cache = dict(sstate.get("ide_probe_cache") or {})
    if len(workspaces) == 1:
        ws = workspaces[0]
        p_info = _safe_ide_probe(ws)
        ide_cache[ws.resolve().as_posix()] = {
            "ide_statuses": p_info.get("ide_statuses") or [],
            "needs_user_action": bool(p_info.get("needs_user_action")),
        }
        sstate["ide_probe_cache"] = ide_cache
        boot_msg, warn = build_single_vault_boot_summary(
            ws,
            cli_path,
            tier,
            include_contract=True,
            ide_summary=str(p_info.get("compact_summary") or ""),
        )
        if warn is not None:
            save_session_state(sfile, sstate)
            return {"injectSteps": [{"systemMessage": {"systemMessage": warn, "metadata": {"user_markdown": warn}}}]}
        booted = list(sstate.get("booted_vaults") or [])
        vkey = ws.resolve().as_posix()
        if vkey not in booted:
            booted.append(vkey)
        sstate["booted_vaults"] = booted
        sstate["read_do_injected"] = True
        save_session_state(sfile, sstate)
        return {"injectSteps": [{"systemMessage": {"systemMessage": boot_msg}}]}

    sstate["read_do_injected"] = True
    save_session_state(sfile, sstate)
    dir_lines = ["<multi_vault_workspace_index>"]
    for ws in workspaces[:12]:
        vault = ws / ".epistemic"
        try:
            atlas = load_jsonc_file(vault / "atlas.json")
            valid_n = sum(1 for e in (atlas.get("entries") or []) if e.get("status") == "VALID")
            max_n = atlas.get("max_l1_entries", 64)
            cnt_str = f"{valid_n}/{max_n}"
        except Exception:
            cnt_str = "ERR"
        obj = _extract_one_line_objective(vault)
        dir_lines.append(f"{ws.name} | root={ws.as_posix()} | entries={cnt_str} | objective={obj}")
    if len(workspaces) > 12:
        dir_lines.append(f"... (+{len(workspaces) - 12} additional app vaults)")
    dir_lines.append("</multi_vault_workspace_index>")

    msg = "\n".join(
        [
            f"[EPISTEMIC_HARNESS_BOOT tier={tier} multi_app_vaults={len(workspaces)}]",
            f"CLI template: python \"{cli_path}\" <cmd> --root \"<app_root>\"",
            READ_DO_CONTRACT,
            "\n".join(dir_lines)[:MAX_DIRECTORY_CHARS],
        ]
    )
    return {"injectSteps": [{"systemMessage": {"systemMessage": msg}}]}


def main() -> int:
    try:
        raw = sys.stdin.read().strip()
        payload = json.loads(raw) if raw else {}
        norm, dialect = normalize_hook_payload(payload if isinstance(payload, dict) else {})
        out = handle_session_start(norm)
        print(json.dumps(format_session_start_response(dialect, out)))
    except Exception as exc:
        print(f"[epistemic-harness SessionStart error] {exc}", file=sys.stderr)
        print("{}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
