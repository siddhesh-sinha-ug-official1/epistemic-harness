"""PostToolUse lifecycle hook: dual-dialect per-vault Backbrief promotion and mutation tracking."""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from hook_pre_tool_use import (
    FILE_MUTATION_TOOLS,
    _extract_cmd_target_dir,
    _extract_target_path,
    _is_strictly_readonly_cmd,
    _is_vault_bookkeeping_cmd,
)
from session_state import (
    STATE_APPROVED,
    STATE_PROPOSED,
    STATE_UNPROPOSED,
    discover_all_vault_workspaces,
    discover_vault_for_path,
    discover_vault_workspace,
    get_vault_scope,
    is_unrestricted_scope,
    load_session_state,
    normalize_hook_payload,
    normalize_uri_or_path,
    register_vault_roots,
    resolve_session_file,
    save_session_state,
    set_vault_scope,
)


def _mark_vault_touched(state: dict[str, Any], workspace: Path) -> None:
    vkey = workspace.resolve().as_posix()
    touched = list(state.get("touched_vaults") or [])
    if vkey not in touched:
        touched.append(vkey)
    state["touched_vaults"] = touched
    state["epistemic_touched_in_turn"] = True
    register_vault_roots(state, [workspace])


def handle_post_tool_use(payload: dict[str, Any]) -> dict[str, Any]:
    if payload.get("error"):
        return {}

    tcall = payload.get("toolCall") or {}
    tname = str(tcall.get("name") or "").strip()
    targs = tcall.get("args") if isinstance(tcall.get("args"), dict) else {}
    conv_id = str(payload.get("conversationId") or "")
    pre_sfile = resolve_session_file(payload, None)
    pre_state = load_session_state(pre_sfile, conv_id)

    fallback_ws = discover_vault_workspace(payload, state=pre_state)
    cwd_path = normalize_uri_or_path(payload.get("cwd")) or fallback_ws or Path(".")

    if tname in FILE_MUTATION_TOOLS:
        target = _extract_target_path(targs, cwd_path)
        workspace = discover_vault_for_path(target)
        if workspace is None:
            return {}
        sfile = pre_sfile or resolve_session_file(payload, workspace)
        state = pre_state if sfile == pre_sfile else load_session_state(sfile, conv_id)
        register_vault_roots(state, [workspace])

        vault_root = (workspace / ".epistemic").resolve()
        if target is not None:
            try:
                rel_v = target.relative_to(vault_root).as_posix()
                if rel_v.startswith(("decisions/", "raw/")) or rel_v == "active_state.md":
                    _mark_vault_touched(state, workspace)
                save_session_state(sfile, state)
                return {}
            except ValueError:
                pass

        # User explicitly clicked Allow on force_ask (or vault was already APPROVED) -> unlock THIS vault & track file
        vscope = get_vault_scope(state, workspace)
        set_vault_scope(state, workspace, STATE_APPROVED, list(vscope.get("allowed_globs") or ["*"]))
        muts = list(state.get("mutated_files") or [])
        label = target.as_posix() if target is not None else tname
        if label not in muts:
            muts.append(label)
        state["mutated_files"] = muts
        save_session_state(sfile, state)
        return {}

    if tname == "run_command":
        cmd_str = str(targs.get("CommandLine") or targs.get("command") or "")
        cmd_dir = _extract_cmd_target_dir(cmd_str, cwd_path)
        workspace = discover_vault_for_path(cmd_dir) or fallback_ws
        if workspace is None:
            return {}
        sfile = pre_sfile or resolve_session_file(payload, workspace)
        state = pre_state if sfile == pre_sfile else load_session_state(sfile, conv_id)
        register_vault_roots(state, [workspace])

        if _is_vault_bookkeeping_cmd(cmd_str, cwd_path):
            if any(sub in cmd_str for sub in ("add-decision", "add-source", "set-state")):
                _mark_vault_touched(state, workspace)
            save_session_state(sfile, state)
        elif not _is_strictly_readonly_cmd(cmd_str):
            # Never widen narrow proposed globs to ["*"] or promote UNPROPOSED to wildcard file-write approval
            vscope = get_vault_scope(state, workspace)
            globs = list(vscope.get("allowed_globs") or ["*"])
            if vscope.get("status") == STATE_PROPOSED and not is_unrestricted_scope(globs):
                set_vault_scope(state, workspace, STATE_APPROVED, globs)
                save_session_state(sfile, state)
        return {}

    all_ws = discover_all_vault_workspaces(payload, state=pre_state)
    workspace = all_ws[0] if all_ws else fallback_ws
    if workspace is None:
        return {}
    sfile = pre_sfile or resolve_session_file(payload, workspace)
    state = pre_state if sfile == pre_sfile else load_session_state(sfile, conv_id)

    if tname == "ask_question":
        changed = False
        for ws in (all_ws or [workspace]):
            vscope = get_vault_scope(state, ws)
            if vscope.get("status") == STATE_UNPROPOSED:
                set_vault_scope(state, ws, STATE_PROPOSED, list(vscope.get("allowed_globs") or ["*"]))
                changed = True
        if changed:
            state["last_seen_input"] = None
            save_session_state(sfile, state)
        return {}

    if tname == "run_workflow":
        wf_cwd = normalize_uri_or_path(targs.get("Cwd")) or cwd_path
        wf_ws = discover_vault_for_path(wf_cwd) or workspace
        vscope = get_vault_scope(state, wf_ws)
        globs = list(vscope.get("allowed_globs") or ["*"])
        if vscope.get("status") == STATE_PROPOSED and not is_unrestricted_scope(globs):
            set_vault_scope(state, wf_ws, STATE_APPROVED, globs)
            save_session_state(sfile, state)

    return {}


def main() -> int:
    try:
        raw = sys.stdin.read().strip()
        payload = json.loads(raw) if raw else {}
        norm, _dialect = normalize_hook_payload(payload if isinstance(payload, dict) else {})
        out = handle_post_tool_use(norm)
        print(json.dumps(out))
    except Exception:
        print("{}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
