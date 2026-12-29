"""Stop lifecycle hook: per-vault Do-Confirm verbatim quote verification & multi-file handoff check."""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from session_state import (
    discover_all_vault_workspaces,
    discover_vault_for_path,
    format_stop_response,
    load_session_state,
    normalize_hook_payload,
    normalize_uri_or_path,
    queue_session_alert,
    resolve_session_file,
    save_session_state,
    update_session_state,
)
from vault_lint import lint_vault


def handle_stop_verify(payload: dict[str, Any]) -> dict[str, Any]:
    if payload.get("continuationActive") is True:
        return {"decision": "stop"}
    if not payload.get("fullyIdle", True):
        return {"decision": "stop"}
    if str(payload.get("terminationReason") or "NO_TOOL_CALL") != "NO_TOOL_CALL":
        return {"decision": "stop"}

    conv_id = str(payload.get("conversationId") or "")
    pre_sfile = resolve_session_file(payload, None)
    pre_state = load_session_state(pre_sfile, conv_id)
    workspaces = discover_all_vault_workspaces(payload, state=pre_state)
    if pre_sfile is None:
        pre_sfile = resolve_session_file(payload, workspaces[0]) if workspaces else resolve_session_file(payload, None, allow_temp_fallback=True)
        pre_state = load_session_state(pre_sfile, conv_id)
    tel = pre_state.get("turn_telemetry") if isinstance(pre_state.get("turn_telemetry"), dict) else {}

    # 0. Surface unresolved IDE MCP failures ONLY when the agent subsequently fell back silently
    fallback_happened = (
        int(tel.get("raw_code_reads", 0)) > 0
        or int(tel.get("shell_search_cmds", 0)) > 0
        or len(pre_state.get("mutated_files") or []) > 0
        or len(tel.get("non_vault_mutated_files") or []) > 0
    )
    if tel.get("unresolved_ide_mcp_error") is True and fallback_happened and not pre_state.get("ide_mcp_error_stop_fired"):
        update_session_state(pre_sfile, conv_id, lambda s: s.__setitem__("ide_mcp_error_stop_fired", True))
        return {
            "decision": "continue",
            "reason": (
                "Epistemic Harness Do-Confirm Check: An IDE MCP call failed earlier this turn and was followed by "
                "raw file/shell fallbacks without a subsequent working MCP call. Explicitly report the failure and ask "
                "the user whether to mount/reconnect or waive IDE MCP."
            ),
        }

    if not workspaces:
        nv_roots = list(pre_state.get("non_vault_project_roots") or [])
        nv_muts = list(tel.get("non_vault_mutated_files") or [])
        if nv_roots and len(nv_muts) >= 3 and not pre_state.get("non_vault_init_reminded"):
            def _mark_nv_reminded(s: dict[str, Any]) -> None:
                s["non_vault_init_reminded"] = True
                queue_session_alert(
                    s,
                    "NON_VAULT_INIT_SUGGESTION",
                    f"{len(nv_muts)} files mutated in multi-file repo '{Path(nv_roots[0]).name}' without `.epistemic/` (skip on cleanroom staging trees).",
                )

            update_session_state(pre_sfile, conv_id, _mark_nv_reminded)
        return {"decision": "stop"}

    sfile = pre_sfile or resolve_session_file(payload, workspaces[0])
    state = pre_state if sfile == pre_sfile else load_session_state(sfile, conv_id)
    muts = list(state.get("mutated_files") or [])
    touched_vault_set = {
        vp.resolve().as_posix()
        for raw_v in (state.get("touched_vaults") or [])
        if (vp := normalize_uri_or_path(str(raw_v))) is not None
    }
    legacy_touched = bool(state.get("epistemic_touched_in_turn")) and len(workspaces) == 1

    # Map mutated files to their enclosing app vaults (fallback to primary workspace for synthetic tool names)
    muts_by_vault: dict[str, list[str]] = {}
    vault_by_key: dict[str, Path] = {ws.resolve().as_posix(): ws for ws in workspaces}
    for m in muts:
        mp = normalize_uri_or_path(m)
        v_hit = discover_vault_for_path(mp) if mp is not None else None
        if v_hit is None and len(workspaces) == 1:
            v_hit = workspaces[0]
        if v_hit is not None:
            vk = v_hit.resolve().as_posix()
            vault_by_key[vk] = v_hit
            muts_by_vault.setdefault(vk, []).append(m)

    for tv in touched_vault_set:
        if tv not in vault_by_key:
            vp = normalize_uri_or_path(tv)
            if vp is not None and (vp / ".epistemic" / "atlas.json").is_file():
                vault_by_key[tv] = vp

    # 1. Live verbatim quote + metadata lint on every app vault mutated or touched during this turn
    vaults_to_lint = set(muts_by_vault.keys()) | touched_vault_set
    if legacy_touched and workspaces:
        vaults_to_lint.add(workspaces[0].resolve().as_posix())

    for vk in sorted(vaults_to_lint):
        ws = vault_by_key.get(vk)
        if ws is None:
            continue
        rep = lint_vault(ws, verify_local_quotes=True)
        if not rep["ok"]:
            state["fault_count"] = int(state.get("fault_count", 0)) + 1
            save_session_state(sfile, state)
            summary = "; ".join(f"[{v['rule']}] {v['id']}: {v['message']}" for v in rep["violations"][:3])
            return {
                "decision": "continue",
                "reason": (
                    f"Epistemic Harness Do-Confirm Check [{ws.name}]: `.epistemic/` vault lint failed ({summary}). "
                    f"Resolve before completing turn."
                ),
            }

    # 2. Per-vault shift-handoff reminder on multi-file milestones (>= 3 files), long sessions (>= 1 file at stepIdx >= 35), or added suppressions
    step_idx = int(payload.get("stepIdx") or 0)
    exp_map = state.get("adaptive_expansions") if isinstance(state.get("adaptive_expansions"), dict) else {}
    vmut_map = state.get("verifier_mutations") if isinstance(state.get("verifier_mutations"), dict) else {}
    sup_map = state.get("suppression_markers") if isinstance(state.get("suppression_markers"), dict) else {}
    for vk, v_muts in muts_by_vault.items():
        ws = vault_by_key[vk]
        was_touched = (vk in touched_vault_set) or legacy_touched
        v_touched = [str(x) for x in (vmut_map.get(vk) or []) if str(x).strip()]
        s_added = [str(x) for x in (sup_map.get(vk) or []) if str(x).strip()]
        if not was_touched and (len(v_muts) >= 3 or (len(v_muts) >= 1 and step_idx >= 35) or bool(s_added)):
            ad_paths = [str(x) for x in (exp_map.get(vk) or []) if str(x).strip()]
            notes: list[str] = []
            if ad_paths:
                notes.append(f"Include {len(ad_paths)} adaptive path expansion(s) ({', '.join(ad_paths[:5])}) in the Checkpoint.")
            if v_touched or s_added:
                notes.append(
                    f"Verifier files touched: {', '.join(v_touched[:4]) or 'none'}; "
                    f"suppressions added: {', '.join(s_added[:4]) or 'none'} — justify under Rule 5 in Checkpoint."
                )
            extra = (" " + " ".join(notes)) if notes else ""
            return {
                "decision": "continue",
                "reason": (
                    f"Epistemic Harness Do-Confirm Check [{ws.name}]: {len(v_muts)} workspace file(s) mutated "
                    f"(stepIdx={step_idx}) without updating `{ws.name}/.epistemic/active_state.md` or logging a "
                    f"decision record in `{ws.name}/.epistemic/decisions/`. Update shift-handoff state before concluding.{extra}"
                ),
            }

    return {"decision": "stop"}


def main() -> int:
    try:
        raw = sys.stdin.read().strip()
        payload = json.loads(raw) if raw else {}
        norm, dialect = normalize_hook_payload(payload if isinstance(payload, dict) else {})
        out = handle_stop_verify(norm)
        print(json.dumps(format_stop_response(dialect, out)))
    except Exception as exc:
        print(f"[epistemic-harness Stop error] {exc}", file=sys.stderr)
        print(json.dumps({"decision": "stop"}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
