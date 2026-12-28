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
    resolve_session_file,
    save_session_state,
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
    if not workspaces:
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

    # 2. Per-vault shift-handoff reminder on multi-file milestones (>= 3 files) or long sessions (>= 1 file at stepIdx >= 35)
    step_idx = int(payload.get("stepIdx") or 0)
    for vk, v_muts in muts_by_vault.items():
        ws = vault_by_key[vk]
        was_touched = (vk in touched_vault_set) or legacy_touched
        if not was_touched and (len(v_muts) >= 3 or (len(v_muts) >= 1 and step_idx >= 35)):
            return {
                "decision": "continue",
                "reason": (
                    f"Epistemic Harness Do-Confirm Check [{ws.name}]: {len(v_muts)} workspace file(s) mutated "
                    f"(stepIdx={step_idx}) without updating `{ws.name}/.epistemic/active_state.md` or logging a "
                    f"decision record in `{ws.name}/.epistemic/decisions/`. Update shift-handoff state before concluding."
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
    except Exception:
        print(json.dumps({"decision": "stop"}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
