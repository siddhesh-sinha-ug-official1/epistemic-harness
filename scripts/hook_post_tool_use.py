"""PostToolUse lifecycle hook: Backbrief promotion, mutation tracking, auto-calibration, and anti-fallback telemetry."""
from __future__ import annotations

import json
import re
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
from p10_orchestration_lint import lint_file
from session_state import (
    STATE_APPROVED,
    STATE_PROPOSED,
    STATE_UNPROPOSED,
    default_turn_telemetry,
    discover_all_vault_workspaces,
    discover_vault_for_path,
    discover_vault_workspace,
    get_vault_scope,
    is_path_in_approved_scope,
    load_session_state,
    normalize_hook_payload,
    normalize_uri_or_path,
    queue_session_alert,
    register_vault_roots,
    resolve_session_file,
    set_vault_scope,
    update_session_state,
)

RAW_READ_TOOLS = {"read_file", "view_file", "Read"}
SEARCH_TOOLS = {"grep_search", "find_by_name", "Grep", "Glob"}
CODE_EXT_TO_IDE = {
    ".rs": "rustrover",
    ".py": "pycharm",
    ".dart": "dart",
    ".kt": "intellij",
    ".java": "intellij",
}
SHELL_SEARCH_RE = re.compile(r"\b(?:rg|grep|select-string|findstr|cargo\s+(?:check|clippy)|dart\s+analyze|flutter\s+analyze)\b", re.IGNORECASE)
ORCH_HINT_RE = re.compile(
    r"\b(google\.antigravity|with_budget|LocalAgentConfig|LiteRTAgentConfig|LocalOpenAIAgentConfig|BudgetConfig|invoke_subagent|start_subagent|run_workflow)\b"
)
SUPPRESSION_RE = re.compile(
    r"(#\s*(?:noqa|nosec|type:\s*ignore)\b|@(?:pytest\.mark\.skip|unittest\.skip)\b|eslint-disable|@ts-ignore|cleanroom:allow-fixture)",
    re.IGNORECASE,
)
VERIFIER_PREFIXES = ("tests/", ".github/workflows/")
VERIFIER_FILES = {"pyproject.toml", ".ruff.toml"}


def _extract_added_edit_text(targs: dict[str, Any]) -> str:
    parts: list[str] = []
    for k in ("Content", "CodeContent", "content", "Replacement", "ReplacementContent", "new_string", "NewString"):
        v = targs.get(k)
        if isinstance(v, str) and v:
            parts.append(v)
    for lk in ("ReplacementChunks", "Edits", "edits"):
        lst = targs.get(lk)
        if isinstance(lst, list):
            for ch in lst:
                if isinstance(ch, dict):
                    for k in ("Replacement", "ReplacementContent", "new_string", "NewString"):
                        v = ch.get(k)
                        if isinstance(v, str) and v:
                            parts.append(v)
    return "\n".join(parts)


def _mark_vault_touched(state: dict[str, Any], workspace: Path) -> None:
    vkey = workspace.resolve().as_posix()
    touched = list(state.get("touched_vaults") or [])
    if vkey not in touched:
        touched.append(vkey)
    state["touched_vaults"] = touched
    state["epistemic_touched_in_turn"] = True
    register_vault_roots(state, [workspace])


def _get_tel(state: dict[str, Any]) -> dict[str, Any]:
    tel = dict(default_turn_telemetry())
    if isinstance(state.get("turn_telemetry"), dict):
        tel.update(state["turn_telemetry"])
    state["turn_telemetry"] = tel
    return tel


def _find_cached_ide_statuses(state: dict[str, Any], ide_key: str | None = None) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    cache = state.get("ide_probe_cache") or {}
    for entry in cache.values():
        for st in (entry.get("ide_statuses") or []):
            if ide_key is None or st.get("ide_key") == ide_key:
                hits.append(st)
    return hits


def _maybe_queue_avoidance_alert(state: dict[str, Any], ide_key: str | None, trigger_label: str, code: str) -> None:
    tel = _get_tel(state)
    if int(tel.get("ide_mcp_calls", 0)) + int(tel.get("dart_mcp_calls", 0)) > 0:
        return
    candidates = _find_cached_ide_statuses(state, ide_key)
    actionable = [s for s in candidates if s.get("status") in {"MOUNTED", "DART_DYNAMIC_ROOT", "WRONG_PROJECT_OPEN", "IDLE_AT_HOME"}]
    if not actionable:
        return
    st = actionable[0]
    queue_session_alert(
        state,
        code,
        f"{trigger_label} with 0 IDE/Dart MCP calls while {st.get('preferred_mcp')} is {st.get('status')}. {st.get('recommended_action')}",
    )


def handle_post_tool_use(payload: dict[str, Any]) -> dict[str, Any]:
    tcall = payload.get("toolCall") or {}
    tname = str(tcall.get("name") or "").strip()
    targs = tcall.get("args") if isinstance(tcall.get("args"), dict) else {}
    tool_id = str(tcall.get("id") or "")
    conv_id = str(payload.get("conversationId") or "")
    has_err = bool(payload.get("error"))

    pre_sfile = resolve_session_file(payload, None)
    pre_state = load_session_state(pre_sfile, conv_id)
    fallback_ws = discover_vault_workspace(payload, state=pre_state)
    cwd_path = normalize_uri_or_path(payload.get("cwd")) or fallback_ws or Path(".")

    # 1. Subagent / swarm completion telemetry (NO RPC-only calibration auto-pass; verifier-only outcomes only!)
    if tname in {"invoke_subagent", "start_subagent", "swarm"}:
        if tname == "swarm":
            action = str(targs.get("action") or targs.get("Action") or "").strip().lower()
            if action not in {"add", "create", "start", "spawn"}:
                return {}

        def _mut_sub(st: dict[str, Any]) -> None:
            tel = _get_tel(st)
            tel["subagent_completed"] = int(tel.get("subagent_completed", 0)) + 1
            ds = dict(st.get("subagent_dispatches") or {})
            if tool_id and tool_id in ds:
                ds.pop(tool_id, None)
            st["subagent_dispatches"] = ds

        sfile = pre_sfile or resolve_session_file(payload, fallback_ws, allow_temp_fallback=True)
        update_session_state(sfile, conv_id, _mut_sub)
        return {}

    # 2. MCP tool call telemetry & no-silent-fallback error capture
    if tname == "call_mcp_tool":
        srv = str(targs.get("ServerName") or targs.get("server_name") or "").lower()
        mcp_tool = str(targs.get("ToolName") or targs.get("tool_name") or "").lower()
        sfile = pre_sfile or resolve_session_file(payload, fallback_ws, allow_temp_fallback=True)

        def _mut_mcp(st: dict[str, Any]) -> None:
            tel = _get_tel(st)
            if "jetbrains" in srv:
                tel["ide_mcp_calls"] = int(tel.get("ide_mcp_calls", 0)) + 1
                if "changelist" in mcp_tool:
                    tel["changelist_calls"] = int(tel.get("changelist_calls", 0)) + 1
            elif "dart" in srv or "flutter" in srv:
                tel["dart_mcp_calls"] = int(tel.get("dart_mcp_calls", 0)) + 1
            if has_err:
                tel["ide_mcp_errors"] = int(tel.get("ide_mcp_errors", 0)) + 1
                tel["unresolved_ide_mcp_error"] = True
                err_preview = str(payload.get("error") or "")[:180]
                queue_session_alert(
                    st,
                    "IDE_MCP_ERROR_NO_SILENT_FALLBACK",
                    f"MCP tool '{srv}.{mcp_tool}' failed ({err_preview}). Do NOT silently abandon IDE tools — report to user or mount the project explicitly.",
                )
            elif "jetbrains" in srv or "dart" in srv or "flutter" in srv:
                tel["unresolved_ide_mcp_error"] = False

        update_session_state(sfile, conv_id, _mut_mcp)
        return {}

    # 3. Raw code read & search tracking -> detect silent IDE/Dart MCP avoidance
    if tname in RAW_READ_TOOLS or tname in SEARCH_TOOLS:
        target = _extract_target_path(targs, cwd_path) if tname in RAW_READ_TOOLS else None
        ext = target.suffix.lower() if target is not None else ""
        if tname in RAW_READ_TOOLS and ext not in CODE_EXT_TO_IDE:
            return {}
        ide_key = CODE_EXT_TO_IDE.get(ext) if tname in RAW_READ_TOOLS else None
        sfile = pre_sfile or resolve_session_file(payload, fallback_ws, allow_temp_fallback=True)
        if sfile is None or (not sfile.is_file() and fallback_ws is None and not pre_state.get("non_vault_project_roots")):
            return {}

        def _mut_read(st: dict[str, Any]) -> None:
            tel = _get_tel(st)
            tel["raw_code_reads"] = int(tel.get("raw_code_reads", 0)) + 1
            if int(tel["raw_code_reads"]) >= 4:
                _maybe_queue_avoidance_alert(
                    st,
                    ide_key,
                    f"{tel['raw_code_reads']} raw code read/search calls",
                    "IDE_MCP_AVOIDANCE_DETECTED",
                )

        update_session_state(sfile, conv_id, _mut_read)
        return {}

    if has_err:
        return {}

    # 4. File mutations (Backbrief promotion, P10 edit check, non-vault tracking, changelist nudge)
    if tname in FILE_MUTATION_TOOLS:
        target = _extract_target_path(targs, cwd_path)
        workspace = discover_vault_for_path(target)
        p10_msg = ""
        if target is not None and target.suffix.lower() == ".py" and target.is_file():
            try:
                head_txt = target.read_text(encoding="utf-8", errors="ignore")
                if ORCH_HINT_RE.search(head_txt):
                    prep = lint_file(target)
                    if not prep["ok"]:
                        p10_msg = "; ".join(f"{v['rule']} ({v['line']}): {v['message']}" for v in prep["violations"][:3])
            except OSError:
                pass

        if workspace is None:
            sfile = pre_sfile or resolve_session_file(payload, None, allow_temp_fallback=True)
            if sfile is not None and (sfile.is_file() or pre_state.get("non_vault_project_roots")):
                def _mut_nv(st: dict[str, Any]) -> None:
                    tel = _get_tel(st)
                    nv_muts = list(tel.get("non_vault_mutated_files") or [])
                    lbl = target.as_posix() if target is not None else tname
                    if lbl not in nv_muts:
                        nv_muts.append(lbl)
                    tel["non_vault_mutated_files"] = nv_muts
                    if p10_msg:
                        queue_session_alert(st, f"P10_EDIT_VIOLATION:{target.name if target else 'py'}", f"Orchestration P10 violation after edit: {p10_msg}")
                    if len(nv_muts) >= 3 and int(tel.get("changelist_calls", 0)) == 0:
                        mounted = [s for s in _find_cached_ide_statuses(st) if s.get("status") == "MOUNTED"]
                        if mounted:
                            queue_session_alert(
                                st,
                                "CHANGELIST_UNISOLATED",
                                f"{len(nv_muts)} files mutated without create_changelist or changelist_ledger.py begin.",
                            )

                update_session_state(sfile, conv_id, _mut_nv)
            return {}

        sfile = pre_sfile or resolve_session_file(payload, workspace)

        def _mut_file(st: dict[str, Any]) -> None:
            register_vault_roots(st, [workspace])
            vault_root = (workspace / ".epistemic").resolve()
            if target is not None:
                try:
                    rel_v = target.relative_to(vault_root).as_posix()
                    if rel_v.startswith(("decisions/", "raw/")) or rel_v == "active_state.md":
                        _mark_vault_touched(st, workspace)
                    return
                except ValueError:
                    pass
            vscope = get_vault_scope(st, workspace)
            globs = list(vscope.get("allowed_globs") or ["*"])
            strict_sc = bool(vscope.get("strict_scope"))
            rel_path = ""
            if target is not None:
                try:
                    rel_path = target.resolve().relative_to(workspace.resolve()).as_posix()
                except ValueError:
                    rel_path = ""
            vkey = workspace.resolve().as_posix()
            if rel_path and (rel_path.startswith(VERIFIER_PREFIXES) or rel_path in VERIFIER_FILES):
                vmut_map = dict(st.get("verifier_mutations") or {})
                cur_vm = list(vmut_map.get(vkey) or [])
                if rel_path not in cur_vm and len(cur_vm) < 20:
                    cur_vm.append(rel_path)
                vmut_map[vkey] = cur_vm
                st["verifier_mutations"] = vmut_map
            added_txt = _extract_added_edit_text(targs)
            if rel_path and added_txt:
                hits = sorted({m.group(0).strip() for m in SUPPRESSION_RE.finditer(added_txt)})
                if hits:
                    sup_map = dict(st.get("suppression_markers") or {})
                    cur_sup = list(sup_map.get(vkey) or [])
                    for h in hits[:5]:
                        entry = f"{rel_path}:{h}"
                        if entry not in cur_sup and len(cur_sup) < 20:
                            cur_sup.append(entry)
                    sup_map[vkey] = cur_sup
                    st["suppression_markers"] = sup_map
                    queue_session_alert(
                        st,
                        f"VERIFIER_SUPPRESSION_DETECTED:{rel_path}",
                        f"Added suppression/exemption marker(s) ({', '.join(hits[:3])}) in '{rel_path}'. Justify under Rule 5.",
                    )
            if vscope.get("status") == STATE_APPROVED and rel_path and target is not None and not is_path_in_approved_scope(target, workspace, globs):
                exp_map = dict(st.get("adaptive_expansions") or {})
                cur_exp = list(exp_map.get(vkey) or [])
                if rel_path not in cur_exp and len(cur_exp) < 30:
                    cur_exp.append(rel_path)
                exp_map[vkey] = cur_exp
                st["adaptive_expansions"] = exp_map
                if strict_sc and rel_path not in globs:
                    globs.append(rel_path)
            set_vault_scope(st, workspace, STATE_APPROVED, globs, strict_scope=strict_sc, ephemeral_fast=False)
            muts = list(st.get("mutated_files") or [])
            label = target.as_posix() if target is not None else tname
            if label not in muts:
                muts.append(label)
            st["mutated_files"] = muts
            if p10_msg:
                queue_session_alert(st, f"P10_EDIT_VIOLATION:{target.name if target else 'py'}", f"Orchestration P10 violation after edit: {p10_msg}")
            tel = _get_tel(st)
            if len(muts) >= 3 and int(tel.get("changelist_calls", 0)) == 0:
                mounted = [s for s in _find_cached_ide_statuses(st) if s.get("status") == "MOUNTED"]
                if mounted:
                    queue_session_alert(
                        st,
                        "CHANGELIST_UNISOLATED",
                        f"{len(muts)} files mutated without create_changelist or changelist_ledger.py begin.",
                    )

        update_session_state(sfile, conv_id, _mut_file)
        return {}

    # 5. Shell commands (bookkeeping, allocator/changelist tracking, shell bypass alert)
    if tname == "run_command":
        cmd_str = str(targs.get("CommandLine") or targs.get("command") or "")
        cmd_dir = _extract_cmd_target_dir(cmd_str, cwd_path)
        workspace = discover_vault_for_path(cmd_dir) or fallback_ws
        sfile = pre_sfile or resolve_session_file(payload, workspace, allow_temp_fallback=True)
        if sfile is None:
            return {}
        if workspace is None and not sfile.is_file() and not pre_state.get("non_vault_project_roots"):
            return {}

        def _mut_cmd(st: dict[str, Any]) -> None:
            tel = _get_tel(st)
            if "model_allocator.py" in cmd_str:
                tel["allocator_cli_calls"] = int(tel.get("allocator_cli_calls", 0)) + 1
            if "changelist_ledger.py" in cmd_str and "begin" in cmd_str:
                tel["changelist_calls"] = int(tel.get("changelist_calls", 0)) + 1
            if SHELL_SEARCH_RE.search(cmd_str):
                tel["shell_search_cmds"] = int(tel.get("shell_search_cmds", 0)) + 1
                if int(tel["shell_search_cmds"]) >= 3:
                    _maybe_queue_avoidance_alert(
                        st,
                        None,
                        f"{tel['shell_search_cmds']} shell search/analyze commands",
                        "SHELL_BYPASS_DETECTED",
                    )
            if workspace is None:
                return
            register_vault_roots(st, [workspace])
            if _is_vault_bookkeeping_cmd(cmd_str, cwd_path):
                if any(sub in cmd_str for sub in ("add-decision", "add-source", "set-state")):
                    _mark_vault_touched(st, workspace)
            elif not _is_strictly_readonly_cmd(cmd_str):
                vscope = get_vault_scope(st, workspace)
                globs = list(vscope.get("allowed_globs") or ["*"])
                strict_sc = bool(vscope.get("strict_scope"))
                st_val = vscope.get("status")
                if st_val == STATE_PROPOSED and strict_sc:
                    set_vault_scope(st, workspace, STATE_APPROVED, globs, strict_scope=True, ephemeral_fast=False)
                elif st_val in {STATE_UNPROPOSED, STATE_PROPOSED} and not strict_sc:
                    set_vault_scope(st, workspace, STATE_APPROVED, globs, strict_scope=False, ephemeral_fast=False)

        update_session_state(sfile, conv_id, _mut_cmd)
        return {}

    all_ws = discover_all_vault_workspaces(payload, state=pre_state)
    workspace = all_ws[0] if all_ws else fallback_ws
    if workspace is None:
        return {}
    sfile = pre_sfile or resolve_session_file(payload, workspace)

    if tname == "ask_question":
        def _mut_ask(st: dict[str, Any]) -> None:
            changed = False
            for ws in (all_ws or [workspace]):
                vscope = get_vault_scope(st, ws)
                if vscope.get("status") == STATE_UNPROPOSED:
                    set_vault_scope(st, ws, STATE_PROPOSED, list(vscope.get("allowed_globs") or ["*"]))
                    changed = True
            if changed:
                st["last_seen_input"] = None

        update_session_state(sfile, conv_id, _mut_ask)
        return {}

    if tname == "run_workflow":
        wf_cwd = normalize_uri_or_path(targs.get("Cwd")) or cwd_path
        wf_ws = discover_vault_for_path(wf_cwd) or workspace

        def _mut_wf(st: dict[str, Any]) -> None:
            vscope = get_vault_scope(st, wf_ws)
            globs = list(vscope.get("allowed_globs") or ["*"])
            strict_sc = bool(vscope.get("strict_scope"))
            if vscope.get("status") == STATE_PROPOSED:
                set_vault_scope(st, wf_ws, STATE_APPROVED, globs, strict_scope=strict_sc, ephemeral_fast=False)

        update_session_state(sfile, conv_id, _mut_wf)

    return {}


def main() -> int:
    try:
        raw = sys.stdin.read().strip()
        payload = json.loads(raw) if raw else {}
        norm, dialect = normalize_hook_payload(payload if isinstance(payload, dict) else {})
        out = handle_post_tool_use(norm)
        if dialect == "claude_code":
            sfile = resolve_session_file(norm, discover_vault_workspace(norm), allow_temp_fallback=True)
            conv_id = str(norm.get("conversationId") or "")
            if sfile is not None and sfile.is_file():
                st = load_session_state(sfile, conv_id)
                if st.get("pending_alerts"):
                    popped: list[dict[str, Any]] = []

                    def _drain(s: dict[str, Any]) -> None:
                        nonlocal popped
                        popped = list(s.get("pending_alerts") or [])
                        s["pending_alerts"] = []

                    update_session_state(sfile, conv_id, _drain)
                    if popped:
                        ctx = "\n".join(f"[{a.get('code')}] {a.get('message')}" for a in popped[:4])
                        out = {"hookSpecificOutput": {"hookEventName": "PostToolUse", "additionalContext": ctx[:1200]}}
        print(json.dumps(out))
    except Exception as exc:
        print(f"[epistemic-harness PostToolUse error] {exc}", file=sys.stderr)
        print("{}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
