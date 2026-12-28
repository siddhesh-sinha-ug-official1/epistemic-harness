"""PreToolUse lifecycle hook: dual-dialect (Antigravity + Claude Code) policy, Backbrief, MCP, and P10 AST gate."""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from model_allocator import load_policy, validate_subagent_call
from p10_orchestration_lint import lint_file, lint_python_source
from session_state import (
    STATE_APPROVED,
    discover_vault_for_path,
    discover_vault_workspace,
    format_pre_tool_response,
    get_vault_scope,
    is_path_in_approved_scope,
    is_unrestricted_scope,
    load_session_state,
    normalize_hook_payload,
    normalize_uri_or_path,
    resolve_session_file,
    save_session_state,
)

FILE_MUTATION_TOOLS = {
    "write_file",
    "write_to_file",
    "create_file",
    "edit_file",
    "replace_file_content",
    "multi_replace_file_content",
    "delete_file",
}
READ_ONLY_SUBAGENTS = {
    "research",
    "epistemic-librarian",
    "flutter_a11y_agent",
    "egm-zoom-out",
    "egm-inventive-catalyst",
    "egm-comprehension",
    "egm-design",
    "egm-structural",
    "egm-implementation-readiness",
    "egm-codebase-details",
    "egm-style",
}
BOOKKEEPING_SCRIPTS = {
    "vault_cli.py",
    "vault_lint.py",
    "p10_orchestration_lint.py",
    "model_allocator.py",
    "changelist_ledger.py",
    "cleanroom_audit.py",
}
SHELL_META_RE = re.compile(r"[;&|><$`\r\n]")
TOKEN_RE = re.compile(r'''(?:[^"'\s\\]|\\.|"(?:[^"\\]|\\.)*"|'(?:[^']*)')+''')
READ_ONLY_CMD_RE = re.compile(
    r"^\s*(git\s+(status|diff|log|show|rev-parse)\b|"
    r"Get-ChildItem\b|Get-Content\b|Select-String\b|Test-Path\b|"
    r"ls\b|cat\b|head\b|tail\b|rg\b|grep\b|pwd\b|whoami\b|python3?\s+--version\b)",
    re.IGNORECASE,
)
SAFE_VERIFY_CMD_RE = re.compile(
    r"^\s*(?:python(?:\d+(?:\.\d+)*)?|py)\s+(?:-B\s+)?-m\s+(?:unittest|pytest)\b|"
    r"^\s*(?:pytest|ruff\s+check|cargo\s+(?:check|test|clippy)|dart\s+(?:analyze|test)|flutter\s+(?:analyze|test))\b",
    re.IGNORECASE,
)
PY_BIN_RE = re.compile(r"(?:^|[/\\])(python(?:\d+(?:\.\d+)*)?|py)(?:\.exe)?$", re.IGNORECASE)
PY_VALUE_FLAGS = {"-W", "-X", "--check-hash-based-pycs"}
ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")


def _unquote_token(raw: str) -> str:
    out: list[str] = []
    in_s = False
    in_d = False
    i = 0
    n = len(raw)
    for _ in range(n + 1):
        if i >= n:
            break
        ch = raw[i]
        if ch == "\\" and in_d and i + 1 < n and raw[i + 1] in {'"', "\\"}:
            out.append(raw[i + 1])
            i += 2
            continue
        if ch == "'" and not in_d:
            in_s = not in_s
            i += 1
            continue
        if ch == '"' and not in_s:
            in_d = not in_d
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _tokenize_command(cmd: str) -> list[str]:
    return [_unquote_token(m.group(0)) for m in TOKEN_RE.finditer(cmd)]


def _split_shell_segments(cmd: str) -> list[str]:
    """Split shell command into pipeline/chained segments while respecting quoted strings."""
    segments: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    i = 0
    n = len(cmd)
    for _ in range(n + 1):
        if i >= n:
            break
        ch = cmd[i]
        if ch == "\\" and in_double and i + 1 < n:
            buf.append(ch)
            buf.append(cmd[i + 1])
            i += 2
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
            i += 1
            continue
        if not in_single and not in_double:
            if cmd[i : i + 2] in ("&&", "||"):
                seg = "".join(buf).strip()
                if seg:
                    segments.append(seg)
                buf = []
                i += 2
                continue
            if ch in ";|\r\n":
                seg = "".join(buf).strip()
                if seg:
                    segments.append(seg)
                buf = []
                i += 1
                continue
        buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        segments.append(tail)
    return segments


def _strip_shell_wrappers(tokens: list[str]) -> list[str]:
    """Strip leading env assignments, env, PowerShell '&', and cmd /c wrappers before parsing Python."""
    idx = 0
    n = len(tokens)
    for _ in range(n + 1):
        if idx >= n:
            break
        tok = tokens[idx]
        low = tok.lower()
        if tok == "&" or ENV_ASSIGN_RE.match(tok):
            idx += 1
            continue
        if low == "env":
            idx += 1
            continue
        if low in {"cmd", "cmd.exe"} and idx + 1 < n and tokens[idx + 1].lower() in {"/c", "/k"}:
            idx += 2
            continue
        break
    return tokens[idx:]


def _parse_python_segment(raw_tokens: list[str]) -> tuple[str, str] | None:
    """Return ('c', code), ('m', module), or ('script', path) if tokens invoke Python or uv run."""
    tokens = _strip_shell_wrappers(raw_tokens)
    if not tokens:
        return None
    idx = 0
    if tokens[0].lower() == "uv" and len(tokens) >= 2 and tokens[1].lower() == "run":
        idx = 2
        for _ in range(len(tokens)):
            if idx < len(tokens) and tokens[idx].startswith("-"):
                tok = tokens[idx]
                if "=" in tok:
                    idx += 1
                elif tok in {"--python", "-p", "--with", "--directory", "-C"}:
                    idx += 2
                else:
                    idx += 1
            else:
                break
        if idx >= len(tokens):
            return None
        if PY_BIN_RE.search(tokens[idx]):
            idx += 1
        elif tokens[idx].endswith(".py"):
            return ("script", tokens[idx])
        else:
            return None
    elif PY_BIN_RE.search(tokens[0]):
        idx = 1
        if tokens[0].lower().endswith(("py", "py.exe")) and idx < len(tokens) and re.match(r"^-\d", tokens[idx]):
            idx += 1
    else:
        return None

    for _ in range(len(tokens)):
        if idx >= len(tokens):
            return None
        tok = tokens[idx]
        if tok == "-c":
            return ("c", tokens[idx + 1]) if idx + 1 < len(tokens) else None
        if tok.startswith("-c") and len(tok) > 2:
            return ("c", tok[2:])
        if tok == "-m":
            return ("m", tokens[idx + 1]) if idx + 1 < len(tokens) else None
        if tok.startswith("-m") and len(tok) > 2:
            return ("m", tok[2:])
        if tok in PY_VALUE_FLAGS:
            idx += 2
            continue
        if tok.startswith("-"):
            idx += 1
            continue
        return ("script", tok)
    return None


def _extract_target_path(args: dict[str, Any], base_dir: Path) -> Path | None:
    for key in ("Path", "TargetFile", "AbsolutePath", "FilePath", "path", "target_file", "file_path", "notebook_path"):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            p = Path(val.strip())
            return (p if p.is_absolute() else (base_dir / p)).resolve()
    return None


def _extract_segment_cd(tokens: list[str], cur_dir: Path) -> Path | None:
    if not tokens:
        return None
    head = tokens[0].lower()
    if head in {"cd", "set-location", "push-location", "sl"}:
        for tok in tokens[1:]:
            if tok.startswith("-"):
                continue
            cand = Path(tok.rstrip(";"))
            return (cand if cand.is_absolute() else (cur_dir / cand)).resolve()
    return None


def _extract_cmd_target_dir(cmd: str, base_dir: Path) -> Path | None:
    """Extract an explicit --root or cd/Set-Location directory target from a shell command if present."""
    cur = base_dir
    found: Path | None = None
    for seg in _split_shell_segments(cmd):
        tokens = _tokenize_command(seg)
        cd_hit = _extract_segment_cd(tokens, cur)
        if cd_hit is not None:
            cur = cd_hit
            found = cd_hit
        for idx, tok in enumerate(tokens):
            if tok == "--root" and idx + 1 < len(tokens):
                p = Path(tokens[idx + 1])
                found = (p if p.is_absolute() else (cur / p)).resolve()
    return found


def _is_trusted_bookkeeping_script(script_path: Path, exec_cwd: Path) -> bool:
    if script_path.name not in BOOKKEEPING_SCRIPTS:
        return False
    resolved = (script_path if script_path.is_absolute() else (exec_cwd / script_path)).resolve()
    expected = (SCRIPT_DIR / script_path.name).resolve()
    return resolved == expected


def _is_vault_bookkeeping_cmd(cmd: str, exec_cwd: Path | None = None) -> bool:
    if SHELL_META_RE.search(cmd):
        return False
    tokens = _tokenize_command(cmd)
    parsed = _parse_python_segment(tokens)
    if parsed is None or parsed[0] != "script":
        return False
    script_path = Path(parsed[1])
    if not _is_trusted_bookkeeping_script(script_path, exec_cwd or Path(".")):
        return False
    stripped = _strip_shell_wrappers(tokens)
    post_args: list[str] = []
    for idx, tok in enumerate(stripped[1:], start=1):
        if tok == parsed[1]:
            post_args = [t.lower() for t in stripped[idx + 1 :]]
            break
    if script_path.name == "cleanroom_audit.py" and "export" in post_args:
        return False
    if script_path.name == "changelist_ledger.py" and "rollback" in post_args:
        return False
    return True


def _is_strictly_readonly_cmd(cmd: str) -> bool:
    if not cmd.strip() or SHELL_META_RE.search(cmd):
        return False
    if "--output" in cmd or "--pre" in cmd or " -o " in f" {cmd} ":
        return False
    return READ_ONLY_CMD_RE.search(cmd) is not None


def _is_safe_verify_cmd(cmd: str) -> bool:
    if not cmd.strip() or SHELL_META_RE.search(cmd):
        return False
    if "--fix" in cmd or "--write" in cmd or "--output" in cmd:
        return False
    return SAFE_VERIFY_CMD_RE.search(cmd) is not None


def _is_readonly_mcp_call(targs: dict[str, Any], ro_mcp: set[str]) -> bool:
    mcp_tool = str(targs.get("ToolName") or targs.get("tool_name") or "").strip()
    if not mcp_tool:
        return False
    if mcp_tool in ro_mcp:
        return True
    # Support JetBrains Router-only mode (`execute_tool`) when wrapping a read-only PSI tool
    if mcp_tool == "execute_tool":
        inner = targs.get("Arguments") or targs.get("arguments") or {}
        if isinstance(inner, dict):
            cmd_txt = str(inner.get("command") or inner.get("toolName") or inner.get("name") or "").strip()
            if cmd_txt and not SHELL_META_RE.search(cmd_txt):
                first_tok = cmd_txt.split()[0].strip()
                if first_tok in ro_mcp:
                    return True
    return False


def _check_p10_for_command(cmd: str, exec_cwd: Path) -> str | None:
    if _is_vault_bookkeeping_cmd(cmd, exec_cwd):
        return None
    cur_dir = exec_cwd
    for seg in _split_shell_segments(cmd):
        tokens = _tokenize_command(seg)
        cd_hit = _extract_segment_cd(tokens, cur_dir)
        if cd_hit is not None:
            cur_dir = cd_hit
            continue
        parsed = _parse_python_segment(tokens)
        if parsed is None:
            continue
        kind, target_val = parsed
        if kind == "c":
            rep = lint_python_source(target_val, filename="<python -c>", force=False, base_dir=cur_dir)
            if rep["checked"] and not rep["ok"]:
                return "; ".join(f"{v['rule']} (line {v['line']}): {v['message']}" for v in rep["violations"][:4])
        elif kind == "script":
            sp = Path(target_val)
            if _is_trusted_bookkeeping_script(sp, cur_dir):
                continue
            target = (sp if sp.is_absolute() else (cur_dir / sp)).resolve()
            if target.is_file():
                rep = lint_file(target, force=False)
                if rep["checked"] and not rep["ok"]:
                    return "; ".join(f"{v['rule']} ({Path(v['file']).name}:{v['line']}): {v['message']}" for v in rep["violations"][:4])
        elif kind == "m":
            mod_rel = Path(*target_val.split(".")).with_suffix(".py")
            target = (cur_dir / mod_rel).resolve()
            if target.is_file():
                rep = lint_file(target, force=False)
                if rep["checked"] and not rep["ok"]:
                    return "; ".join(f"{v['rule']} ({Path(v['file']).name}:{v['line']}): {v['message']}" for v in rep["violations"][:4])
    return None


def _check_p10_for_workflow(args: dict[str, Any], exec_cwd: Path) -> str | None:
    inline_src = args.get("Script")
    script_path = args.get("ScriptPath")
    if isinstance(inline_src, str) and inline_src.strip():
        rep = lint_python_source(inline_src, filename="<run_workflow.Script>", force=True, workflow_mode=True, base_dir=exec_cwd)
        if not rep["ok"]:
            return "; ".join(f"{v['rule']} (line {v['line']}): {v['message']}" for v in rep["violations"][:4])
    if isinstance(script_path, str) and script_path.strip():
        sp = Path(script_path.strip())
        target = (sp if sp.is_absolute() else (exec_cwd / sp)).resolve()
        rep = lint_file(target, force=True, workflow_mode=True)
        if not rep["ok"]:
            return "; ".join(f"{v['rule']} ({Path(v['file']).name}:{v['line']}): {v['message']}" for v in rep["violations"][:4])
    return None


def _record_fault(payload: dict[str, Any], workspace: Path | None) -> None:
    if workspace is None:
        return
    sfile = resolve_session_file(payload, workspace)
    st = load_session_state(sfile, str(payload.get("conversationId") or ""))
    st["fault_count"] = int(st.get("fault_count", 0)) + 1
    save_session_state(sfile, st)


def handle_pre_tool_use(payload: dict[str, Any]) -> dict[str, Any]:
    tcall = payload.get("toolCall") or {}
    tname = str(tcall.get("name") or "").strip()
    targs = tcall.get("args") if isinstance(tcall.get("args"), dict) else {}
    conv_id = str(payload.get("conversationId") or "")
    pre_sfile = resolve_session_file(payload, None)
    pre_state = load_session_state(pre_sfile, conv_id)

    fallback_ws = discover_vault_workspace(payload, state=pre_state)
    cwd_path = normalize_uri_or_path(payload.get("cwd")) or fallback_ws or Path(".")
    art_dir = normalize_uri_or_path(payload.get("artifactDirectoryPath"))

    # 1. Always enforce NASA JPL Power-of-10 AST Gate, Model Allocation Policy & Per-Turn Concurrency Ceiling
    pol = load_policy(root=fallback_ws)
    if tname in {"invoke_subagent", "start_subagent"}:
        model_val = str(targs.get("Model") or targs.get("model") or "").strip()
        sub_type_raw = str(targs.get("TypeName") or targs.get("subagent_name") or targs.get("name") or "").strip()
        prompt_text = str(targs.get("Prompt") or targs.get("prompt") or "")
        parent_model = str(payload.get("modelName") or "").strip()
        verdict = validate_subagent_call(model_val, sub_type_raw, prompt_text, parent_model, pol)
        if not verdict["ok"]:
            _record_fault(payload, fallback_ws)
            return {
                "decision": "deny",
                "reason": f"Epistemic Harness Model Policy Violation [{verdict['code']}]: {verdict['reason']}",
            }
        max_conc = int((pol.get("enforcement") or {}).get("max_concurrent_subagents", 6))
        sfile_sub = pre_sfile or (resolve_session_file(payload, fallback_ws) if fallback_ws else None)
        st_sub = pre_state if sfile_sub == pre_sfile else load_session_state(sfile_sub, conv_id)
        cur_spawns = int(st_sub.get("turn_subagent_spawns", 0))
        if cur_spawns >= max_conc:
            _record_fault(payload, fallback_ws)
            return {
                "decision": "deny",
                "reason": (
                    f"Epistemic Harness Swarm Cap [POL-MAX-CONCURRENT]: Turn already spawned {cur_spawns} "
                    f"subagents (limit={max_conc}). Batch items or wait for active subagents before spawning more."
                ),
            }
        st_sub["turn_subagent_spawns"] = cur_spawns + 1
        save_session_state(sfile_sub, st_sub)
    elif tname == "call_mcp_tool":
        ro_mcp = set(pol.get("read_only_mcp_tools") or [])
        if _is_readonly_mcp_call(targs, ro_mcp):
            return {"decision": "allow"}
    elif tname == "run_workflow":
        wf_cwd = normalize_uri_or_path(targs.get("Cwd")) or cwd_path
        err = _check_p10_for_workflow(targs, wf_cwd)
        if err:
            _record_fault(payload, discover_vault_for_path(wf_cwd) or fallback_ws)
            return {"decision": "deny", "reason": f"Power-of-10 Orchestration Gate Violation: {err}"}
    elif tname == "run_command":
        cmd_str = str(targs.get("CommandLine") or targs.get("command") or "")
        err = _check_p10_for_command(cmd_str, cwd_path)
        if err:
            cmd_dir = _extract_cmd_target_dir(cmd_str, cwd_path) or cwd_path
            _record_fault(payload, discover_vault_for_path(cmd_dir) or fallback_ws)
            return {"decision": "deny", "reason": f"Power-of-10 Orchestration Gate Violation: {err}"}

    # 2. Allow temporary JSON staging inside artifact scratch directory (for vault_cli.py --json-file)
    target_path = _extract_target_path(targs, cwd_path) if tname in FILE_MUTATION_TOOLS else None
    if target_path is not None and art_dir is not None:
        try:
            target_path.relative_to((art_dir / "scratch").resolve())
            return {"decision": "allow"}
        except ValueError:
            pass

    # 3. Resolve exact app vault for THIS tool call (target_path-first so concurrent/multi-app edits never cross-wire)
    if target_path is not None:
        workspace = discover_vault_for_path(target_path)
    elif tname == "run_command":
        cmd_str = str(targs.get("CommandLine") or targs.get("command") or "")
        if _is_vault_bookkeeping_cmd(cmd_str, cwd_path) or _is_strictly_readonly_cmd(cmd_str):
            return {"decision": "allow"}
        cmd_dir = _extract_cmd_target_dir(cmd_str, cwd_path)
        workspace = discover_vault_for_path(cmd_dir) or discover_vault_workspace(payload, state=pre_state)
    elif tname == "run_workflow":
        wf_cwd = normalize_uri_or_path(targs.get("Cwd")) or cwd_path
        workspace = discover_vault_for_path(wf_cwd) or discover_vault_workspace(payload, state=pre_state)
    else:
        workspace = discover_vault_workspace(payload, state=pre_state)

    if workspace is None:
        return {"decision": "allow"}

    if tname in {"invoke_subagent", "start_subagent"}:
        sub_type = str(targs.get("TypeName") or targs.get("subagent_name") or targs.get("name") or "").strip().lower()
        if sub_type in READ_ONLY_SUBAGENTS:
            return {"decision": "allow"}

    sfile = pre_sfile or resolve_session_file(payload, workspace)
    state = pre_state if sfile == pre_sfile else load_session_state(sfile, conv_id)

    # Protect .epistemic/runtime/ and immutable raw/SRC-*.md overwrites from direct file-tool tampering
    if target_path is not None:
        vault_root = (workspace / ".epistemic").resolve()
        try:
            rel_v = target_path.relative_to(vault_root).as_posix()
            if tname == "delete_file":
                _record_fault(payload, workspace)
                return {
                    "decision": "deny",
                    "reason": "Direct deletion inside .epistemic/ is prohibited; use vault_cli.py supersede or compact.",
                }
            if rel_v == "model_policy.json" or rel_v.endswith("/model_policy.json"):
                _record_fault(payload, workspace)
                return {
                    "decision": "deny",
                    "reason": "Direct writes to .epistemic/model_policy.json are prohibited to prevent policy self-escalation.",
                }
            if rel_v.startswith("runtime/"):
                _record_fault(payload, workspace)
                return {"decision": "deny", "reason": "Direct writes to .epistemic/runtime/ are prohibited."}
            if rel_v.startswith(("raw/", "decisions/")) and target_path.exists():
                _record_fault(payload, workspace)
                return {
                    "decision": "deny",
                    "reason": "ALCOA+ Originality: existing .epistemic/raw/ and decisions/ cards are immutable; create a new card and use vault_cli.py supersede.",
                }
            return {"decision": "allow"}
        except ValueError:
            pass

    vscope = get_vault_scope(state, workspace)
    allowed_globs = list(vscope.get("allowed_globs") or ["*"])
    if vscope.get("status") == STATE_APPROVED:
        if target_path is not None:
            if is_path_in_approved_scope(target_path, workspace, allowed_globs):
                return {"decision": "allow"}
            _record_fault(payload, workspace)
            return {
                "decision": "force_ask",
                "reason": (
                    f"Epistemic Harness [{workspace.name}]: Target '{target_path.name}' is outside Backbrief-approved "
                    f"scope {allowed_globs}. Approve scope expansion?"
                ),
            }
        if tname == "run_command":
            cmd_str = str(targs.get("CommandLine") or targs.get("command") or "")
            if _is_safe_verify_cmd(cmd_str):
                return {"decision": "allow"}
        if is_unrestricted_scope(allowed_globs):
            return {"decision": "allow"}
        return {
            "decision": "force_ask",
            "reason": (
                f"Epistemic Harness [{workspace.name}]: Tool '{tname}' is unscoped while Backbrief approval is "
                f"restricted to {allowed_globs}. Confirm execution?"
            ),
        }

    _record_fault(payload, workspace)
    return {
        "decision": "force_ask",
        "reason": (
            f"Epistemic Harness [{workspace.name}]: Unconfirmed workspace mutation before Backbrief ACK. "
            f"Relay Backbrief (intent, assumptions, target paths) or confirm to approve this turn's mutations."
        ),
    }


def main() -> int:
    try:
        raw = sys.stdin.read().strip()
        payload = json.loads(raw) if raw else {}
        norm, dialect = normalize_hook_payload(payload if isinstance(payload, dict) else {})
        out = handle_pre_tool_use(norm)
        print(json.dumps(format_pre_tool_response(dialect, out)))
    except Exception:
        print(json.dumps({"decision": "allow"}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
