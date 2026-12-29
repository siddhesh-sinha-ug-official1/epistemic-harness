"""PreToolUse lifecycle hook: dual-dialect (Antigravity + Claude Code) policy, Backbrief, MCP, and P10 AST gate."""
from __future__ import annotations

import fnmatch
import json
import re
import sys
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from model_allocator import (
    detect_active_profile,
    load_policy,
    load_store,
    resolve_store_path,
    route_one_off,
    validate_subagent_call,
)
from p10_orchestration_lint import lint_file, lint_python_source
from session_state import (
    STATE_APPROVED,
    discover_vault_for_path,
    discover_vault_workspace,
    format_pre_tool_response,
    get_vault_scope,
    is_path_in_approved_scope,
    load_session_state,
    normalize_hook_payload,
    normalize_uri_or_path,
    queue_session_alert,
    resolve_session_file,
    update_session_state,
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
    "ide_workspace.py",
    "harness_audit.py",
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
NO_VERIFY_RE = re.compile(r"(?:--no-verify\b|\bHUSKY\s*=\s*0\b)", re.IGNORECASE)
VERIFIER_PATTERNS = ("tests/**", "pyproject.toml", ".ruff.toml", ".github/workflows/**")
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


SHELL_BINS_POSIX = {"bash", "bash.exe", "sh", "sh.exe", "zsh", "zsh.exe", "dash"}
SHELL_BINS_PS = {"pwsh", "pwsh.exe", "powershell", "powershell.exe"}
POSIX_SHORT_C_RE = re.compile(r"^-[a-z]*c$", re.IGNORECASE)
SHELL_FLAG_WITH_VALUE = {"-o", "-executionpolicy", "-ep", "-windowstyle", "-inputformat", "-outputformat"}


def _tok_basename(tok: str) -> str:
    return tok.replace("\\", "/").rsplit("/", 1)[-1].lower()


def _extract_shell_inner_command(tokens: list[str]) -> str | None:
    """Return inner command payload for path-qualified/flagged cmd, pwsh, powershell, bash, sh, zsh invocations."""
    idx = 0
    n = len(tokens)
    for _ in range(n):
        if idx >= n:
            return None
        tok = tokens[idx]
        if tok == "&" or ENV_ASSIGN_RE.match(tok) or _tok_basename(tok) == "env":
            idx += 1
            continue
        break
    if idx >= n:
        return None
    base = _tok_basename(tokens[idx])
    if base in {"cmd", "cmd.exe"}:
        for j in range(idx + 1, n):
            fl = tokens[j].lower()
            if fl in {"/c", "/k"} and j + 1 < n:
                return " ".join(tokens[j + 1 :]).strip()
            if not fl.startswith("/"):
                break
        return None
    if base in SHELL_BINS_PS:
        j = idx + 1
        while j < n:
            fl = tokens[j].lower()
            if fl in {"-c", "-command"} and j + 1 < n:
                return " ".join(tokens[j + 1 :]).strip().strip("`")
            if fl in SHELL_FLAG_WITH_VALUE and j + 2 < n:
                j += 2
                continue
            if fl.startswith("-"):
                j += 1
                continue
            break
        return None
    if base in SHELL_BINS_POSIX:
        j = idx + 1
        while j < n:
            fl = tokens[j].lower()
            if (fl == "-c" or POSIX_SHORT_C_RE.match(fl)) and j + 1 < n:
                return " ".join(tokens[j + 1 :]).strip().strip("`")
            if fl in SHELL_FLAG_WITH_VALUE and j + 2 < n:
                j += 2
                continue
            if fl.startswith("-") and fl != "--":
                j += 1
                continue
            break
        return None
    return None


def _iter_expanded_shell_segments(cmd: str, max_depth: int = 3, max_segments: int = 32) -> list[str]:
    """Iteratively split shell command strings and unwrap nested shell -c / -Command payloads."""
    work: list[tuple[str, int]] = [(seg, 0) for seg in _split_shell_segments(cmd)]
    expanded: list[str] = []
    for _ in range(max_segments * (max_depth + 1)):
        if not work or len(expanded) >= max_segments:
            break
        seg, depth = work.pop(0)
        tokens = _tokenize_command(seg)
        if depth < max_depth:
            inner_cmd = _extract_shell_inner_command(tokens)
            if inner_cmd:
                inner_segs = _split_shell_segments(inner_cmd)
                if inner_segs:
                    for iseg in reversed(inner_segs):
                        work.insert(0, (iseg, depth + 1))
                    continue
        expanded.append(seg)
    return expanded


def _strip_shell_wrappers(tokens: list[str]) -> list[str]:
    """Iteratively strip leading env assignments, env, PowerShell '&', and shell -c wrappers before parsing Python."""
    cur = list(tokens)
    for _ in range(4):
        idx = 0
        n = len(cur)
        for _ in range(n + 1):
            if idx >= n:
                break
            tok = cur[idx]
            if tok == "&" or ENV_ASSIGN_RE.match(tok) or _tok_basename(tok) == "env":
                idx += 1
                continue
            break
        cur = cur[idx:]
        if not cur:
            break
        inner_cmd = _extract_shell_inner_command(cur)
        if inner_cmd:
            inner_toks = _tokenize_command(inner_cmd)
            if inner_toks:
                cur = inner_toks
                continue
        if cur[0].startswith("`") and cur[0].endswith("`") and len(cur[0]) > 2:
            inner_toks = _tokenize_command(cur[0][1:-1])
            if inner_toks:
                cur = inner_toks
                continue
        break
    return cur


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
                elif tok in {"--python", "-p", "--with", "--directory", "-C", "--env-file"}:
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
    if script_path.name == "model_allocator.py":
        if not any(tok in {"route", "canary", "pareto", "validate", "status"} for tok in post_args) or "record" in post_args:
            return False
    if script_path.name == "ide_workspace.py":
        if "setup-jetbrains" in post_args and any(tok == "--apply" or tok.startswith("--a") for tok in post_args):
            return False
        if not any(tok in {"inspect", "status", "leases", "mount", "release", "setup-jetbrains"} for tok in post_args):
            return False
    return True


def _is_scratch_sandbox_cmd(cmd: str, exec_cwd: Path, art_dir: Path | None) -> bool:
    """Allow running single Python probe scripts inside <artifactDirectoryPath>/scratch/ before Roadmap approval."""
    if art_dir is None or not cmd.strip() or SHELL_META_RE.search(cmd):
        return False
    tokens = _tokenize_command(cmd)
    parsed = _parse_python_segment(tokens)
    if parsed is None or parsed[0] != "script":
        return False
    sp = Path(parsed[1])
    target = (sp if sp.is_absolute() else (exec_cwd / sp)).resolve()
    try:
        target.relative_to((art_dir / "scratch").resolve())
        return True
    except ValueError:
        return False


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


def _matches_mcp_allowlist(srv: str, tool_name: str, ro_mcp: set[str]) -> bool:
    for entry in ro_mcp:
        if "::" in entry:
            pat_srv, pat_tool = entry.split("::", 1)
            if srv and fnmatch.fnmatch(srv, pat_srv.lower()) and tool_name == pat_tool:
                return True
        elif tool_name == entry:
            return True
    return False


def _is_readonly_mcp_call(targs: dict[str, Any], ro_mcp: set[str]) -> bool:
    srv = str(targs.get("ServerName") or targs.get("server_name") or targs.get("serverName") or "").strip().lower()
    mcp_tool = str(targs.get("ToolName") or targs.get("tool_name") or targs.get("toolName") or "").strip()
    if not mcp_tool:
        return False
    if _matches_mcp_allowlist(srv, mcp_tool, ro_mcp):
        return True
    # Support JetBrains Router-only mode (`execute_tool`) ONLY when ServerName is explicitly a JetBrains server
    if mcp_tool == "execute_tool" and srv and fnmatch.fnmatch(srv, "jetbrains-*"):
        inner = targs.get("Arguments") if isinstance(targs.get("Arguments"), dict) else targs.get("arguments")
        if isinstance(inner, dict):
            cmd_txt = str(inner.get("toolName") or inner.get("tool_name") or inner.get("name") or inner.get("command") or "").strip()
            if cmd_txt and not SHELL_META_RE.search(cmd_txt):
                first_tok = cmd_txt.split()[0].strip()
                if first_tok != "execute_terminal_command" and _matches_mcp_allowlist(srv, first_tok, ro_mcp):
                    return True
    return False


def _check_p10_for_command(cmd: str, exec_cwd: Path) -> str | None:
    if _is_vault_bookkeeping_cmd(cmd, exec_cwd):
        return None
    cur_dir = exec_cwd
    for seg in _iter_expanded_shell_segments(cmd):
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


CHEAP_TASK_RE = {
    "extraction": re.compile(r"\b(extract|citation|quote|source|log|transcript|index|audit\s+bibliography|summarize)\b", re.IGNORECASE),
    "scouting": re.compile(r"\b(scout|explore|list\s+files|find\s+files|survey|inventory)\b", re.IGNORECASE),
    "trivial_edit": re.compile(r"\b(typo|comment|docstring|format|rename\s+label)\b", re.IGNORECASE),
}
ESCALATION_HINT_RE = re.compile(r"\b(escalat(?:e|ed|es|ing|ion)?|retry|canary|failed|high-risk|complex|security|architecture)\b", re.IGNORECASE)


def _infer_task_class(prompt_text: str) -> str:
    for tc, pat in CHEAP_TASK_RE.items():
        if pat.search(prompt_text or ""):
            return tc
    return "scoped_edit"


def _candidate_cost(policy: dict[str, Any], model_id: str) -> float:
    prof_name = detect_active_profile(policy)
    cands = ((policy.get("profiles") or {}).get(prof_name) or {}).get("candidates") or []
    for c in cands:
        if str(c.get("id") or "").lower() == model_id.lower():
            return float(c.get("relative_cost", 1.0))
    return 1.0


def _is_host_xml_ide_workspace_cmd(cmd: str, exec_cwd: Path) -> bool:
    cur_dir = exec_cwd
    for seg in _iter_expanded_shell_segments(cmd):
        tokens = _tokenize_command(seg)
        cd_hit = _extract_segment_cd(tokens, cur_dir)
        if cd_hit is not None:
            cur_dir = cd_hit
            continue
        parsed = _parse_python_segment(tokens)
        if parsed is None or parsed[0] != "script":
            continue
        sp = Path(parsed[1])
        if sp.name != "ide_workspace.py" or not _is_trusted_bookkeeping_script(sp, cur_dir):
            continue
        stripped = _strip_shell_wrappers(tokens)
        post_args: list[str] = []
        for idx, tok in enumerate(stripped[1:], start=1):
            if tok == parsed[1]:
                post_args = [t.lower() for t in stripped[idx + 1 :]]
                break
        if "setup-jetbrains" in post_args and any(tok == "--apply" or tok.startswith("--a") for tok in post_args):
            return True
    return False


def _record_fault(payload: dict[str, Any], workspace: Path | None) -> None:
    if workspace is None:
        return
    sfile = resolve_session_file(payload, workspace)
    update_session_state(
        sfile,
        str(payload.get("conversationId") or ""),
        lambda st: st.__setitem__("fault_count", int(st.get("fault_count", 0)) + 1),
    )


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
        sfile_sub = pre_sfile or resolve_session_file(payload, fallback_ws, allow_temp_fallback=True)
        inferred_tc = _infer_task_class(prompt_text)
        cal_path = resolve_store_path(fallback_ws) if fallback_ws else (sfile_sub.parent / "calibration_store.json" if sfile_sub else None)
        denied_reason = ""

        def _admit_sub(st_sub: dict[str, Any]) -> None:
            nonlocal denied_reason
            cur_spawns = int(st_sub.get("turn_subagent_spawns", 0))
            if cur_spawns >= max_conc:
                denied_reason = (
                    f"Epistemic Harness Swarm Cap [POL-MAX-CONCURRENT]: Turn already spawned {cur_spawns} "
                    f"subagents (limit={max_conc}). Batch items or wait for active subagents before spawning more."
                )
                if fallback_ws is not None:
                    st_sub["fault_count"] = int(st_sub.get("fault_count", 0)) + 1
                return
            st_sub["turn_subagent_spawns"] = cur_spawns + 1
            tid = str(tcall.get("id") or f"sub_{cur_spawns + 1}")
            dispatches = dict(st_sub.get("subagent_dispatches") or {})
            dispatches[tid] = {"model": model_val, "task_class": inferred_tc}
            st_sub["subagent_dispatches"] = dispatches
            if inferred_tc in CHEAP_TASK_RE and _candidate_cost(pol, model_val) >= 8.0 and not ESCALATION_HINT_RE.search(prompt_text):
                routed = route_one_off(inferred_tc, pol, load_store(cal_path) if cal_path and cal_path.is_file() else {"schema_version": "1.0", "task_classes": {}})
                cheaper = routed.get("selected_model")
                if cheaper and cheaper.lower() != model_val.lower():
                    queue_session_alert(
                        st_sub,
                        f"ALLOCATOR_COST_ALERT:{inferred_tc}",
                        f"Dispatched '{model_val}' on '{inferred_tc}' without escalation note; calibrated cheaper candidate is '{cheaper}'. Use model_allocator.py route/canary before scaling.",
                    )

        update_session_state(sfile_sub, conv_id, _admit_sub)
        if denied_reason:
            return {"decision": "deny", "reason": denied_reason}
    elif tname == "swarm" and str(targs.get("action") or targs.get("Action") or "").lower() in {"add", "create", "start", "spawn"}:
        model_val = str(targs.get("Model") or targs.get("model") or "").strip()
        parent_model = str(payload.get("modelName") or "").strip()
        brief_txt = str(targs.get("brief") or targs.get("Prompt") or targs.get("prompt") or "")
        verdict = validate_subagent_call(model_val, "swarm-worker", brief_txt, parent_model, pol)
        if not verdict["ok"]:
            _record_fault(payload, fallback_ws)
            return {
                "decision": "deny",
                "reason": f"Epistemic Harness Model Policy Violation [{verdict['code']}]: {verdict['reason']}",
            }
        tasks_arg = targs.get("tasks")
        if isinstance(tasks_arg, list) and tasks_arg:
            for item in tasks_arg:
                if isinstance(item, dict):
                    tm = str(item.get("Model") or item.get("model") or "").strip()
                    if tm:
                        tv = validate_subagent_call(tm, "swarm-worker", str(item.get("brief") or brief_txt), parent_model, pol)
                        if not tv["ok"]:
                            _record_fault(payload, fallback_ws)
                            return {
                                "decision": "deny",
                                "reason": f"Epistemic Harness Model Policy Violation [{tv['code']}]: {tv['reason']}",
                            }
            spawn_n = len(tasks_arg)
        else:
            try:
                spawn_n = max(1, int(targs.get("n") or 1))
            except (TypeError, ValueError):
                spawn_n = 1
        max_conc = int((pol.get("enforcement") or {}).get("max_concurrent_subagents", 6))
        sfile_sw = pre_sfile or resolve_session_file(payload, fallback_ws, allow_temp_fallback=True)
        sw_denied = ""

        def _admit_swarm(st_sw: dict[str, Any]) -> None:
            nonlocal sw_denied
            cur_spawns = int(st_sw.get("turn_subagent_spawns", 0))
            if cur_spawns + spawn_n > max_conc:
                sw_denied = (
                    f"Epistemic Harness Swarm Cap [POL-MAX-CONCURRENT]: Adding {spawn_n} worker(s) exceeds "
                    f"per-turn limit {max_conc} (already spawned {cur_spawns})."
                )
                if fallback_ws is not None:
                    st_sw["fault_count"] = int(st_sw.get("fault_count", 0)) + 1
                return
            st_sw["turn_subagent_spawns"] = cur_spawns + spawn_n

        update_session_state(sfile_sw, conv_id, _admit_swarm)
        if sw_denied:
            return {"decision": "deny", "reason": sw_denied}
    elif tname == "call_mcp_tool":
        ro_mcp = set(pol.get("read_only_mcp_tools") or [])
        if _is_readonly_mcp_call(targs, ro_mcp):
            return {"decision": "allow"}
        mcp_tool_nm = str(targs.get("ToolName") or targs.get("tool_name") or targs.get("toolName") or "").strip()
        if isinstance(targs.get("Arguments"), dict):
            mcp_args = targs["Arguments"]
        elif isinstance(targs.get("arguments"), dict):
            mcp_args = targs["arguments"]
        else:
            mcp_args = targs
        eff_tool = mcp_tool_nm
        eff_args: dict[str, Any] = mcp_args
        if mcp_tool_nm == "execute_tool" and isinstance(mcp_args, dict):
            eff_tool = str(mcp_args.get("toolName") or mcp_args.get("tool_name") or mcp_args.get("name") or "").strip()
            if isinstance(mcp_args.get("arguments"), dict):
                eff_args = mcp_args["arguments"]
            elif isinstance(mcp_args.get("Arguments"), dict):
                eff_args = mcp_args["Arguments"]
        candidate_cmds: list[str] = []
        for src_d in (mcp_args, eff_args):
            if not isinstance(src_d, dict):
                continue
            for ck in ("command", "CommandLine"):
                cv = src_d.get(ck)
                if isinstance(cv, str) and cv.strip():
                    if eff_tool == "execute_terminal_command" or mcp_tool_nm == "execute_tool":
                        candidate_cmds.append(cv)
        for mcmd in candidate_cmds:
            if NO_VERIFY_RE.search(mcmd):
                _record_fault(payload, fallback_ws)
                return {"decision": "deny", "reason": "Anti-Goodhart Verifier Guard [VER-NO-VERIFY]: Skipping verification hooks via --no-verify or HUSKY=0 is prohibited."}
            err = _check_p10_for_command(mcmd, cwd_path)
            if err:
                _record_fault(payload, fallback_ws)
                return {"decision": "deny", "reason": f"Power-of-10 Orchestration Gate Violation: {err}"}
            if _is_host_xml_ide_workspace_cmd(mcmd, cwd_path):
                return {"decision": "force_ask", "reason": "Epistemic Harness: ide_workspace.py setup-jetbrains --apply modifies host JetBrains XML outside the workspace. Confirm execution?"}
        for src_d in (mcp_args, eff_args):
            if not isinstance(src_d, dict):
                continue
            for pk in ("pathInProject", "filePath", "path", "Path"):
                pv = src_d.get(pk)
                if not isinstance(pv, str) or not pv.strip():
                    continue
                mp = Path(pv.strip())
                m_abs = (mp if mp.is_absolute() else ((fallback_ws or cwd_path) / mp)).resolve()
                if art_dir is not None:
                    try:
                        ms_rel = m_abs.relative_to((art_dir / "scratch").resolve())
                        if m_abs.name.startswith("epistemic_session_") or ".session_lock" in ms_rel.parts:
                            _record_fault(payload, fallback_ws)
                            return {"decision": "deny", "reason": "Direct MCP mutation of harness session state in scratch/ is prohibited."}
                    except ValueError:
                        pass
                if fallback_ws is not None:
                    try:
                        m_rel = m_abs.relative_to((fallback_ws / ".epistemic").resolve()).as_posix()
                        if (
                            m_rel == "model_policy.json"
                            or m_rel.endswith("/model_policy.json")
                            or m_rel == "atlas.json"
                            or m_rel.startswith(("runtime/", "sub_atlases/", "raw/", "decisions/"))
                        ):
                            _record_fault(payload, fallback_ws)
                            return {"decision": "deny", "reason": f"Direct MCP mutation of protected .epistemic/{m_rel} is prohibited."}
                    except ValueError:
                        pass
    elif tname == "run_workflow":
        wf_cwd = normalize_uri_or_path(targs.get("Cwd")) or cwd_path
        err = _check_p10_for_workflow(targs, wf_cwd)
        if err:
            _record_fault(payload, discover_vault_for_path(wf_cwd) or fallback_ws)
            return {"decision": "deny", "reason": f"Power-of-10 Orchestration Gate Violation: {err}"}
    elif tname == "run_command":
        cmd_str = str(targs.get("CommandLine") or targs.get("command") or "")
        if NO_VERIFY_RE.search(cmd_str):
            _record_fault(payload, discover_vault_for_path(_extract_cmd_target_dir(cmd_str, cwd_path) or cwd_path) or fallback_ws)
            return {
                "decision": "deny",
                "reason": "Anti-Goodhart Verifier Guard [VER-NO-VERIFY]: Skipping verification hooks via --no-verify or HUSKY=0 is prohibited.",
            }
        err = _check_p10_for_command(cmd_str, cwd_path)
        if err:
            cmd_dir = _extract_cmd_target_dir(cmd_str, cwd_path) or cwd_path
            _record_fault(payload, discover_vault_for_path(cmd_dir) or fallback_ws)
            return {"decision": "deny", "reason": f"Power-of-10 Orchestration Gate Violation: {err}"}
        if _is_host_xml_ide_workspace_cmd(cmd_str, cwd_path):
            return {
                "decision": "force_ask",
                "reason": "Epistemic Harness: ide_workspace.py setup-jetbrains --apply modifies host JetBrains XML outside the workspace. Confirm execution?",
            }

    # 2. Check P10 AST statically on written/edited .py orchestration scripts (including base_dir transitive imports)
    target_path = _extract_target_path(targs, cwd_path) if tname in FILE_MUTATION_TOOLS else None
    if target_path is not None and target_path.suffix.lower() == ".py":
        py_content = ""
        if tname in {"write_file", "write_to_file", "create_file"}:
            raw_c = targs.get("Content") or targs.get("CodeContent") or targs.get("content") or ""
            py_content = raw_c if isinstance(raw_c, str) else ""
        elif tname in {"edit_file", "replace_file_content", "multi_replace_file_content"} and target_path.is_file():
            cur_txt = target_path.read_text(encoding="utf-8", errors="ignore").replace("\r\n", "\n")
            sim_txt = cur_txt
            changed = False
            chunks = targs.get("ReplacementChunks") or targs.get("Edits") or targs.get("edits")
            if isinstance(chunks, list) and chunks:
                for ch in chunks:
                    if not isinstance(ch, dict):
                        continue
                    c_tgt = ch.get("Target") or ch.get("TargetContent") or ch.get("old_string") or ch.get("OldString") or ""
                    c_rep = (
                        ch["Replacement"] if "Replacement" in ch
                        else ch["ReplacementContent"] if "ReplacementContent" in ch
                        else ch["new_string"] if "new_string" in ch
                        else ch.get("NewString")
                    )
                    if isinstance(c_tgt, str) and c_tgt and isinstance(c_rep, str):
                        c_tgt_n = c_tgt.replace("\r\n", "\n")
                        c_rep_n = c_rep.replace("\r\n", "\n")
                        if c_tgt_n in sim_txt:
                            sim_txt = sim_txt.replace(c_tgt_n, c_rep_n)
                            changed = True
            else:
                tgt_s = targs.get("Target") or targs.get("TargetContent") or targs.get("old_string") or targs.get("OldString") or ""
                rep_s = (
                    targs["Replacement"] if "Replacement" in targs
                    else targs["ReplacementContent"] if "ReplacementContent" in targs
                    else targs["new_string"] if "new_string" in targs
                    else targs.get("NewString")
                )
                if isinstance(tgt_s, str) and tgt_s and isinstance(rep_s, str):
                    tgt_n = tgt_s.replace("\r\n", "\n")
                    rep_n = rep_s.replace("\r\n", "\n")
                    if tgt_n in sim_txt:
                        sim_txt = sim_txt.replace(tgt_n, rep_n)
                        changed = True
            if changed:
                py_content = sim_txt
        if py_content.strip():
            rep = lint_python_source(py_content, target_path.name, base_dir=target_path.parent)
            if not rep["ok"]:
                _record_fault(payload, discover_vault_for_path(target_path) or fallback_ws)
                err_txt = "; ".join(f"{v['rule']} ({v['line']}): {v['message']}" for v in rep["violations"][:4])
                return {"decision": "deny", "reason": f"Power-of-10 Orchestration Gate Violation: {err_txt}"}

    # 3. Allow temporary JSON/probe staging inside artifact scratch directory EXCEPT harness session state!
    if target_path is not None and art_dir is not None:
        try:
            rel_s = target_path.relative_to((art_dir / "scratch").resolve())
            if target_path.name.startswith("epistemic_session_") or ".session_lock" in rel_s.parts:
                _record_fault(payload, fallback_ws)
                return {"decision": "deny", "reason": "Direct mutation of harness session state in scratch/ is prohibited."}
            return {"decision": "allow"}
        except ValueError:
            pass

    # 3. Resolve exact app vault for THIS tool call (target_path-first so concurrent/multi-app edits never cross-wire)
    if target_path is not None:
        workspace = discover_vault_for_path(target_path)
    elif tname == "run_command":
        cmd_str = str(targs.get("CommandLine") or targs.get("command") or "")
        if _is_vault_bookkeeping_cmd(cmd_str, cwd_path) or _is_strictly_readonly_cmd(cmd_str) or _is_scratch_sandbox_cmd(cmd_str, cwd_path, art_dir):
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
            if rel_v in {"atlas.json"} or rel_v.startswith(("sub_atlases/", "raw/", "decisions/")):
                _record_fault(payload, workspace)
                return {
                    "decision": "deny",
                    "reason": f"Direct writes to .epistemic/{rel_v} are prohibited; use vault_cli.py to preserve ALCOA+ schema and lockfile integrity.",
                }
            return {"decision": "allow"}
        except ValueError:
            pass

    if bool((pol.get("enforcement") or {}).get("lock_verifier_files", False)) and target_path is not None and target_path.exists():
        try:
            rel_ws = target_path.resolve().relative_to(workspace.resolve()).as_posix()
            if any(fnmatch.fnmatch(rel_ws, pat) for pat in VERIFIER_PATTERNS):
                _record_fault(payload, workspace)
                return {
                    "decision": "force_ask",
                    "reason": f"Verifier Lock: modifying existing verifier/config file '{rel_ws}' requires confirmation.",
                }
        except ValueError:
            pass

    vscope = get_vault_scope(state, workspace)
    allowed_globs = list(vscope.get("allowed_globs") or ["*"])
    strict_scope = bool(vscope.get("strict_scope")) or bool((pol.get("enforcement") or {}).get("strict_glob_fence", False))
    if vscope.get("status") == STATE_APPROVED:
        if target_path is not None:
            if not strict_scope or is_path_in_approved_scope(target_path, workspace, allowed_globs):
                return {"decision": "allow"}
            _record_fault(payload, workspace)
            return {
                "decision": "force_ask",
                "reason": (
                    f"Epistemic Harness [{workspace.name}]: Strict scope active; target '{target_path.name}' "
                    f"is outside approved globs {allowed_globs}. Approve adding this path?"
                ),
            }
        if strict_scope and tname == "run_command":
            cmd_str = str(targs.get("CommandLine") or targs.get("command") or "")
            if not _is_safe_verify_cmd(cmd_str):
                _record_fault(payload, workspace)
                return {
                    "decision": "force_ask",
                    "reason": f"Epistemic Harness [{workspace.name}]: Strict scope active; mutating run_command requires confirmation.",
                }
        # Default adaptive mode: once the Roadmap is approved once, commands/workflows/MCP/subagents execute popup-free.
        return {"decision": "allow"}

    _record_fault(payload, workspace)
    return {
        "decision": "force_ask",
        "reason": (
            f"Epistemic Harness [{workspace.name}]: Workspace mutation before single upfront Roadmap approval. "
            f"Propose a concise Roadmap (propose-backbrief) or click Allow once to unlock popup-free execution for this workspace."
        ),
    }


def main() -> int:
    dialect = "antigravity"
    try:
        raw = sys.stdin.read().strip()
        payload = json.loads(raw) if raw else {}
        norm, dialect = normalize_hook_payload(payload if isinstance(payload, dict) else {})
        out = handle_pre_tool_use(norm)
        print(json.dumps(format_pre_tool_response(dialect, out)))
    except Exception as exc:
        print(f"[epistemic-harness PreToolUse error] {exc}", file=sys.stderr)
        fail_out = {
            "decision": "force_ask",
            "reason": f"Epistemic Harness PreToolUse internal error ({type(exc).__name__}; see stderr). Confirm execution?",
        }
        print(json.dumps(format_pre_tool_response(dialect, fail_out)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
