"""PreToolUse lifecycle hook: dual-dialect (Antigravity + Claude Code) policy, Backbrief, MCP, and P10 AST gate."""
from __future__ import annotations

import ast
import json
import os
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
TOKEN_RE = re.compile(r'''(?:[^"'\s]|"(?:[^"\\]|\\.)*"|'(?:[^']*)')+''')
HOST_XML_RAW_RE = re.compile(
    r"\bide_workspace(?:\.py)?\b[^\r\n]*\bsetup-jetbrains\b[^\r\n]*(?:^|[\s\"'])--a",
    re.IGNORECASE,
)
SUBSHELL_BINS = {"pwsh", "pwsh.exe", "powershell", "powershell.exe", "bash", "bash.exe", "sh", "sh.exe", "zsh", "zsh.exe"}
SUBSHELL_VALUE_FLAGS = {"-executionpolicy", "-windowstyle", "-inputformat", "-outputformat", "-version", "-workingdirectory", "-o"}
SCRATCH_FORBIDDEN_IMPORTS = {
    "subprocess",
    "shutil",
    "ctypes",
    "winreg",
    "socket",
    "urllib",
    "http",
    "ftplib",
    "smtplib",
    "telnetlib",
    "xmlrpc",
    "multiprocessing",
    "pty",
    "fcntl",
    "ide_workspace",
    "install_plugin",
    "vault_cli",
    "changelist_ledger",
}
SCRATCH_FORBIDDEN_CALLS = {
    "eval",
    "exec",
    "compile",
    "__import__",
    "system",
    "popen",
    "remove",
    "unlink",
    "rmdir",
    "rename",
    "replace",
    "chmod",
    "chown",
    "mkdir",
    "makedirs",
    "write_text",
    "write_bytes",
    "rmtree",
    "move",
    "copy",
    "copy2",
    "copytree",
    "setup_jetbrains",
    "Popen",
    "check_call",
    "check_output",
}
SCRATCH_READ_OPEN_MODES = {"r", "rt", "rb"}
MCP_DELETE_TOOL_HINTS = ("delete", "remove", "unlink", "rmdir")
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
                elif tok in {"--python", "-p", "--with", "--directory", "-C", "--project"}:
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


def _expand_shell_segments(cmd: str) -> list[str]:
    """Iteratively split chained segments and unwrap subshell -c/-Command strings with bounded passes."""
    queue: list[tuple[str, int]] = [(cmd, 0)]
    expanded: list[str] = []
    max_segments = 32
    max_depth = 3
    for _ in range(max_segments):
        if not queue or len(expanded) >= max_segments:
            break
        cur_cmd, depth = queue.pop(0)
        for seg in _split_shell_segments(cur_cmd):
            if len(expanded) >= max_segments:
                break
            expanded.append(seg)
            if depth >= max_depth:
                continue
            tokens = _strip_shell_wrappers(_tokenize_command(seg))
            if not tokens or Path(tokens[0]).name.lower() not in SUBSHELL_BINS:
                continue
            idx = 1
            for _ in range(len(tokens)):
                if idx >= len(tokens):
                    break
                tok_low = tokens[idx].lower()
                if tok_low in {"-c", "-command", "-lc"} and idx + 1 < len(tokens):
                    inner = " ".join(tokens[idx + 1 :]) if tok_low == "-command" else tokens[idx + 1]
                    if inner.strip() and len(queue) < max_segments:
                        queue.append((inner, depth + 1))
                    break
                if tok_low in SUBSHELL_VALUE_FLAGS:
                    idx += 2
                    continue
                if tok_low.startswith("-"):
                    idx += 1
                    continue
                break
    return expanded


def _is_readonly_scratch_probe(script_path: Path) -> bool:
    """Return True only when a scratch probe Python script passes static read-only AST checks."""
    if script_path.suffix.lower() != ".py" or not script_path.is_file():
        return False
    try:
        src = script_path.read_text(encoding="utf-8", errors="ignore")
        tree = ast.parse(src, filename=str(script_path))
    except (OSError, SyntaxError):
        return False
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[0] in SCRATCH_FORBIDDEN_IMPORTS:
                    return False
        elif isinstance(node, ast.ImportFrom):
            mod = (node.module or "").split(".")[0]
            if mod in SCRATCH_FORBIDDEN_IMPORTS:
                return False
        elif isinstance(node, ast.Call):
            fn_name = ""
            if isinstance(node.func, ast.Name):
                fn_name = node.func.id
            elif isinstance(node.func, ast.Attribute):
                fn_name = node.func.attr
            if fn_name in SCRATCH_FORBIDDEN_CALLS or fn_name.startswith(("spawn", "exec")):
                return False
            if fn_name == "open":
                mode_node: ast.AST | None = None
                if len(node.args) >= 2:
                    mode_node = node.args[1]
                else:
                    for kw in node.keywords:
                        if kw.arg == "mode":
                            mode_node = kw.value
                            break
                if mode_node is not None:
                    if not (isinstance(mode_node, ast.Constant) and isinstance(mode_node.value, str) and mode_node.value in SCRATCH_READ_OPEN_MODES):
                        return False
    return True


def _extract_target_path(args: dict[str, Any], base_dir: Path) -> Path | None:
    for key in ("Path", "TargetFile", "AbsolutePath", "FilePath", "path", "target_file", "file_path", "notebook_path"):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            p = Path(val.strip())
            if p.drive and not p.is_absolute():
                return Path(os.path.abspath(str(p))).resolve()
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
        return _is_readonly_scratch_probe(target)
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


def _unwrap_mcp_call(targs: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    outer_tool = str(targs.get("ToolName") or targs.get("tool_name") or "").strip()
    if isinstance(targs.get("Arguments"), dict):
        outer_args = targs["Arguments"]
    elif isinstance(targs.get("arguments"), dict):
        outer_args = targs["arguments"]
    else:
        outer_args = targs
    if outer_tool == "execute_tool" and isinstance(outer_args, dict):
        inner_tool = str(outer_args.get("toolName") or outer_args.get("name") or "").strip()
        if not inner_tool:
            cmd_txt = str(outer_args.get("command") or "").strip()
            if cmd_txt:
                inner_tool = cmd_txt.split()[0].strip()
        raw_inner = outer_args.get("arguments") if isinstance(outer_args.get("arguments"), dict) else outer_args.get("args")
        inner_args = dict(raw_inner) if isinstance(raw_inner, dict) else dict(outer_args)
        if "projectPath" not in inner_args and outer_args.get("projectPath"):
            inner_args["projectPath"] = outer_args["projectPath"]
        return (inner_tool or outer_tool), inner_args
    return outer_tool, outer_args


def _check_p10_for_command(cmd: str, exec_cwd: Path) -> str | None:
    if _is_vault_bookkeeping_cmd(cmd, exec_cwd):
        return None
    cur_dir = exec_cwd
    for seg in _expand_shell_segments(cmd):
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
    if HOST_XML_RAW_RE.search(cmd):
        return True
    cur_dir = exec_cwd
    for seg in _expand_shell_segments(cmd):
        tokens = _tokenize_command(seg)
        cd_hit = _extract_segment_cd(tokens, cur_dir)
        if cd_hit is not None:
            cur_dir = cd_hit
            continue
        parsed = _parse_python_segment(tokens)
        if parsed is None:
            continue
        kind, val = parsed
        if kind == "c":
            if re.search(r"\bsetup_jetbrains\b", val) and re.search(r"\bapply\s*=\s*True\b", val):
                return True
            continue
        if kind == "m":
            if val.lower().endswith("ide_workspace"):
                stripped_m = _strip_shell_wrappers(tokens)
                post_m = [t.lower() for t in stripped_m]
                if "setup-jetbrains" in post_m and any(tok == "--apply" or tok.startswith("--a") for tok in post_m):
                    return True
            continue
        sp = Path(val)
        if sp.name != "ide_workspace.py" or not _is_trusted_bookkeeping_script(sp, cur_dir):
            continue
        stripped = _strip_shell_wrappers(tokens)
        post_args: list[str] = []
        for idx, tok in enumerate(stripped[1:], start=1):
            if tok == val:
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
        eff_tool_nm, eff_args = _unwrap_mcp_call(targs)
        if eff_tool_nm == "execute_terminal_command":
            mcmd = str(eff_args.get("command") or eff_args.get("CommandLine") or "")
            if mcmd:
                err = _check_p10_for_command(mcmd, cwd_path)
                if err:
                    _record_fault(payload, fallback_ws)
                    return {"decision": "deny", "reason": f"Power-of-10 Orchestration Gate Violation: {err}"}
                if _is_host_xml_ide_workspace_cmd(mcmd, cwd_path):
                    return {"decision": "force_ask", "reason": "Epistemic Harness: ide_workspace.py setup-jetbrains --apply modifies host JetBrains XML outside the workspace. Confirm execution?"}
        is_mcp_delete = any(hint in eff_tool_nm.lower() for hint in MCP_DELETE_TOOL_HINTS)
        base_proj = normalize_uri_or_path(str(eff_args.get("projectPath") or "")) or fallback_ws or cwd_path
        for pk in ("pathInProject", "filePath", "path", "Path", "targetPath", "destinationPath"):
            if isinstance(eff_args.get(pk), str) and eff_args[pk].strip():
                mp = Path(eff_args[pk].strip())
                if mp.drive and not mp.is_absolute():
                    m_abs = Path(os.path.abspath(str(mp))).resolve()
                else:
                    m_abs = (mp if mp.is_absolute() else (base_proj / mp)).resolve()
                target_ws = discover_vault_for_path(m_abs) or discover_vault_for_path(base_proj) or fallback_ws
                if target_ws is None:
                    continue
                try:
                    m_rel = m_abs.relative_to((target_ws / ".epistemic").resolve()).as_posix()
                    if is_mcp_delete or m_rel == "model_policy.json" or m_rel.endswith("/model_policy.json") or m_rel.startswith("runtime/") or (m_rel.startswith(("raw/", "decisions/")) and m_abs.exists()):
                        _record_fault(payload, target_ws)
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
                        n_tgt = c_tgt.replace("\r\n", "\n")
                        n_rep = c_rep.replace("\r\n", "\n")
                        if n_tgt in sim_txt:
                            sim_txt = sim_txt.replace(n_tgt, n_rep)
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
                    n_tgt = tgt_s.replace("\r\n", "\n")
                    n_rep = rep_s.replace("\r\n", "\n")
                    if n_tgt in sim_txt:
                        sim_txt = sim_txt.replace(n_tgt, n_rep)
                        changed = True
            if changed:
                py_content = sim_txt
        if py_content.strip():
            rep = lint_python_source(py_content, target_path.name, base_dir=target_path.parent)
            if not rep["ok"]:
                _record_fault(payload, discover_vault_for_path(target_path) or fallback_ws)
                err_txt = "; ".join(f"{v['rule']} ({v['line']}): {v['message']}" for v in rep["violations"][:4])
                return {"decision": "deny", "reason": f"Power-of-10 Orchestration Gate Violation: {err_txt}"}

    # 3. Allow temporary JSON staging inside artifact scratch directory (for vault_cli.py --json-file)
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
            return {"decision": "allow"}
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
        # Once the Roadmap is approved once, run_command / run_workflow / MCP / compliant subagents execute popup-free.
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
