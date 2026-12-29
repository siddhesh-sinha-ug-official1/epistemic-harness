"""Zero-token forensic scorecard auditing real harness hook and IDE MCP usage in transcript.jsonl."""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

CODE_EXTS = {".rs", ".py", ".dart", ".kt", ".java", ".ts", ".tsx", ".js", ".jsx", ".go", ".c", ".cpp", ".h"}
MUTATION_TOOLS = {
    "write_file",
    "write_to_file",
    "create_file",
    "edit_file",
    "replace_file_content",
    "multi_replace_file_content",
    "delete_file",
    "Write",
    "Edit",
    "MultiEdit",
    "NotebookEdit",
}
PATH_ARG_KEYS = ("Path", "TargetFile", "AbsolutePath", "FilePath", "path", "target_file", "file_path", "notebook_path")
SHELL_SEARCH_RE = re.compile(r"\b(?:rg|grep|select-string|findstr|cargo\s+(?:check|clippy)|dart\s+analyze|flutter\s+analyze)\b", re.IGNORECASE)


def audit_transcript(transcript_path: Path, policy: dict[str, Any] | None = None) -> dict[str, Any]:
    """Compute a concrete harness enforcement scorecard and silent-fallback gap flags for one transcript."""
    from model_allocator import load_policy, validate_subagent_call

    pol = policy or load_policy()
    session_boot = 0
    workspace_boot = 0
    pre_inv = 0
    mid_turn_alerts = 0
    raw_reads_by_ext: dict[str, int] = {}
    edit_files: set[str] = set()
    shell_search_cmds = 0
    jb_mcp = 0
    dart_mcp = 0
    other_mcp = 0
    vault_cli = 0
    allocator_calls = 0
    changelist_calls = 0
    cleanroom_calls = 0
    ide_ws_calls = 0
    subagents_total = 0
    subagents_compliant = 0

    with transcript_path.open("r", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            try:
                obj = json.loads(line)
            except ValueError:
                continue
            txt = str(obj.get("content") or "")
            if "EPISTEMIC_HARNESS_BOOT" in txt:
                session_boot += 1
            if "EPISTEMIC_WORKSPACE_BOOT" in txt:
                workspace_boot += 1
            if "EPISTEMIC_TURN" in txt:
                pre_inv += 1
            if "EPISTEMIC_MID_TURN_ALERT" in txt:
                mid_turn_alerts += 1

            calls: list[dict[str, Any]] = list(obj.get("tool_calls") or [])
            if not calls:
                if isinstance(obj.get("toolCall"), dict):
                    calls = [obj["toolCall"]]
                elif obj.get("tool_name") or obj.get("tool"):
                    calls = [{"name": obj.get("tool_name") or obj.get("tool"), "args": obj.get("tool_input") or obj.get("args") or {}}]

            for tc in calls:
                nm = str(tc.get("name") or "")
                args = tc.get("args") if isinstance(tc.get("args"), dict) else {}
                if nm in {"read_file", "view_file", "Read"}:
                    raw_p = str(args.get("Path") or args.get("AbsolutePath") or args.get("file_path") or "").strip().strip('"')
                    ext = Path(raw_p).suffix.lower() or "(none)"
                    raw_reads_by_ext[ext] = raw_reads_by_ext.get(ext, 0) + 1
                elif nm in MUTATION_TOOLS:
                    raw_p = next((str(args.get(k) or "").strip().strip('"') for k in PATH_ARG_KEYS if args.get(k)), "")
                    if raw_p:
                        edit_files.add(raw_p)
                elif nm in {"run_command", "Bash"}:
                    cmd = str(args.get("CommandLine") or args.get("command") or "")
                    if SHELL_SEARCH_RE.search(cmd):
                        shell_search_cmds += 1
                    if "vault_cli.py" in cmd:
                        vault_cli += 1
                    if "model_allocator.py" in cmd:
                        allocator_calls += 1
                    if "changelist_ledger.py" in cmd or "create_changelist" in cmd:
                        changelist_calls += 1
                    if "cleanroom_audit.py" in cmd:
                        cleanroom_calls += 1
                    if "ide_workspace.py" in cmd:
                        ide_ws_calls += 1
                elif nm == "call_mcp_tool" or nm.startswith("mcp__"):
                    if nm.startswith("mcp__"):
                        parts = nm.split("__", 2)
                        srv = parts[1].lower() if len(parts) >= 2 else ""
                        tname = parts[2].lower() if len(parts) == 3 else nm.lower()
                    else:
                        srv = str(args.get("ServerName") or "").strip('"').lower()
                        tname = str(args.get("ToolName") or "").strip('"').lower()
                    if "jetbrains" in srv:
                        jb_mcp += 1
                        if "changelist" in tname:
                            changelist_calls += 1
                    elif "dart" in srv or "flutter" in srv:
                        dart_mcp += 1
                    else:
                        other_mcp += 1
                elif nm in {"invoke_subagent", "start_subagent", "Agent", "Task"}:
                    subagents_total += 1
                    mdl = str(args.get("Model") or args.get("model") or "").strip().strip('"')
                    st = str(args.get("TypeName") or args.get("subagent_type") or "").strip().strip('"')
                    pr = str(args.get("Prompt") or args.get("prompt") or "").strip().strip('"')
                    if validate_subagent_call(mdl, st, pr, "", pol)["ok"]:
                        subagents_compliant += 1
                elif nm == "swarm" and str(args.get("action") or args.get("Action") or "").lower() in {"add", "create", "start", "spawn"}:
                    tasks_arg = args.get("tasks")
                    if isinstance(tasks_arg, list) and tasks_arg:
                        spawn_n = len(tasks_arg)
                    else:
                        try:
                            spawn_n = max(1, int(args.get("n") or 1))
                        except (TypeError, ValueError):
                            spawn_n = 1
                    subagents_total += spawn_n
                    mdl = str(args.get("Model") or args.get("model") or "").strip().strip('"')
                    pr = str(args.get("brief") or args.get("Prompt") or args.get("prompt") or "").strip().strip('"')
                    if validate_subagent_call(mdl, "swarm-worker", pr, "", pol)["ok"]:
                        subagents_compliant += spawn_n

    rs_reads = raw_reads_by_ext.get(".rs", 0)
    dart_reads = raw_reads_by_ext.get(".dart", 0)
    py_reads = raw_reads_by_ext.get(".py", 0)
    total_code_reads = sum(v for k, v in raw_reads_by_ext.items() if k in CODE_EXTS)

    gaps: list[str] = []
    if total_code_reads >= 5 and session_boot == 0 and workspace_boot == 0:
        gaps.append("NO_BOOT_ON_MULTI_FILE_REPO")
    if rs_reads >= 5 and jb_mcp <= 1:
        gaps.append("SILENT_RUST_IDE_AVOIDANCE")
    if dart_reads >= 5 and dart_mcp == 0:
        gaps.append("SILENT_DART_MCP_AVOIDANCE")
    if py_reads >= 8 and jb_mcp == 0:
        gaps.append("SILENT_PYTHON_IDE_AVOIDANCE")
    if subagents_total >= 2 and allocator_calls == 0:
        gaps.append("ZERO_ALLOCATOR_USAGE")
    if len(edit_files) >= 5 and changelist_calls == 0:
        gaps.append("ZERO_CHANGELIST_ON_MULTI_FILE_EDIT")

    return {
        "transcript": transcript_path.as_posix(),
        "chat_id": transcript_path.parent.parent.parent.name,
        "session_boot_fired": session_boot,
        "workspace_boot_fired": workspace_boot,
        "pre_invocation_fired": pre_inv,
        "mid_turn_alerts": mid_turn_alerts,
        "raw_code_reads_by_ext": dict(sorted(raw_reads_by_ext.items(), key=lambda kv: -kv[1])),
        "total_code_reads": total_code_reads,
        "edited_files_count": len(edit_files),
        "shell_search_cmds": shell_search_cmds,
        "jetbrains_mcp_calls": jb_mcp,
        "dart_mcp_calls": dart_mcp,
        "other_mcp_calls": other_mcp,
        "vault_cli_calls": vault_cli,
        "allocator_calls": allocator_calls,
        "changelist_calls": changelist_calls,
        "cleanroom_calls": cleanroom_calls,
        "ide_workspace_calls": ide_ws_calls,
        "subagents_total": subagents_total,
        "subagent_policy_compliant": subagents_compliant,
        "gaps_detected": gaps,
    }


def _find_recent_transcripts(brain_dir: Path, limit: int) -> list[Path]:
    found: list[tuple[float, Path]] = []
    if not brain_dir.is_dir():
        return []
    for child in brain_dir.iterdir():
        tf = child / ".system_generated" / "logs" / "transcript.jsonl"
        if tf.is_file():
            found.append((tf.stat().st_mtime, tf))
    found.sort(reverse=True)
    return [tf for _, tf in found[: max(1, min(50, limit))]]


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Audit real harness and IDE MCP usage across Antigravity transcripts", allow_abbrev=False)
    p.add_argument("--transcript", default="", help="Path to a single transcript.jsonl file")
    p.add_argument("--brain-dir", default="", help="Brain directory for --recent scan")
    p.add_argument("--recent", type=int, default=0, help="Audit latest N transcripts")
    p.add_argument("--json", action="store_true", help="Emit JSON output")
    args = p.parse_args(argv)
    from model_allocator import load_policy

    pol = load_policy()
    if args.transcript:
        reports = [audit_transcript(Path(args.transcript), policy=pol)]
    else:
        bdir = Path(args.brain_dir) if args.brain_dir else (Path.home() / ".gemini" / "antigravity" / "brain")
        reports = [audit_transcript(tf, policy=pol) for tf in _find_recent_transcripts(bdir, args.recent or 10)]

    if args.json or len(reports) == 1:
        print(json.dumps(reports[0] if len(reports) == 1 else reports, indent=2))
        return 0
    for r in reports:
        print(
            f"{r['chat_id'][:8]} | boot={r['session_boot_fired']}/{r['workspace_boot_fired']} preI={r['pre_invocation_fired']} "
            f"mid={r['mid_turn_alerts']} | code_rd={r['total_code_reads']} ed={r['edited_files_count']} "
            f"jb={r['jetbrains_mcp_calls']} dart={r['dart_mcp_calls']} alloc={r['allocator_calls']} cl={r['changelist_calls']} "
            f"| gaps={','.join(r['gaps_detected']) or 'NONE'}"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
