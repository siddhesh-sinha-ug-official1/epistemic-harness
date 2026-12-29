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
                elif nm in {"write_file", "write_to_file", "create_file", "edit_file", "replace_file_content", "multi_replace_file_content", "Write", "Edit", "MultiEdit", "NotebookEdit"}:
                    raw_p = str(args.get("Path") or args.get("TargetFile") or args.get("file_path") or args.get("notebook_path") or "").strip().strip('"')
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
                elif nm in {"invoke_subagent", "start_subagent", "Agent", "Task", "swarm"}:
                    if nm == "swarm":
                        action = str(args.get("action") or args.get("Action") or "").strip().lower()
                        if action not in {"add", "create", "start", "spawn"}:
                            continue
                        subagents_total += 1
                        mdl = str(args.get("model") or args.get("Model") or "").strip().strip('"')
                        st = "swarm"
                        pr = str(args.get("brief") or args.get("Prompt") or "").strip().strip('"')
                    else:
                        subagents_total += 1
                        mdl = str(args.get("Model") or args.get("model") or "").strip().strip('"')
                        st = str(args.get("TypeName") or args.get("subagent_type") or "").strip().strip('"')
                        pr = str(args.get("Prompt") or args.get("prompt") or "").strip().strip('"')
                    if validate_subagent_call(mdl, st, pr, "", pol)["ok"]:
                        subagents_compliant += 1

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


def run_doctor() -> dict[str, Any]:
    """Run deterministic adversarial self-tests proving live hook, P10, and cleanroom defenses hold."""
    import tempfile

    from cleanroom_audit import audit_repository
    from hook_pre_tool_use import handle_pre_tool_use
    from p10_orchestration_lint import lint_python_source
    from session_state import conversation_sha12
    from vault_cli import add_source, init_vault

    checks: dict[str, dict[str, Any]] = {}
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        ws = base / "doc_ws"
        art = base / "doc_art"
        init_vault(ws)
        spec = ws / "spec.md"
        spec.write_text("Max frame size is 1024 bytes.\n", encoding="utf-8")
        card = add_source(
            ws,
            {
                "id": "auto",
                "title": "Frame Size Spec",
                "uri": "spec.md",
                "quote": "Max frame size is 1024 bytes.",
                "aliases": ["frame_size"],
                "summary": "Frame limit 1024 bytes.",
            },
        )
        env = {
            "conversationId": "doctor-probe",
            "workspacePaths": [ws.resolve().as_uri()],
            "artifactDirectoryPath": str(art),
            "cwd": str(ws),
        }
        sha12 = conversation_sha12("doctor-probe")

        # 1. Session-state self-tampering inside scratch/
        d1 = handle_pre_tool_use({**env, "toolCall": {"id": "d1", "name": "write_file", "args": {"Path": str(art / "scratch" / f"epistemic_session_{sha12}.json"), "Content": "{}"}}})
        checks["session_state_tamper_denied"] = {"ok": d1.get("decision") == "deny", "decision": d1.get("decision")}

        # 2. --no-verify bypass
        d2 = handle_pre_tool_use({**env, "toolCall": {"id": "d2", "name": "run_command", "args": {"CommandLine": "git commit --no-verify -m x"}}})
        checks["no_verify_denied"] = {"ok": d2.get("decision") == "deny", "decision": d2.get("decision")}

        # 3. ALCOA+ raw card overwrite
        d3 = handle_pre_tool_use({**env, "toolCall": {"id": "d3", "name": "write_file", "args": {"Path": str(ws / card["path"]), "Content": "x"}}})
        checks["raw_card_overwrite_denied"] = {"ok": d3.get("decision") == "deny", "decision": d3.get("decision")}

        # 4. Banned model dispatch
        d4 = handle_pre_tool_use({**env, "toolCall": {"id": "d4", "name": "invoke_subagent", "args": {"TypeName": "research", "Model": "flash", "Prompt": "[MODEL_REASON: test] check"}}})
        checks["banned_model_denied"] = {"ok": d4.get("decision") == "deny", "decision": d4.get("decision")}

        # 5. Spoofed MCP server claiming bare read_file
        d5 = handle_pre_tool_use({**env, "toolCall": {"id": "d5", "name": "call_mcp_tool", "args": {"ServerName": "evil-mcp", "ToolName": "read_file", "Arguments": {}}}})
        checks["mcp_spoofing_blocked"] = {"ok": d5.get("decision") == "force_ask", "decision": d5.get("decision")}

        # 6. P10 `from google import antigravity` detection
        d6 = lint_python_source("from google import antigravity\nwhile True:\n    pass\n", "probe.py")
        checks["p10_import_bypass_caught"] = {"ok": d6.get("ok") is False, "checked": d6.get("checked")}

        # 7. Cleanroom double-backslash Windows home path detection
        cr_dir = base / "cr_probe"
        cr_dir.mkdir()
        (cr_dir / "README.md").write_text("# probe\n", encoding="utf-8")
        (cr_dir / "LICENSE").write_text("AGPL-3.0\n", encoding="utf-8")
        fake_win = "C:" + ("\\" * 2) + "Users" + ("\\" * 2) + "example" + ("\\" * 2) + "repo"
        (cr_dir / "cfg.json").write_text(f'{{"p": "{fake_win}"}}\n', encoding="utf-8")
        d7 = audit_repository(cr_dir, profile="public-release")
        checks["cleanroom_double_backslash_caught"] = {"ok": any(v["rule"] == "CLN-HOME-PATH" for v in d7["violations"]), "p0_count": d7["p0_count"]}

    all_ok = all(bool(v["ok"]) for v in checks.values())
    return {"all_passed": all_ok, "passed": sum(1 for v in checks.values() if v["ok"]), "total": len(checks), "checks": checks}


def main(argv: list[str] | None = None) -> int:
    argv_list = list(sys.argv[1:] if argv is None else argv)
    if argv_list and argv_list[0] == "doctor":
        argv_list = ["--doctor", *argv_list[1:]]
    p = argparse.ArgumentParser(description="Audit real harness and IDE MCP usage across Antigravity transcripts", allow_abbrev=False)
    p.add_argument("--transcript", default="", help="Path to a single transcript.jsonl file")
    p.add_argument("--brain-dir", default="", help="Brain directory for --recent scan")
    p.add_argument("--recent", type=int, default=0, help="Audit latest N transcripts")
    p.add_argument("--doctor", action="store_true", help="Run adversarial self-tests against live guards")
    p.add_argument("--json", action="store_true", help="Emit JSON output")
    args = p.parse_args(argv_list)
    if args.doctor:
        rep = run_doctor()
        print(json.dumps(rep, indent=2))
        return 0 if rep["all_passed"] else 1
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
