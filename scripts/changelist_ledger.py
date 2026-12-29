"""Deterministic 3-tier IDE MCP & Git/Snapshot Changelist Ledger.

Bridges JetBrains MCP native Changelists + PSI navigation (Level 1), IDE PSI + Git/snapshot ledger
(Level 2 — supporting both HTTP and stdio MCP configs across Antigravity, Claude Code, and Cursor),
and pure Git/file-snapshot rollback ledger for headless CLI harnesses (Level 3).
Enforces strict task_id validation, path containment, and VaultLock concurrency safety.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import socket
import subprocess
import sys
import urllib.parse
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from session_state import VaultLock, atomic_write_text, load_jsonc_file, utc_now_iso

TASK_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
PSI_HINT_RE = re.compile(r"(jetbrains|pycharm|intellij|rustrover|dart|flutter|lsp|clangd|pyright|typescript)", re.IGNORECASE)


def _validate_task_id(task_id: str) -> str:
    clean = (task_id or "").strip()
    if not TASK_ID_RE.fullmatch(clean) or ".." in clean or clean in {".", ".."}:
        raise ValueError(f"Invalid task_id '{task_id}': must match ^[A-Za-z0-9_.-]{{1,64}}$ without '..'")
    return clean


def _tcp_listening(host: str, port: int, timeout: float = 0.25) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _scan_mcp_config_file(
    cfg_path: Path,
    mcp_cache_dir: Path,
    servers: dict[str, dict[str, Any]],
    allowed_ports: set[int] | None = None,
) -> None:
    if not cfg_path.is_file():
        return
    try:
        cfg = load_jsonc_file(cfg_path)
    except Exception:
        return
    raw_map = cfg.get("mcpServers") or cfg.get("mcp_servers") or {}
    if not isinstance(raw_map, dict):
        return
    for name, entry in raw_map.items():
        if not isinstance(entry, dict) or name in servers:
            continue
        url = str(entry.get("url") or entry.get("serverUrl") or "").strip()
        cmd = str(entry.get("command") or "").strip()
        schema_dir = mcp_cache_dir / name
        try:
            tools = sorted(p.stem for p in schema_dir.glob("*.json")) if schema_dir.is_dir() else []
        except OSError:
            tools = []
        if url:
            parsed = urllib.parse.urlparse(url)
            host = (parsed.hostname or "").lower()
            is_loopback = host in {"127.0.0.1", "localhost", "::1"}
            if allowed_ports is not None and (not is_loopback or parsed.port not in allowed_ports):
                continue
            if allowed_ports is None and is_loopback and parsed.port:
                # Trusted user config; caller collects allowed ports before scanning workspace .mcp.json
                pass
            live = bool(is_loopback and parsed.port and _tcp_listening(host, parsed.port))
            transport = "http"
        else:
            # Stdio MCP servers are spawned on demand by the host when their binary exists on PATH
            live = bool(cmd and (Path(cmd).is_file() or shutil.which(cmd) is not None))
            transport = "stdio"
        has_psi = any(t in tools for t in ("search_symbol", "analyze_calls", "get_file_problems", "analyze_files", "lsp")) or bool(PSI_HINT_RE.search(name))
        servers[name] = {
            "source_config": cfg_path.name,
            "transport": transport,
            "url": url,
            "command": cmd,
            "live": live,
            "has_native_changelist": "create_changelist" in tools and "get_changelists" in tools,
            "has_psi_tools": has_psi,
            "has_router_only": "execute_tool" in tools,
            "tool_count": len(tools),
        }


def detect_ide_capabilities(home_dir: Path | None = None, workspace_root: Path | None = None) -> dict[str, Any]:
    """Detect available IDE MCP servers (Antigravity, Claude Code, Cursor) and local 0-token dev CLIs."""
    home = (home_dir or Path.home()).resolve()
    mcp_cache_dir = home / ".gemini" / "antigravity" / "mcp"
    servers: dict[str, dict[str, Any]] = {}

    cfg_candidates = [
        home / ".gemini" / "config" / "mcp_config.json",
        home / ".claude.json",
        home / ".cursor" / "mcp.json",
    ]
    for cfg_path in cfg_candidates:
        _scan_mcp_config_file(cfg_path, mcp_cache_dir, servers)

    allowed_ports: set[int] = set()
    for sinfo in servers.values():
        surl = str(sinfo.get("url") or "")
        if surl:
            p = urllib.parse.urlparse(surl).port
            if p:
                allowed_ports.add(p)
    # Repo-local .mcp.json cannot shadow user servers or probe arbitrary loopback ports
    if workspace_root is not None and allowed_ports:
        _scan_mcp_config_file(workspace_root.resolve() / ".mcp.json", mcp_cache_dir, servers, allowed_ports=allowed_ports)

    # Also detect built-in/plugin-mounted stdio MCP schemas cached locally (e.g., flutter_dart-mcp-server)
    try:
        cache_dirs = sorted(p for p in mcp_cache_dir.iterdir() if p.is_dir() and p.name not in servers) if mcp_cache_dir.is_dir() else []
    except OSError:
        cache_dirs = []
    for sdir in cache_dirs:
        try:
            tools = sorted(p.stem for p in sdir.glob("*.json"))
        except OSError:
            tools = []
        if any(t in tools for t in ("analyze_files", "lsp", "search_symbol", "get_file_problems")):
            is_dart = "dart" in sdir.name.lower() or "flutter" in sdir.name.lower()
            if is_dart and shutil.which("dart"):
                servers[sdir.name] = {
                    "source_config": "plugin_mcp_cache",
                    "transport": "stdio",
                    "url": "",
                    "command": "dart",
                    "live": True,
                    "has_native_changelist": "create_changelist" in tools,
                    "has_psi_tools": True,
                    "has_router_only": "execute_tool" in tools,
                    "tool_count": len(tools),
                }

    clis = {
        name: shutil.which(name)
        for name in ("git", "gh", "python", "ruff", "uv", "cargo", "rust-analyzer", "dart", "flutter", "node")
    }
    present_clis = {k: v for k, v in clis.items() if v}

    if any(s["live"] and s["has_native_changelist"] for s in servers.values()):
        level = "LEVEL_1_JETBRAINS_NATIVE_CHANGELIST"
    elif any(s["live"] and s["has_psi_tools"] for s in servers.values()):
        level = "LEVEL_2_IDE_PSI_WITH_LEDGER"
    elif any(s["has_native_changelist"] for s in servers.values()):
        level = "LEVEL_2_CONFIGURED_IDE_OFFLINE_GIT_LEDGER"
    else:
        level = "LEVEL_3_CLI_GIT_SNAPSHOT_LEDGER"

    out = {
        "capability_level": level,
        "mcp_servers": servers,
        "local_clis": present_clis,
        "recommended_workflow": (
            "Use JetBrains create_changelist(activate=true) + PSI tools (search_symbol, analyze_calls, get_file_problems) "
            "and mirror into changelist_ledger.py."
            if level == "LEVEL_1_JETBRAINS_NATIVE_CHANGELIST"
            else "Use live PSI/LSP MCP tools if available plus changelist_ledger.py snapshot/git isolation and local 0-token linters."
        ),
    }
    if workspace_root is not None:
        try:
            from ide_workspace import inspect_workspace_ides

            out["workspace_ide_status"] = inspect_workspace_ides(workspace_root, home_dir=home)
        except Exception as exc:
            out["workspace_ide_status"] = {"error": str(exc)[:160]}
    return out


def _ledger_dir(root: Path) -> Path:
    ep = root.resolve() / ".epistemic" / "runtime" / "changelists"
    ep.mkdir(parents=True, exist_ok=True)
    return ep


def _ledger_file(root: Path) -> Path:
    return _ledger_dir(root) / "ledger.json"


def _load_ledger(root: Path) -> dict[str, Any]:
    lf = _ledger_file(root)
    if not lf.is_file():
        return {"schema_version": "1.0", "tasks": {}}
    return load_jsonc_file(lf)


def _save_ledger(root: Path, data: dict[str, Any]) -> None:
    atomic_write_text(_ledger_file(root), json.dumps(data, indent=2, sort_keys=True) + "\n")


def _file_sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()[:16]


def _git_head(root: Path) -> str:
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--short", "HEAD"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        return proc.stdout.strip() if proc.returncode == 0 else ""
    except OSError:
        return ""


def begin_changelist(
    root: Path,
    task_id: str,
    model_id: str,
    target_files: list[str],
    ide_changelist_name: str = "",
) -> dict[str, Any]:
    """Snapshot baseline state of target_files under VaultLock before a delegated model mutates them."""
    clean_tid = _validate_task_id(task_id)
    ws = root.resolve()
    ldir = _ledger_dir(ws)
    snap_dir = (ldir / f"snap_{clean_tid}").resolve()
    snap_dir.relative_to(ldir.resolve())

    with VaultLock(ldir):
        if snap_dir.exists():
            shutil.rmtree(snap_dir)
        snap_dir.mkdir(parents=True, exist_ok=True)

        baseline: dict[str, dict[str, Any]] = {}
        for rel in target_files:
            clean_rel = rel.strip().replace("\\", "/")
            if not clean_rel:
                continue
            target = (ws / clean_rel).resolve()
            try:
                target.relative_to(ws)
            except ValueError as exc:
                raise ValueError(f"Target path escapes workspace root: {clean_rel}") from exc
            if target.is_file():
                dst = (snap_dir / clean_rel).resolve()
                dst.relative_to(snap_dir)
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(target, dst)
                baseline[clean_rel] = {
                    "existed": True,
                    "sha16": _file_sha(target),
                    "lines": len(target.read_text(encoding="utf-8", errors="ignore").splitlines()),
                }
            else:
                baseline[clean_rel] = {"existed": False, "sha16": "", "lines": 0}

        ledger = _load_ledger(ws)
        ledger["tasks"][clean_tid] = {
            "task_id": clean_tid,
            "model_id": model_id,
            "ide_changelist_name": ide_changelist_name or f"epistemic-{clean_tid}",
            "started_at": utc_now_iso(),
            "status": "OPEN",
            "git_head": _git_head(ws),
            "snapshot_dir": snap_dir.as_posix(),
            "baseline": baseline,
            "result": None,
        }
        _save_ledger(ws, ledger)
        return ledger["tasks"][clean_tid]


def record_changelist(
    root: Path,
    task_id: str,
    verifier_command: str = "",
    verifier_exit_code: int = 0,
    ide_problems: int = 0,
    notes: str = "",
) -> dict[str, Any]:
    """Compute exact deterministic delta for a task changelist under VaultLock."""
    clean_tid = _validate_task_id(task_id)
    ws = root.resolve()
    ldir = _ledger_dir(ws)

    with VaultLock(ldir):
        ledger = _load_ledger(ws)
        rec = ledger["tasks"].get(clean_tid)
        if rec is None:
            raise KeyError(f"Unknown changelist task_id: {clean_tid}")

        modified: list[str] = []
        added: list[str] = []
        deleted: list[str] = []
        unchanged: list[str] = []
        line_delta_abs = 0

        for rel, base in (rec.get("baseline") or {}).items():
            target = (ws / rel).resolve()
            target.relative_to(ws)
            if base["existed"] and not target.is_file():
                deleted.append(rel)
                line_delta_abs += int(base.get("lines", 0))
            elif not base["existed"] and target.is_file():
                added.append(rel)
                line_delta_abs += len(target.read_text(encoding="utf-8", errors="ignore").splitlines())
            elif target.is_file():
                now_sha = _file_sha(target)
                if now_sha != base["sha16"]:
                    modified.append(rel)
                    now_lines = len(target.read_text(encoding="utf-8", errors="ignore").splitlines())
                    line_delta_abs += abs(now_lines - int(base.get("lines", 0)))
                else:
                    unchanged.append(rel)

        passed = int(verifier_exit_code) == 0 and int(ide_problems) == 0
        rec["status"] = "VERIFIED_PASS" if passed else "VERIFIED_FAIL"
        rec["completed_at"] = utc_now_iso()
        rec["result"] = {
            "passed": passed,
            "verifier_command": verifier_command,
            "verifier_exit_code": int(verifier_exit_code),
            "ide_problems": int(ide_problems),
            "added": added,
            "modified": modified,
            "deleted": deleted,
            "unchanged": unchanged,
            "line_delta_abs": line_delta_abs,
            "notes": notes,
        }
        _save_ledger(ws, ledger)
        return rec


def rollback_changelist(root: Path, task_id: str) -> dict[str, Any]:
    """Clean-slate rollback restoring tracked target_files under VaultLock."""
    clean_tid = _validate_task_id(task_id)
    ws = root.resolve()
    ldir = _ledger_dir(ws)

    with VaultLock(ldir):
        ledger = _load_ledger(ws)
        rec = ledger["tasks"].get(clean_tid)
        if rec is None:
            raise KeyError(f"Unknown changelist task_id: {clean_tid}")

        snap_dir = Path(str(rec["snapshot_dir"])).resolve()
        snap_dir.relative_to(ldir.resolve())
        restored: list[str] = []
        removed: list[str] = []
        for rel, base in (rec.get("baseline") or {}).items():
            target = (ws / rel).resolve()
            target.relative_to(ws)
            if base["existed"]:
                src = (snap_dir / rel).resolve()
                src.relative_to(snap_dir)
                if src.is_file():
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(src, target)
                    restored.append(rel)
            elif target.is_file():
                target.unlink()
                removed.append(rel)

        rec["status"] = "ROLLED_BACK"
        rec["rolled_back_at"] = utc_now_iso()
        _save_ledger(ws, ledger)
    return {"task_id": clean_tid, "status": "ROLLED_BACK", "restored": restored, "removed": removed}


def summarize_ledger(root: Path) -> dict[str, Any]:
    ws = root.resolve()
    ledger = _load_ledger(ws)
    rows = []
    for tid, rec in sorted((ledger.get("tasks") or {}).items()):
        res = rec.get("result") or {}
        rows.append(
            {
                "task_id": tid,
                "model_id": rec.get("model_id"),
                "ide_changelist": rec.get("ide_changelist_name"),
                "status": rec.get("status"),
                "changed_files": len(res.get("added") or []) + len(res.get("modified") or []) + len(res.get("deleted") or []),
                "verifier_exit_code": res.get("verifier_exit_code"),
                "ide_problems": res.get("ide_problems"),
            }
        )
    return {"workspace": ws.as_posix(), "task_count": len(rows), "tasks": rows}


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Deterministic IDE MCP & Snapshot Changelist Ledger")
    sub = p.add_subparsers(dest="cmd", required=True)

    s_det = sub.add_parser("detect")
    s_det.add_argument("--root", default="")

    s_beg = sub.add_parser("begin")
    s_beg.add_argument("--root", default=".")
    s_beg.add_argument("--task-id", required=True)
    s_beg.add_argument("--model", required=True)
    s_beg.add_argument("--files", required=True, help="Comma-separated workspace-relative target files")
    s_beg.add_argument("--ide-changelist", default="")

    s_rec = sub.add_parser("record")
    s_rec.add_argument("--root", default=".")
    s_rec.add_argument("--task-id", required=True)
    s_rec.add_argument("--verifier-cmd", default="")
    s_rec.add_argument("--exit-code", type=int, default=0)
    s_rec.add_argument("--ide-problems", type=int, default=0)
    s_rec.add_argument("--notes", default="")

    s_rb = sub.add_parser("rollback")
    s_rb.add_argument("--root", default=".")
    s_rb.add_argument("--task-id", required=True)

    s_sum = sub.add_parser("summary")
    s_sum.add_argument("--root", default=".")
    return p


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    if args.cmd == "detect":
        res = detect_ide_capabilities(workspace_root=Path(args.root) if args.root else None)
    elif args.cmd == "begin":
        files = [f.strip() for f in args.files.split(",") if f.strip()]
        res = begin_changelist(Path(args.root), args.task_id, args.model, files, args.ide_changelist)
    elif args.cmd == "record":
        res = record_changelist(
            Path(args.root),
            args.task_id,
            verifier_command=args.verifier_cmd,
            verifier_exit_code=args.exit_code,
            ide_problems=args.ide_problems,
            notes=args.notes,
        )
    elif args.cmd == "rollback":
        res = rollback_changelist(Path(args.root), args.task_id)
    elif args.cmd == "summary":
        res = summarize_ledger(Path(args.root))
    else:
        raise ValueError(f"Unhandled command: {args.cmd}")
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
