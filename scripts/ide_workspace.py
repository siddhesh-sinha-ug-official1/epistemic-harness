"""Live project-aware IDE MCP workspace discovery, bounded leases, and opt-in JetBrains setup.

Distinguishes real mounted projects from JetBrains 2026.3 *Home placeholders (PyCharmHome, RustRoverHome,
IntelliJIdeaHome), detects polyglot sub-roots (Cargo.toml, pubspec.yaml, pyproject.toml, pom.xml),
manages per-conversation single-JVM leases, and provides dry-run-first JetBrains modal/MCP configuration.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

HOME_PROJECT_RE = re.compile(
    r"(?:^|[/\\])(PyCharmHome|RustRoverHome|IntelliJIdeaHome|WebStormHome|GoLandHome|CLionHome|RiderHome|PhpStormHome)$",
    re.IGNORECASE,
)
OPEN_PROJECTS_RE = re.compile(r"Currently open projects:\s*(\{.*)", re.DOTALL)
SKIP_SCAN_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".epistemic",
    "node_modules",
    "target",
    "build",
    ".venv",
    "venv",
    ".dart_tool",
    "__pycache__",
    ".ruff_cache",
    "dist",
    ".idea",
    ".vscode",
}
SOURCE_EXTS = {".py", ".rs", ".dart", ".kt", ".java", ".ts", ".tsx", ".js", ".jsx", ".go", ".c", ".cpp", ".h", ".cs"}
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}

IDE_SPECS: dict[str, dict[str, Any]] = {
    "rustrover": {
        "display": "RustRover",
        "mcp_names": ("jetbrains-rustrover", "rustrover"),
        "launcher": "rustrover",
        "process_name": "rustrover64",
        "config_prefix": "RustRover",
    },
    "pycharm": {
        "display": "PyCharm",
        "mcp_names": ("jetbrains-pycharm", "pycharm"),
        "launcher": "pycharm",
        "process_name": "pycharm64",
        "config_prefix": "PyCharm",
    },
    "intellij": {
        "display": "IntelliJ IDEA",
        "mcp_names": ("jetbrains-intellij", "idea"),
        "launcher": "idea",
        "process_name": "idea64",
        "config_prefix": "IntelliJIdea",
    },
}

DEFAULT_LEASE_FILE = Path.home() / ".cache" / "epistemic-harness" / "ide_leases.json"


def _norm_path_key(raw: str) -> str:
    norm = raw.strip().replace("\\", "/").rstrip("/")
    return norm.lower() if os.name == "nt" else norm


BATCH_META_RE = re.compile(r"[&|<>^%\r\n]")
MAX_HTTP_READ_BYTES = 65536


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        raise urllib.error.HTTPError(req.full_url, code, f"Redirect blocked ({code})", headers, fp)


def _tcp_fast_open(url: str, timeout: float = 0.15) -> bool:
    try:
        parsed = urllib.parse.urlparse(url)
        host = (parsed.hostname or "").lower()
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        if host not in LOOPBACK_HOSTS:
            return False
        probe_host = "127.0.0.1" if host == "localhost" else host
        with socket.create_connection((probe_host, port), timeout=timeout):
            return True
    except (OSError, ValueError):
        return False


def _read_bounded_mcp_response(resp: Any, limit: int = MAX_HTTP_READ_BYTES) -> dict[str, Any]:
    ctype = str(resp.headers.get("Content-Type") or "").lower()
    if "text/event-stream" in ctype:
        total = 0
        for _ in range(128):
            raw_line = resp.readline(limit)
            if not raw_line:
                break
            total += len(raw_line)
            if total > limit:
                break
            line = raw_line.decode("utf-8", errors="ignore").strip()
            if line.startswith("data:"):
                cand = line[5:].strip()
                if cand.startswith("{"):
                    return json.loads(cand)
        return {}
    return _parse_mcp_response_json(resp.read(limit).decode("utf-8", errors="ignore"))


def _default_jetbrains_config_base(home_dir: Path | None = None) -> Path:
    if home_dir is None and os.name == "nt":
        appdata = os.environ.get("APPDATA")
        if appdata:
            return Path(appdata) / "JetBrains"
    home = (home_dir or Path.home()).resolve()
    if os.name == "nt":
        return home / "AppData" / "Roaming" / "JetBrains"
    if sys.platform == "darwin":
        return home / "Library" / "Application Support" / "JetBrains"
    return home / ".config" / "JetBrains"


def _iter_scan_dirs(root: Path, max_depth: int = 2) -> list[Path]:
    result: list[Path] = []
    if not root.is_dir():
        return result
    stack: list[tuple[Path, int]] = [(root, 0)]
    for _ in range(400):
        if not stack:
            break
        cur, depth = stack.pop(0)
        result.append(cur)
        if depth >= max_depth:
            continue
        try:
            children = sorted(p for p in cur.iterdir() if p.is_dir() and p.name not in SKIP_SCAN_DIRS and not p.is_symlink())
        except OSError:
            continue
        for child in children[:40]:
            stack.append((child, depth + 1))
    return result


def detect_workspace_languages(workspace_root: Path) -> dict[str, Any]:
    """Detect source-file density and language sub-roots mapped to preferred IDE/LSP MCP servers."""
    ws = workspace_root.resolve()
    dirs = _iter_scan_dirs(ws, max_depth=2)
    source_count = 0
    py_count = 0
    language_roots: list[dict[str, str]] = []
    seen_ide_roots: set[tuple[str, str]] = set()

    def _add_root(lang: str, dpath: Path, marker: str, preferred_mcp: str, ide_key: str) -> None:
        key = (ide_key, _norm_path_key(dpath.as_posix()))
        if key in seen_ide_roots:
            return
        seen_ide_roots.add(key)
        language_roots.append({
            "language": lang,
            "root": dpath.as_posix(),
            "marker": marker,
            "preferred_mcp": preferred_mcp,
            "ide_key": ide_key,
        })

    has_py_marker = False
    for d in dirs:
        try:
            entries = list(d.iterdir())
        except OSError:
            continue
        names = {p.name for p in entries if p.is_file()}
        for p in entries:
            if p.is_file() and p.suffix.lower() in SOURCE_EXTS:
                source_count += 1
                if p.suffix.lower() == ".py":
                    py_count += 1
        if "Cargo.toml" in names:
            _add_root("rust", d, "Cargo.toml", "jetbrains-rustrover", "rustrover")
        if "pubspec.yaml" in names:
            _add_root("dart", d, "pubspec.yaml", "flutter_dart-mcp-server", "dart")
        for py_marker in ("pyproject.toml", "setup.py", "requirements.txt"):
            if py_marker in names:
                has_py_marker = True
                _add_root("python", d, py_marker, "jetbrains-pycharm", "pycharm")
                break
        for jvm_marker in ("pom.xml", "build.gradle", "build.gradle.kts"):
            if jvm_marker in names:
                _add_root("jvm", d, jvm_marker, "jetbrains-intellij", "intellij")
                break

    if not has_py_marker and py_count >= 3:
        _add_root("python", ws, f"{py_count} .py files", "jetbrains-pycharm", "pycharm")

    return {
        "workspace_root": ws.as_posix(),
        "source_file_count": source_count,
        "is_multi_file_repo": source_count >= 3,
        "language_roots": language_roots[:8],
    }


def _parse_mcp_response_json(raw_body: str) -> dict[str, Any]:
    text = raw_body.strip()
    if not text:
        return {}
    if text.startswith("{"):
        return json.loads(text)
    for line in text.splitlines():
        if line.startswith("data:"):
            candidate = line[5:].strip()
            if candidate.startswith("{"):
                return json.loads(candidate)
    return {}


def _extract_open_projects_from_text(msg: str) -> list[str]:
    match = OPEN_PROJECTS_RE.search(msg)
    if not match:
        return []
    blob = match.group(1).strip()
    decoder = json.JSONDecoder()
    try:
        parsed, _ = decoder.raw_decode(blob)
    except ValueError:
        return []
    projects = parsed.get("projects") if isinstance(parsed, dict) else None
    if not isinstance(projects, list):
        return []
    out: list[str] = []
    for item in projects:
        if isinstance(item, dict) and item.get("path"):
            out.append(str(item["path"]).replace("\\", "/"))
    return out


def _is_loopback_url(url: str) -> bool:
    try:
        parsed = urllib.parse.urlparse(url)
    except ValueError:
        return False
    return parsed.scheme in {"http", "https"} and (parsed.hostname or "").lower() in LOOPBACK_HOSTS


def query_jetbrains_open_projects(url: str, timeout: float = 0.6) -> dict[str, Any]:
    """Query a loopback JetBrains built-in MCP HTTP endpoint without following redirects."""
    if not _is_loopback_url(url):
        return {"live": False, "url": url, "open_projects": [], "home_projects": [], "home_only": False, "error": "non-loopback URL blocked"}
    if not _tcp_fast_open(url, timeout=min(0.15, timeout)):
        return {"live": False, "url": url, "server_name": "", "server_version": "", "open_projects": [], "home_projects": [], "home_only": False, "error": "port closed"}
    opener = urllib.request.build_opener(_NoRedirectHandler())
    headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
    init_body = json.dumps({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "epistemic-harness", "version": "0.5.0"}},
    }).encode("utf-8")
    try:
        req = urllib.request.Request(url, data=init_body, headers=headers, method="POST")
        with opener.open(req, timeout=timeout) as resp:
            sid = resp.headers.get("Mcp-Session-Id") or resp.headers.get("mcp-session-id")
            init_data = _read_bounded_mcp_response(resp)
        info = ((init_data.get("result") or {}).get("serverInfo") or {})
        call_headers = dict(headers)
        if sid:
            call_headers["Mcp-Session-Id"] = sid
        probe_body = json.dumps({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "get_repositories", "arguments": {"projectPath": "/__epistemic_probe__"}},
        }).encode("utf-8")
        req2 = urllib.request.Request(url, data=probe_body, headers=call_headers, method="POST")
        with opener.open(req2, timeout=timeout) as resp2:
            call_data = _read_bounded_mcp_response(resp2)
        contents = ((call_data.get("result") or {}).get("content") or [])
        text_blob = "\n".join(str(c.get("text") or "") for c in contents if isinstance(c, dict))
        raw_projects = _extract_open_projects_from_text(text_blob)
        home_projects = [p for p in raw_projects if HOME_PROJECT_RE.search(p)]
        real_projects = [p for p in raw_projects if p not in home_projects]
        return {
            "live": True,
            "url": url,
            "server_name": str(info.get("name") or ""),
            "server_version": str(info.get("version") or ""),
            "open_projects": real_projects,
            "home_projects": home_projects,
            "home_only": bool(home_projects and not real_projects),
            "error": "",
        }
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        return {"live": False, "url": url, "server_name": "", "server_version": "", "open_projects": [], "home_projects": [], "home_only": False, "error": str(exc)[:160]}


def _discover_mcp_endpoints(home_dir: Path | None = None, workspace_root: Path | None = None, trusted_ports: set[int] | None = None) -> dict[str, str]:
    home = (home_dir or Path.home()).resolve()
    candidates = [
        home / ".gemini" / "config" / "mcp_config.json",
        home / ".claude.json",
        home / ".cursor" / "mcp.json",
    ]
    endpoints: dict[str, str] = {}
    allowed_ports = set(trusted_ports or ())
    from session_state import load_jsonc_file

    for cfg_path in candidates:
        if not cfg_path.is_file():
            continue
        try:
            cfg = load_jsonc_file(cfg_path)
        except Exception:
            continue
        raw_map = cfg.get("mcpServers") or cfg.get("mcp_servers") or {}
        if not isinstance(raw_map, dict):
            continue
        for name, entry in raw_map.items():
            if not isinstance(entry, dict) or name in endpoints:
                continue
            url = str(entry.get("url") or entry.get("serverUrl") or "").strip()
            if url and _is_loopback_url(url):
                endpoints[name] = url
                p = urllib.parse.urlparse(url).port
                if p:
                    allowed_ports.add(p)
    # Only accept repo-local .mcp.json URLs when their port matches an already-trusted user/IDE MCP port
    if workspace_root is not None and allowed_ports:
        ws_mcp = workspace_root.resolve() / ".mcp.json"
        if ws_mcp.is_file():
            try:
                cfg = load_jsonc_file(ws_mcp)
                raw_map = cfg.get("mcpServers") or cfg.get("mcp_servers") or {}
                if isinstance(raw_map, dict):
                    for name, entry in raw_map.items():
                        if not isinstance(entry, dict) or name in endpoints:
                            continue
                        url = str(entry.get("url") or entry.get("serverUrl") or "").strip()
                        if url and _is_loopback_url(url) and urllib.parse.urlparse(url).port in allowed_ports:
                            endpoints[name] = url
            except Exception:
                pass
    return endpoints


def _latest_jetbrains_dirs(config_base: Path) -> dict[str, Path]:
    found: dict[str, Path] = {}
    if not config_base.is_dir():
        return found
    dirs = sorted((d for d in config_base.iterdir() if d.is_dir() and not d.name.lower().startswith("config-backup")), key=lambda p: p.name, reverse=True)
    for ide_key, spec in IDE_SPECS.items():
        prefix = str(spec["config_prefix"]).lower()
        for d in dirs:
            if d.name.lower().startswith(prefix):
                found[ide_key] = d
                break
    return found


def _expand_jb_path(raw: str, home: Path) -> str:
    return raw.replace("$USER_HOME$", home.as_posix()).replace("\\", "/")


def _path_is_trusted(target_key: str, trusted_entries: list[str]) -> bool:
    for entry in trusted_entries:
        ekey = _norm_path_key(entry)
        if not ekey:
            continue
        if target_key == ekey or target_key.startswith(ekey + "/"):
            return True
    return False


def inspect_jetbrains_configs(
    home_dir: Path | None = None,
    target_root: Path | None = None,
    config_base: Path | None = None,
) -> dict[str, dict[str, Any]]:
    """Read-only inspection of JetBrains mcpServer.xml, ide.general.xml, and trusted-paths.xml."""
    home = (home_dir or Path.home()).resolve()
    base = config_base or _default_jetbrains_config_base(home_dir)
    target_key = _norm_path_key(target_root.resolve().as_posix()) if target_root is not None else ""
    out: dict[str, dict[str, Any]] = {}
    for ide_key, cfg_dir in _latest_jetbrains_dirs(base).items():
        opts = cfg_dir / "options"
        mcp_enabled: bool | None = None
        mcp_port = ""
        confirm_open = ""
        confirm_exit = ""
        trusted_paths: list[str] = []

        mcp_xml = opts / "mcpServer.xml"
        if mcp_xml.is_file():
            try:
                root = ET.parse(mcp_xml).getroot()
                for opt in root.findall(".//component[@name='McpServerSettings']/option"):
                    if opt.attrib.get("name") == "enableMcpServer":
                        mcp_enabled = opt.attrib.get("value", "").lower() == "true"
                    elif opt.attrib.get("name") == "mcpServerPort":
                        mcp_port = opt.attrib.get("value", "")
            except ET.ParseError:
                pass

        gen_xml = opts / "ide.general.xml"
        if gen_xml.is_file():
            try:
                root = ET.parse(gen_xml).getroot()
                for opt in root.findall(".//component[@name='GeneralSettings']/option"):
                    if opt.attrib.get("name") == "confirmOpenNewProject2":
                        confirm_open = opt.attrib.get("value", "")
                    elif opt.attrib.get("name") == "confirmExit":
                        confirm_exit = opt.attrib.get("value", "")
            except ET.ParseError:
                pass

        tp_xml = opts / "trusted-paths.xml"
        if tp_xml.is_file():
            try:
                root = ET.parse(tp_xml).getroot()
                for ent in root.findall(".//component[@name='Trusted.Paths']//entry"):
                    if ent.attrib.get("value", "").lower() == "true" and ent.attrib.get("key"):
                        trusted_paths.append(_expand_jb_path(ent.attrib["key"], home))
                for opt in root.findall(".//component[@name='Trusted.Paths.Settings']//option[@name='TRUSTED_PATHS']/list/option"):
                    if opt.attrib.get("value"):
                        trusted_paths.append(_expand_jb_path(opt.attrib["value"], home))
            except ET.ParseError:
                pass

        out[ide_key] = {
            "config_dir": cfg_dir.as_posix(),
            "mcp_enabled": bool(mcp_enabled),
            "mcp_port": mcp_port,
            "confirm_open_new_project": confirm_open,
            "confirm_exit": confirm_exit,
            "trusted_paths": trusted_paths,
            "target_trusted": _path_is_trusted(target_key, trusted_paths) if target_key else False,
        }
    return out


def _matches_mounted_project(lang_root: str, workspace_root: str, open_projects: list[str]) -> str:
    lr_key = _norm_path_key(lang_root)
    ws_key = _norm_path_key(workspace_root)
    for proj in open_projects:
        pk = _norm_path_key(proj)
        if not pk:
            continue
        if lr_key == pk or ws_key == pk or lr_key.startswith(pk + "/"):
            return proj
    return ""


def inspect_workspace_ides(
    workspace_root: Path,
    home_dir: Path | None = None,
    config_base: Path | None = None,
    live_probe: bool = True,
    mcp_url_overrides: dict[str, str] | None = None,
    http_timeout: float = 0.6,
    shared_probe_cache: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Combine language detection, JetBrains config state, and live MCP open-project probing."""
    ws = workspace_root.resolve()
    lang_info = detect_workspace_languages(ws)
    jb_configs = inspect_jetbrains_configs(home_dir=home_dir, target_root=ws, config_base=config_base)
    trusted_ports = {int(c["mcp_port"]) for c in jb_configs.values() if str(c.get("mcp_port") or "").isdigit()}
    endpoints = dict(_discover_mcp_endpoints(home_dir=home_dir, workspace_root=ws, trusted_ports=trusted_ports))
    if mcp_url_overrides:
        endpoints.update(mcp_url_overrides)

    probe_cache = shared_probe_cache if shared_probe_cache is not None else {}
    ide_statuses: list[dict[str, Any]] = []
    for lr in lang_info["language_roots"]:
        ide_key = lr["ide_key"]
        if ide_key == "dart":
            dart_ok = bool(shutil.which("dart"))
            status = "DART_DYNAMIC_ROOT" if dart_ok else "IDE_OFFLINE"
            uri = Path(lr["root"]).resolve().as_uri()
            action = f'Call flutter_dart-mcp-server roots(command="add", uris=["{uri}"]) before raw Dart reads.' if dart_ok else "Install Dart SDK or use CLI checks."
            ide_statuses.append({**lr, "status": status, "project_path": lr["root"], "open_projects": [], "home_projects": [], "recommended_action": action})
            continue

        spec = IDE_SPECS.get(ide_key, {})
        url = ""
        for nm in spec.get("mcp_names") or ():
            if nm in endpoints:
                url = endpoints[nm]
                break
        if ide_key not in probe_cache:
            probe_cache[ide_key] = query_jetbrains_open_projects(url, timeout=http_timeout) if (live_probe and url) else {"live": False, "url": url, "open_projects": [], "home_projects": [], "home_only": False, "error": "no endpoint" if not url else "probe skipped"}
        probe = probe_cache[ide_key]
        cfg = jb_configs.get(ide_key) or {}

        matched = _matches_mounted_project(lr["root"], ws.as_posix(), probe.get("open_projects") or [])
        if matched:
            status = "MOUNTED"
            action = f'Use {lr["preferred_mcp"]} with projectPath="{matched}" (search_symbol, analyze_calls, get_file_problems, create_changelist).'
        elif probe.get("live") and probe.get("home_only"):
            status = "IDLE_AT_HOME"
            action = f'{spec.get("display", ide_key)} is open at Home ({probe.get("home_projects")}). Ask user to mount "{lr["root"]}" via ide_workspace.py mount --ide {ide_key} --root "{lr["root"]}".'
        elif probe.get("live") and probe.get("open_projects"):
            status = "WRONG_PROJECT_OPEN"
            action = f'{spec.get("display", ide_key)} has {probe.get("open_projects")} open (not "{lr["root"]}"). Ask user: open alongside, close old & open, or waive IDE MCP.'
        elif probe.get("live"):
            status = "IDE_NO_OPEN_PROJECTS"
            action = f'{spec.get("display", ide_key)} MCP is live but reported no open project (possibly Router-only mode or empty frame). Ask user to mount "{lr["root"]}".'
        elif cfg and not cfg.get("mcp_enabled"):
            status = "IDE_MCP_DISABLED"
            action = f'{spec.get("display", ide_key)} MCP is disabled in mcpServer.xml. Run ide_workspace.py setup-jetbrains --trust-dir "{ws.parent.as_posix()}" to preview enabling it.'
        else:
            status = "IDE_OFFLINE"
            action = f'{spec.get("display", ide_key)} MCP is offline. Ask user to launch/mount "{lr["root"]}" or explicitly waive IDE MCP for this turn.'

        ide_statuses.append({
            **lr,
            "status": status,
            "project_path": matched or lr["root"],
            "mcp_url": url,
            "live": bool(probe.get("live")),
            "open_projects": list(probe.get("open_projects") or []),
            "home_projects": list(probe.get("home_projects") or []),
            "target_trusted": bool(cfg.get("target_trusted")),
            "confirm_open_new_project": str(cfg.get("confirm_open_new_project") or ""),
            "recommended_action": action,
        })

    needs_action = any(s["status"] in {"WRONG_PROJECT_OPEN", "IDLE_AT_HOME", "IDE_MCP_DISABLED", "IDE_OFFLINE", "DART_DYNAMIC_ROOT"} for s in ide_statuses)
    lines = ["<ide_mcp_status>"]
    for st in ide_statuses:
        lines.append(f"{st['language']} ({st['preferred_mcp']}) | status={st['status']} | root={st['root']} | {st['recommended_action']}")
    if not ide_statuses:
        lines.append("No JetBrains/Dart language markers detected; use standard CLI tools.")
    lines.append("</ide_mcp_status>")
    return {
        **lang_info,
        "ide_statuses": ide_statuses,
        "jetbrains_configs": jb_configs,
        "needs_user_action": needs_action,
        "compact_summary": "\n".join(lines)[:900],
    }


def _load_leases(lease_file: Path) -> dict[str, Any]:
    if not lease_file.is_file():
        return {"schema_version": "1.0", "leases": []}
    try:
        data = json.loads(lease_file.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {"schema_version": "1.0", "leases": []}
    except (OSError, ValueError):
        return {"schema_version": "1.0", "leases": []}


def _save_leases(lease_file: Path, data: dict[str, Any]) -> None:
    from session_state import atomic_write_text

    lease_file.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_text(lease_file, json.dumps(data, indent=2, sort_keys=True) + "\n")


def _record_lease(lease_file: Path, ide_key: str, project_path: str, conversation_id: str) -> None:
    from session_state import VaultLock, utc_now_iso

    lease_file.parent.mkdir(parents=True, exist_ok=True)
    with VaultLock(lease_file.parent, lock_name=".lease.lock", timeout_sec=3.0, stale_sec=15.0):
        data = _load_leases(lease_file)
        leases = list(data.get("leases") or [])
        pkey = _norm_path_key(project_path)
        leases = [x for x in leases if not (x.get("ide_key") == ide_key and _norm_path_key(str(x.get("project_path", ""))) == pkey and x.get("conversation_id") == conversation_id)]
        leases.append({"ide_key": ide_key, "project_path": project_path, "conversation_id": conversation_id or "manual", "mounted_at": utc_now_iso()})
        data["leases"] = leases
        _save_leases(lease_file, data)


def _resolve_safe_launcher(launcher_name: str, target_root: Path) -> str | None:
    raw_path = os.environ.get("PATH", "")
    parts = [p for p in raw_path.split(os.pathsep) if p and p.strip() not in {".", ".."} and Path(p).is_absolute()]
    safe_path = os.pathsep.join(parts)
    found = shutil.which(launcher_name, path=safe_path)
    if not found:
        return None
    resolved = Path(found).resolve()
    try:
        resolved.relative_to(target_root.resolve())
        return None
    except ValueError:
        return str(resolved)


def mount_project(
    workspace_root: Path,
    ide_key: str,
    conversation_id: str = "",
    lease_file: Path | None = None,
    wait_sec: float = 20.0,
    launcher_override: str = "",
    mcp_url_override: str = "",
) -> dict[str, Any]:
    """Ensure a project is mounted in its single-JVM JetBrains IDE and record a conversation lease."""
    if ide_key not in IDE_SPECS:
        raise ValueError(f"Unsupported ide_key '{ide_key}'; expected one of {sorted(IDE_SPECS)}")
    spec = IDE_SPECS[ide_key]
    target = workspace_root.resolve()
    if not target.is_dir():
        raise FileNotFoundError(f"Workspace root not found: {target}")
    lfile = lease_file or DEFAULT_LEASE_FILE
    endpoints = _discover_mcp_endpoints(workspace_root=target)
    url = mcp_url_override or next((endpoints[n] for n in spec["mcp_names"] if n in endpoints), "")
    if url:
        cur = query_jetbrains_open_projects(url)
        if _matches_mounted_project(target.as_posix(), target.as_posix(), cur.get("open_projects") or []):
            _record_lease(lfile, ide_key, target.as_posix(), conversation_id)
            return {"action": "ALREADY_MOUNTED", "ide_key": ide_key, "project_path": target.as_posix(), "mcp_url": url}

    launcher = launcher_override or _resolve_safe_launcher(str(spec["launcher"]), target)
    if not launcher:
        return {"action": "LAUNCHER_NOT_FOUND", "ide_key": ide_key, "project_path": target.as_posix()}
    if Path(launcher).suffix.lower() in {".cmd", ".bat"} and BATCH_META_RE.search(str(target)):
        raise ValueError(f"Refusing to pass path with shell metacharacters to batch launcher: {target}")

    creationflags = int(getattr(subprocess, "DETACHED_PROCESS", 0)) if os.name == "nt" else 0
    subprocess.Popen([launcher, str(target)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=creationflags)
    if not url:
        return {"action": "LAUNCHED_PENDING_INDEX", "ide_key": ide_key, "project_path": target.as_posix(), "note": "IDE launched without live MCP endpoint configured."}

    max_polls = max(1, min(40, int(wait_sec / 0.5)))
    for _ in range(max_polls):
        time.sleep(0.5)
        chk = query_jetbrains_open_projects(url)
        if _matches_mounted_project(target.as_posix(), target.as_posix(), chk.get("open_projects") or []):
            _record_lease(lfile, ide_key, target.as_posix(), conversation_id)
            return {"action": "MOUNTED", "ide_key": ide_key, "project_path": target.as_posix(), "mcp_url": url}
    return {"action": "LAUNCHED_PENDING_INDEX", "ide_key": ide_key, "project_path": target.as_posix(), "note": "IDE launched; check for Trust/Window modal or finish indexing."}


def _get_hwnd_exe_name(hwnd: int) -> str:
    if os.name != "nt":
        return ""
    import ctypes
    import ctypes.wintypes as wintypes

    kernel32 = ctypes.windll.kernel32
    user32 = ctypes.windll.user32
    user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
    kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
    pid = wintypes.DWORD(0)
    user32.GetWindowThreadProcessId(wintypes.HWND(hwnd), ctypes.byref(pid))
    if not pid.value:
        return ""
    handle = kernel32.OpenProcess(0x1000, False, pid.value)
    if not handle:
        return ""
    try:
        buf_len = wintypes.DWORD(1024)
        buf = ctypes.create_unicode_buffer(1024)
        if kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(buf_len)):
            return Path(buf.value).name.lower()
        return ""
    finally:
        kernel32.CloseHandle(handle)


def _close_windows_ide_frame_if_safe(process_name: str, project_name: str) -> bool:
    if os.name != "nt":
        return False
    import ctypes
    import ctypes.wintypes as wintypes

    try:
        user32 = ctypes.windll.user32
        user32.IsWindowVisible.argtypes = [wintypes.HWND]
        user32.GetWindowTextLengthW.argtypes = [wintypes.HWND]
        user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
        user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
        user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
        kernel32 = ctypes.windll.kernel32
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]

        target_exe = process_name.lower() if process_name.lower().endswith(".exe") else f"{process_name.lower()}.exe"
        ide_windows: list[tuple[int, str]] = []

        @ctypes.WINFUNCTYPE(ctypes.c_bool, wintypes.HWND, wintypes.LPARAM)
        def _enum(hwnd: int, _lparam: int) -> bool:
            if not user32.IsWindowVisible(hwnd):
                return True
            if _get_hwnd_exe_name(hwnd) != target_exe:
                return True
            length = user32.GetWindowTextLengthW(hwnd)
            if length <= 0:
                return True
            buf = ctypes.create_unicode_buffer(length + 1)
            user32.GetWindowTextW(hwnd, buf, length + 1)
            title = buf.value.strip()
            if title:
                ide_windows.append((hwnd, title))
            return True

        user32.EnumWindows(_enum, 0)
        p_low = project_name.lower()
        matched_hwnds = [
            hwnd for hwnd, title in ide_windows
            if title.lower() == p_low or title.lower().startswith((f"{p_low} \u2013 ", f"{p_low} - "))
        ]
        if len(ide_windows) > 1 and len(matched_hwnds) == 1:
            user32.PostMessageW(wintypes.HWND(matched_hwnds[0]), 0x0010, 0, 0)
            return True
    except Exception:
        return False
    return False


def release_project(
    workspace_root: Path,
    ide_key: str,
    conversation_id: str = "",
    close_window: bool = False,
    lease_file: Path | None = None,
) -> dict[str, Any]:
    """Release a conversation's lease; optionally send polite WM_CLOSE only when unpinned and non-last."""
    target = workspace_root.resolve()
    pkey = _norm_path_key(target.as_posix())
    lfile = lease_file or DEFAULT_LEASE_FILE
    lfile.parent.mkdir(parents=True, exist_ok=True)
    from session_state import VaultLock

    with VaultLock(lfile.parent, lock_name=".lease.lock", timeout_sec=3.0, stale_sec=15.0):
        data = _load_leases(lfile)
        before = list(data.get("leases") or [])
        after = [x for x in before if not (x.get("ide_key") == ide_key and _norm_path_key(str(x.get("project_path", ""))) == pkey and (not conversation_id or x.get("conversation_id") == conversation_id))]
        remaining_same_project = [x for x in after if x.get("ide_key") == ide_key and _norm_path_key(str(x.get("project_path", ""))) == pkey]
        data["leases"] = after
        _save_leases(lfile, data)

    closed = False
    if close_window and not remaining_same_project and ide_key in IDE_SPECS:
        closed = _close_windows_ide_frame_if_safe(str(IDE_SPECS[ide_key]["process_name"]), target.name)
    return {"released": len(before) - len(after), "remaining_leases_for_project": len(remaining_same_project), "window_close_requested": closed}


def _backup_file(path: Path) -> str:
    from session_state import utc_now_iso

    stamp = utc_now_iso().replace(":", "").replace("-", "")
    bak = path.with_suffix(path.suffix + f".bak.{stamp}")
    shutil.copy2(path, bak)
    return bak.as_posix()


def _upsert_component_option(xml_path: Path, component_name: str, opt_name: str, opt_value: str, apply: bool) -> dict[str, Any]:
    if xml_path.is_file():
        try:
            tree = ET.parse(xml_path)
            root = tree.getroot()
        except ET.ParseError as exc:
            return {"file": xml_path.as_posix(), "setting": f"{component_name}.{opt_name}", "changed": False, "error": f"XML parse error: {exc}"}
    else:
        root = ET.Element("application")
        tree = ET.ElementTree(root)
    comp = root.find(f"./component[@name='{component_name}']")
    if comp is None:
        comp = ET.SubElement(root, "component", {"name": component_name})
    opt = comp.find(f"./option[@name='{opt_name}']")
    old_val = opt.attrib.get("value") if opt is not None else None
    if old_val == opt_value:
        return {"file": xml_path.as_posix(), "setting": f"{component_name}.{opt_name}", "changed": False, "value": opt_value}
    if apply:
        bak = _backup_file(xml_path) if xml_path.is_file() else ""
        if opt is None:
            ET.SubElement(comp, "option", {"name": opt_name, "value": opt_value})
        else:
            opt.attrib["value"] = opt_value
        xml_path.parent.mkdir(parents=True, exist_ok=True)
        from session_state import atomic_write_text

        atomic_write_text(xml_path, ET.tostring(root, encoding="unicode") + "\n")
        return {"file": xml_path.as_posix(), "setting": f"{component_name}.{opt_name}", "changed": True, "old": old_val, "new": opt_value, "backup": bak}
    return {"file": xml_path.as_posix(), "setting": f"{component_name}.{opt_name}", "changed": True, "old": old_val, "new": opt_value, "dry_run": True}


def _upsert_trusted_dir(xml_path: Path, trust_dir: str, home: Path, apply: bool) -> dict[str, Any]:
    if xml_path.is_file():
        try:
            root = ET.parse(xml_path).getroot()
        except ET.ParseError as exc:
            return {"file": xml_path.as_posix(), "setting": "Trusted.Paths.Settings.TRUSTED_PATHS", "changed": False, "error": f"XML parse error: {exc}"}
    else:
        root = ET.Element("application")
    comp = root.find("./component[@name='Trusted.Paths.Settings']")
    if comp is None:
        comp = ET.SubElement(root, "component", {"name": "Trusted.Paths.Settings"})
    opt = comp.find("./option[@name='TRUSTED_PATHS']")
    if opt is None:
        opt = ET.SubElement(comp, "option", {"name": "TRUSTED_PATHS"})
    lst = opt.find("./list")
    if lst is None:
        lst = ET.SubElement(opt, "list")
    existing = [_expand_jb_path(c.attrib.get("value", ""), home) for c in lst.findall("./option")]
    tkey = _norm_path_key(trust_dir)
    if any(_norm_path_key(x) == tkey for x in existing):
        return {"file": xml_path.as_posix(), "setting": "Trusted.Paths.Settings.TRUSTED_PATHS", "changed": False, "value": trust_dir}
    if apply:
        bak = _backup_file(xml_path) if xml_path.is_file() else ""
        ET.SubElement(lst, "option", {"value": trust_dir})
        xml_path.parent.mkdir(parents=True, exist_ok=True)
        from session_state import atomic_write_text

        atomic_write_text(xml_path, ET.tostring(root, encoding="unicode") + "\n")
        return {"file": xml_path.as_posix(), "setting": "Trusted.Paths.Settings.TRUSTED_PATHS", "changed": True, "added": trust_dir, "backup": bak}
    return {"file": xml_path.as_posix(), "setting": "Trusted.Paths.Settings.TRUSTED_PATHS", "changed": True, "added": trust_dir, "dry_run": True}


def setup_jetbrains(
    trust_dir: Path,
    apply: bool = False,
    home_dir: Path | None = None,
    config_base: Path | None = None,
) -> dict[str, Any]:
    """Dry-run-first JetBrains MCP + New Window + Trusted Directory setup (writes .bak before --apply)."""
    home = (home_dir or Path.home()).resolve()
    real_home = Path.home().resolve()
    tdir = trust_dir.resolve()
    sys_tmp = Path(tempfile.gettempdir()).resolve()
    if len(tdir.parts) <= 2 or tdir in {home, real_home, sys_tmp}:
        raise ValueError(f"Refusing overly broad JetBrains trusted directory: {tdir}")
    base = config_base or _default_jetbrains_config_base(home_dir)
    tdir_str = str(tdir)
    changes: list[dict[str, Any]] = []
    for ide_key, cfg_dir in _latest_jetbrains_dirs(base).items():
        opts = cfg_dir / "options"
        changes.append({"ide": ide_key, **_upsert_component_option(opts / "mcpServer.xml", "McpServerSettings", "enableMcpServer", "true", apply)})
        changes.append({"ide": ide_key, **_upsert_component_option(opts / "ide.general.xml", "GeneralSettings", "confirmOpenNewProject2", "0", apply)})
        changes.append({"ide": ide_key, **_upsert_trusted_dir(opts / "trusted-paths.xml", tdir_str, home, apply)})
    return {
        "apply": apply,
        "config_base": base.as_posix(),
        "trust_dir": tdir_str,
        "changes": changes,
        "restart_note": "Close running JetBrains IDEs before --apply (or restart afterward) so open IDEs do not overwrite options/*.xml on exit.",
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Live multi-project JetBrains/Dart MCP workspace manager", allow_abbrev=False)
    sub = p.add_subparsers(dest="cmd", required=True)

    s_insp = sub.add_parser("inspect", allow_abbrev=False)
    s_insp.add_argument("--root", default=".")
    s_insp.add_argument("--no-live", action="store_true")

    s_stat = sub.add_parser("status", allow_abbrev=False)
    s_stat.add_argument("--root", default=".")

    sub.add_parser("leases", allow_abbrev=False)

    s_mnt = sub.add_parser("mount", allow_abbrev=False)
    s_mnt.add_argument("--root", required=True)
    s_mnt.add_argument("--ide", required=True, choices=tuple(sorted(IDE_SPECS)))
    s_mnt.add_argument("--conversation-id", default="")
    s_mnt.add_argument("--wait-sec", type=float, default=20.0)

    s_rel = sub.add_parser("release", allow_abbrev=False)
    s_rel.add_argument("--root", required=True)
    s_rel.add_argument("--ide", required=True, choices=tuple(sorted(IDE_SPECS)))
    s_rel.add_argument("--conversation-id", default="")
    s_rel.add_argument("--close-window", action="store_true")

    s_set = sub.add_parser("setup-jetbrains", allow_abbrev=False)
    s_set.add_argument("--trust-dir", required=True)
    s_set.add_argument("--apply", action="store_true")

    args = p.parse_args(argv)
    if args.cmd in {"inspect", "status"}:
        res = inspect_workspace_ides(Path(args.root), live_probe=not getattr(args, "no_live", False))
    elif args.cmd == "leases":
        res = _load_leases(DEFAULT_LEASE_FILE)
    elif args.cmd == "mount":
        res = mount_project(Path(args.root), args.ide, conversation_id=args.conversation_id, wait_sec=args.wait_sec)
    elif args.cmd == "release":
        res = release_project(Path(args.root), args.ide, conversation_id=args.conversation_id, close_window=args.close_window)
    else:
        res = setup_jetbrains(Path(args.trust_dir), apply=args.apply)
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
