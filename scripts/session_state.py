"""Shared zero-dependency state, JSONC, locking, multi-vault workspace, and chat-UUID routing helpers."""
from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import re
import tempfile
import time
import unicodedata
import urllib.parse
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

STATE_UNPROPOSED = "UNPROPOSED"
STATE_PROPOSED = "BACKBRIEF_PROPOSED"
STATE_APPROVED = "APPROVED"
PRESENCE_INTERACTIVE = "INTERACTIVE"
PRESENCE_OVERNIGHT = "OVERNIGHT"

OVERNIGHT_CUE_RE = re.compile(
    r"(?:^|\s)(?:/goal|\[overnight\]|\[autonomous\])(?:\s|$)|"
    r"\b(?:overnight|while\s+i\s+sleep|unattended|leave\s+it\s+running|run\s+all\s+night|autonomous\s+run)\b",
    re.IGNORECASE,
)
INTERACTIVE_CUE_RE = re.compile(
    r"(?:^|\s)\[interactive\](?:\s|$)|"
    r"\b(?:i['\u2019]m\s+here|walk\s+through\s+with\s+me|step\s+by\s+step)\b",
    re.IGNORECASE,
)

AFFIRMATIVE_LEAD_RE = re.compile(
    r"^\s*(?:yes|yep|yup|yeah|mhm|ok|okay|sure|approved|approve|proceed|go\s+ahead|"
    r"let'?s\s+go|off\s+to\s+the\s+races|do\s+it|ship\s+it|lgtm|sounds\s+good|ack|confirmed|confirm)\b|"
    r"\bThe\s+user\s+has\s+approved\s+this\s+document\b",
    re.IGNORECASE,
)
NEGATION_OR_REDIRECT_RE = re.compile(
    r"(?:^\s*(?:no|nope|nah|wait|stop|cancel|abort|hold\s+on)\b|"
    r"\bno\s*,\s*(?:wait|stop|don'?t|do\s+not|not)\b|"
    r"\bnot\s+(?:approved|yet|now|ok|ready)\b|"
    r"\b(?:do\s+not|don'?t|dont)\s+(?:proceed|edit|modify|write|run|touch|push|do\s+that|do\s+it)\b|"
    r"\bnever\s+mind\b)",
    re.IGNORECASE,
)
FAST_PREFIX_RE = re.compile(r"^\s*\[(fast|no-ack|auto)\]", re.IGNORECASE)
RESET_SCOPE_RE = re.compile(r"\[(reset-scope|new-roadmap)\]", re.IGNORECASE)


def detect_presence_mode(text: str | None) -> str | None:
    """Detect explicit overnight/autonomous vs interactive presence cues from user input."""
    raw = (text or "").strip()
    if not raw:
        return None
    if OVERNIGHT_CUE_RE.search(raw):
        return PRESENCE_OVERNIGHT
    if INTERACTIVE_CUE_RE.search(raw):
        return PRESENCE_INTERACTIVE
    return None
UUID_RE = re.compile(
    r"\b([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\b"
)
PATH_CANDIDATE_RE = re.compile(
    r"(?:file:///[A-Za-z0-9_.\-/:\\%]+|[A-Za-z]:[\\/][A-Za-z0-9_.\-\\/]+|/(?:Users|home|workspace|projects|repos|opt|var|srv)/[A-Za-z0-9_.\-/]+)"
)
CHILD_SCAN_SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".epistemic",
    "__pycache__",
    "node_modules",
    ".venv",
    "venv",
    "dist",
    "build",
    "target",
    ".dart_tool",
    ".idea",
    ".vscode",
}
SECRET_PATTERNS = [
    re.compile(r"AIza[0-9A-Za-z_\-]{20,}"),
    re.compile(r"sk-[A-Za-z0-9_\-]{16,}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"(?i)(bearer\s+)[A-Za-z0-9\-._~+/]+=*"),
    re.compile(r"(?i)(api[_-]?key|token|secret|password)(\s*[:=]\s*)['\"]?[^\s'\"]{8,}['\"]?"),
]


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def strip_jsonc(raw: str) -> str:
    """Strip // and # comments plus trailing commas outside JSON string literals."""
    out: list[str] = []
    in_str = False
    esc = False
    i = 0
    n = len(raw)
    for _ in range(n + 1):
        if i >= n:
            break
        ch = raw[i]
        if in_str:
            out.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            i += 1
        elif ch == '"':
            in_str = True
            out.append(ch)
            i += 1
        elif ch == "#" or (ch == "/" and i + 1 < n and raw[i + 1] == "/"):
            nl = raw.find("\n", i)
            i = n if nl == -1 else nl
        elif ch == "/" and i + 1 < n and raw[i + 1] == "*":
            end = raw.find("*/", i + 2)
            i = n if end == -1 else end + 2
        else:
            out.append(ch)
            i += 1
    cleaned = "".join(out)
    return re.sub(r",(\s*[\]}])", r"\1", cleaned)


def load_jsonc_file(path: Path) -> dict[str, Any]:
    raw = path.read_text(encoding="utf-8")
    data = json.loads(strip_jsonc(raw))
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in {path}")
    return data


def atomic_write_text(path: Path, content: str, retries: int = 6) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.{os.getpid()}.{time.monotonic_ns()}.tmp"
    tmp.write_text(content, encoding="utf-8")
    last_err: Exception | None = None
    for attempt in range(retries):
        try:
            os.replace(tmp, path)
            return
        except PermissionError as exc:
            last_err = exc
            time.sleep(0.015 * (attempt + 1))
    try:
        tmp.unlink(missing_ok=True)
    except OSError:
        pass
    if last_err is not None:
        raise last_err


class VaultLock:
    """Cross-platform atomic directory lock with owner-token/inode release and serialized stale recovery."""

    def __init__(self, vault_dir: Path, timeout_sec: float = 3.0, stale_sec: float = 30.0) -> None:
        self.lock_dir = vault_dir / ".vault.lock"
        self.timeout_sec = timeout_sec
        self.stale_sec = stale_sec
        self._token = f"{os.getpid()}-{time.monotonic_ns()}"
        self._ino: int | None = None
        self._acquired = False

    def __enter__(self) -> VaultLock:
        self.lock_dir.parent.mkdir(parents=True, exist_ok=True)
        steps = max(1, int(self.timeout_sec / 0.02))
        for _ in range(steps):
            try:
                os.mkdir(self.lock_dir)
            except FileExistsError:
                self._clear_if_stale()
                time.sleep(0.02)
                continue
            try:
                self._ino = self.lock_dir.stat().st_ino
                tmp = self.lock_dir / f".owner.{self._token}.tmp"
                meta = self.lock_dir / "owner.json"
                tmp.write_text(
                    json.dumps({"pid": os.getpid(), "token": self._token, "ts": time.time()}),
                    encoding="utf-8",
                )
                os.replace(tmp, meta)
                self._acquired = True
                return self
            except OSError:
                try:
                    if self._ino is not None and self.lock_dir.stat().st_ino == self._ino:
                        for child in self.lock_dir.iterdir():
                            child.unlink(missing_ok=True)
                        os.rmdir(self.lock_dir)
                except OSError:
                    pass
                self._ino = None
                raise
        raise TimeoutError(f"Timed out acquiring vault lock at {self.lock_dir}")

    def _clear_if_stale(self) -> None:
        gc_dir = self.lock_dir.parent / ".vault.lock.gc"
        try:
            os.mkdir(gc_dir)
        except FileExistsError:
            try:
                if time.time() - gc_dir.stat().st_mtime > max(5.0, self.stale_sec):
                    os.rmdir(gc_dir)
            except OSError:
                pass
            return
        except OSError:
            return
        try:
            st = self.lock_dir.stat()
            now = time.time()
            if now - st.st_mtime <= self.stale_sec:
                return
            meta = self.lock_dir / "owner.json"
            if meta.is_file():
                try:
                    owner = json.loads(meta.read_text(encoding="utf-8"))
                    if isinstance(owner, dict) and isinstance(owner.get("ts"), (int, float)) and now - float(owner["ts"]) <= self.stale_sec:
                        return
                except (OSError, ValueError):
                    pass
            stale_dir = self.lock_dir.parent / f".vault.lock.stale.{os.getpid()}.{time.monotonic_ns()}"
            os.rename(self.lock_dir, stale_dir)
            for child in stale_dir.iterdir():
                child.unlink(missing_ok=True)
            os.rmdir(stale_dir)
        except OSError:
            pass
        finally:
            try:
                os.rmdir(gc_dir)
            except OSError:
                pass

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if not self._acquired:
            return
        self._acquired = False
        try:
            st = self.lock_dir.stat()
            if self._ino is not None and st.st_ino != self._ino:
                return
            meta = self.lock_dir / "owner.json"
            if not meta.is_file():
                return
            owner = json.loads(meta.read_text(encoding="utf-8"))
            if not isinstance(owner, dict) or owner.get("token") != self._token:
                return
            for child in self.lock_dir.iterdir():
                child.unlink(missing_ok=True)
            os.rmdir(self.lock_dir)
        except (OSError, ValueError):
            pass
        finally:
            self._ino = None


def normalize_uri_or_path(raw: str | None) -> Path | None:
    if not raw or not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text:
        return None
    if text.startswith("file://"):
        parsed = urllib.parse.urlparse(text)
        unquoted = urllib.parse.unquote(parsed.path or "")
        if re.match(r"^/[A-Za-z]:[/\\]", unquoted):
            unquoted = unquoted[1:]
        text = unquoted
    try:
        return Path(text).resolve()
    except OSError:
        return None


def discover_vault_for_path(target: Path | None, max_up: int = 12) -> Path | None:
    """Walk up from a file or directory path to its enclosing .epistemic/atlas.json root."""
    if target is None:
        return None
    try:
        resolved = target.resolve()
    except OSError:
        return None
    cur = resolved if resolved.is_dir() else resolved.parent
    for folder in [cur, *list(cur.parents)[:max_up]]:
        if (folder / ".epistemic" / "atlas.json").is_file():
            return folder
    return None


def _scan_child_vaults(parent_dir: Path, max_dirs: int = 64) -> list[Path]:
    """Discover child app vaults (depth 1..2) when user opens a multi-app parent directory."""
    found: list[Path] = []
    if not parent_dir.is_dir():
        return found
    scanned = 0
    try:
        lvl1 = sorted(p for p in parent_dir.iterdir() if p.is_dir() and p.name not in CHILD_SCAN_SKIP_DIRS)
    except OSError:
        return found
    for d1 in lvl1:
        if scanned >= max_dirs:
            break
        scanned += 1
        if (d1 / ".epistemic" / "atlas.json").is_file():
            found.append(d1.resolve())
            continue
        try:
            lvl2 = sorted(p for p in d1.iterdir() if p.is_dir() and p.name not in CHILD_SCAN_SKIP_DIRS)
        except OSError:
            continue
        for d2 in lvl2:
            if scanned >= max_dirs:
                break
            scanned += 1
            if (d2 / ".epistemic" / "atlas.json").is_file():
                found.append(d2.resolve())
    return found


def infer_brain_root(payload: dict[str, Any]) -> Path | None:
    """Resolve Antigravity's <appDataDir>/brain directory from payload or standard home locations."""
    art_dir = normalize_uri_or_path(payload.get("artifactDirectoryPath"))
    if art_dir is not None:
        # In Antigravity, artifactDirectoryPath is <appDataDir>/brain/<conversation-id>
        if art_dir.parent.name.lower() == "brain" and art_dir.parent.is_dir():
            return art_dir.parent
    cwd_path = normalize_uri_or_path(payload.get("cwd"))
    if cwd_path is not None:
        for anc in [cwd_path, *list(cwd_path.parents)[:6]]:
            if anc.name.lower() == "brain" and anc.is_dir():
                return anc
    env_brain = normalize_uri_or_path(os.environ.get("ANTIGRAVITY_BRAIN_ROOT"))
    if env_brain is not None and env_brain.is_dir():
        return env_brain
    home = Path.home()
    for product in ("antigravity", "antigravity-ide", "antigravity-cli"):
        cand = home / ".gemini" / product / "brain"
        if cand.is_dir():
            return cand
    return None


def _read_head_tail_text(path: Path, window_bytes: int = 65536) -> str:
    """Read bounded head + tail bytes of a file in O(1) without scanning large transcripts."""
    try:
        size = path.stat().st_size
        with path.open("rb") as fh:
            if size <= window_bytes * 2:
                return fh.read().decode("utf-8", errors="ignore")
            head = fh.read(window_bytes)
            fh.seek(max(0, size - window_bytes))
            tail = fh.read(window_bytes)
        return head.decode("utf-8", errors="ignore") + "\n" + tail.decode("utf-8", errors="ignore")
    except OSError:
        return ""


def _extract_vaults_from_text_blob(blob: str, plugin_root: Path | None = None) -> list[Path]:
    """Extract existing .epistemic/ workspace roots from paths mentioned in legacy chat artifacts/logs."""
    found: list[Path] = []
    seen_raw: set[str] = set()
    normalized_blob = blob.replace("\\\\", "/")
    for match in PATH_CANDIDATE_RE.finditer(normalized_blob):
        raw = match.group(0).rstrip(".,;:'\"`)>]")
        if raw in seen_raw:
            continue
        seen_raw.add(raw)
        cand = normalize_uri_or_path(raw)
        vault_ws = discover_vault_for_path(cand, max_up=8)
        if vault_ws is not None:
            if plugin_root is not None and vault_ws == plugin_root:
                continue
            if vault_ws not in found:
                found.append(vault_ws)
    return found


def resolve_referenced_conversations(
    payload: dict[str, Any],
    text: str | None,
) -> list[dict[str, Any]]:
    """O(1) lookup of any conversation UUIDs referenced in user input via <brain_root>/<uuid>/."""
    if not text:
        return []
    current_id = str(payload.get("conversationId") or "").strip().lower()
    uuids: list[str] = []
    for m in UUID_RE.finditer(text):
        uid = m.group(1).lower()
        if uid != current_id and uid not in uuids:
            uuids.append(uid)
    if not uuids:
        return []

    brain_root = infer_brain_root(payload)
    if brain_root is None:
        return []

    plugin_root = Path(__file__).resolve().parent.parent
    installed_plugin = (Path.home() / ".gemini" / "config" / "plugins" / "epistemic-harness").resolve()
    ignore_root = installed_plugin if installed_plugin.exists() else plugin_root

    results: list[dict[str, Any]] = []
    for uid in uuids[:6]:
        conv_dir = brain_root / uid
        if not conv_dir.is_dir():
            continue
        vault_roots: list[Path] = []
        # 1. Fast path: read recorded vault_roots from brain/<uuid>/scratch/epistemic_session_*.json
        scratch_dir = conv_dir / "scratch"
        if scratch_dir.is_dir():
            for sfile in sorted(scratch_dir.glob("epistemic_session_*.json")):
                try:
                    sdata = json.loads(sfile.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    continue
                for vr in sdata.get("vault_roots") or []:
                    vp = normalize_uri_or_path(str(vr))
                    if vp is not None and (vp / ".epistemic" / "atlas.json").is_file() and vp not in vault_roots:
                        vault_roots.append(vp)

        # Collect user-facing markdown artifacts in brain/<uuid>/*.md
        artifacts: list[str] = []
        artifact_blobs: list[str] = []
        try:
            for md in sorted(conv_dir.glob("*.md")):
                if md.is_file():
                    artifacts.append(md.name)
                    if not vault_roots:
                        artifact_blobs.append(_read_head_tail_text(md, 32768))
        except OSError:
            pass

        # 2. Fallback for legacy pre-v0.3.0 chats: bounded O(1) head+tail scan of artifacts & transcript.jsonl
        if not vault_roots:
            tpath = conv_dir / ".system_generated" / "logs" / "transcript.jsonl"
            if tpath.is_file():
                artifact_blobs.append(_read_head_tail_text(tpath, 65536))
            if artifact_blobs:
                for vp in _extract_vaults_from_text_blob("\n".join(artifact_blobs), plugin_root=ignore_root):
                    if vp not in vault_roots:
                        vault_roots.append(vp)

        results.append(
            {
                "conversation_id": uid,
                "brain_dir": conv_dir.as_posix(),
                "artifacts": artifacts,
                "vault_roots": [v.as_posix() for v in vault_roots],
            }
        )
    return results


def discover_all_vault_workspaces(
    payload: dict[str, Any],
    state: dict[str, Any] | None = None,
    target_path: Path | None = None,
) -> list[Path]:
    """Discover all active .epistemic/ vault workspaces for this turn/tool call without cross-app collisions."""
    found: list[Path] = []

    def _add(p: Path | None) -> None:
        if p is not None and (p / ".epistemic" / "atlas.json").is_file() and p not in found:
            found.append(p)

    # 1. Explicit target file/dir path (highest priority during tool execution across multiple apps)
    _add(discover_vault_for_path(target_path))

    # 2. Explicit cwd and all workspacePaths (walking up, plus depth 1..2 child scan for multi-app parent dirs)
    candidates: list[Path] = []
    cwd_path = normalize_uri_or_path(payload.get("cwd"))
    if cwd_path is not None:
        candidates.append(cwd_path)
    for uri in payload.get("workspacePaths") or []:
        wp = normalize_uri_or_path(uri)
        if wp is not None and wp not in candidates:
            candidates.append(wp)

    brain_root = infer_brain_root(payload)
    for start in candidates:
        up_hit = discover_vault_for_path(start)
        if up_hit is not None:
            _add(up_hit)
        elif start.is_dir():
            # Skip scanning child folders when cwd is the brain/<id>/scratch temp folder itself
            is_brain_scratch = False
            if brain_root is not None:
                try:
                    start.relative_to(brain_root)
                    is_brain_scratch = True
                except ValueError:
                    pass
            if not is_brain_scratch:
                for child_v in _scan_child_vaults(start):
                    _add(child_v)

    # 3. Any vaults linked via conversation UUIDs mentioned in lastUserInput
    last_input = str(payload.get("lastUserInput") or "").strip()
    if last_input:
        for ref in resolve_referenced_conversations(payload, last_input):
            for vr in ref.get("vault_roots") or []:
                _add(normalize_uri_or_path(vr))

    # 4. Vaults already bound earlier in this conversation (e.g. from Turn-1 chat UUID hop or vault_cli.py init)
    if isinstance(state, dict):
        for vr in state.get("vault_roots") or []:
            _add(normalize_uri_or_path(str(vr)))

    return found


def discover_vault_workspace(
    payload: dict[str, Any],
    state: dict[str, Any] | None = None,
    target_path: Path | None = None,
) -> Path | None:
    """Locate primary active .epistemic/ workspace (target_path-first when provided); never uses os.getcwd()."""
    matches = discover_all_vault_workspaces(payload, state=state, target_path=target_path)
    return matches[0] if matches else None


def conversation_sha12(conversation_id: str | None) -> str:
    if not conversation_id:
        return "default000000"
    return hashlib.sha256(conversation_id.encode("utf-8")).hexdigest()[:12]


def discover_active_project_roots(payload: dict[str, Any]) -> list[Path]:
    """Return real workspace/cwd project roots (excluding empty paths, brain/<uuid> dirs, and installed plugin)."""
    brain_root = infer_brain_root(payload)
    plugin_root = Path(__file__).resolve().parent.parent
    installed_plugin = (Path.home() / ".gemini" / "config" / "plugins" / "epistemic-harness").resolve()
    candidates: list[Path] = []
    for raw in list(payload.get("workspacePaths") or []):
        p = normalize_uri_or_path(raw)
        if p is not None:
            candidates.append(p)
    cwd_p = normalize_uri_or_path(payload.get("cwd"))
    if cwd_p is not None and not candidates:
        candidates.append(cwd_p)

    roots: list[Path] = []
    for cand in candidates:
        if not cand.is_dir():
            continue
        c_res = cand.resolve()
        if c_res in {plugin_root, installed_plugin}:
            continue
        if brain_root is not None:
            try:
                c_res.relative_to(brain_root.resolve())
                continue
            except ValueError:
                pass
        if c_res not in roots:
            roots.append(c_res)
    return roots


def resolve_session_file(
    payload: dict[str, Any],
    workspace_root: Path | None = None,
    allow_temp_fallback: bool = False,
) -> Path | None:
    """Resolve per-conversation session state file strictly from payload conversationId/artifactDirectoryPath."""
    conv_id = str(payload.get("conversationId") or "").strip()
    sha12 = conversation_sha12(conv_id)
    art_dir = normalize_uri_or_path(payload.get("artifactDirectoryPath"))
    if art_dir is not None:
        return art_dir / "scratch" / f"epistemic_session_{sha12}.json"
    if conv_id:
        brain_root = infer_brain_root(payload)
        if brain_root is not None and (brain_root / conv_id).is_dir():
            return (brain_root / conv_id) / "scratch" / f"epistemic_session_{sha12}.json"
    if workspace_root is not None:
        return workspace_root.resolve() / ".epistemic" / "runtime" / f"session_{sha12}.json"
    if allow_temp_fallback and conv_id:
        return Path(tempfile.gettempdir()) / "epistemic_harness_sessions" / f"session_{sha12}.json"
    return None


def default_turn_telemetry() -> dict[str, Any]:
    return {
        "raw_code_reads": 0,
        "shell_search_cmds": 0,
        "ide_mcp_calls": 0,
        "ide_mcp_errors": 0,
        "unresolved_ide_mcp_error": False,
        "dart_mcp_calls": 0,
        "changelist_calls": 0,
        "allocator_cli_calls": 0,
        "subagent_completed": 0,
        "non_vault_mutated_files": [],
    }


def default_session_state(conversation_id: str = "") -> dict[str, Any]:
    return {
        "conversation_id": conversation_id,
        "status": STATE_UNPROPOSED,
        "allowed_globs": ["*"],
        "backbrief_summary": "",
        "strict_scope": False,
        "ephemeral_fast": False,
        "presence_mode": PRESENCE_INTERACTIVE,
        "adaptive_expansions": {},
        "verifier_mutations": {},
        "suppression_markers": {},
        "vault_roots": [],
        "non_vault_project_roots": [],
        "booted_vaults": [],
        "vault_scopes": {},
        "touched_vaults": [],
        "referenced_chats_injected": [],
        "ide_probe_cache": {},
        "session_ide_warned": [],
        "pending_alerts": [],
        "sent_alert_codes": [],
        "subagent_dispatches": {},
        "turn_telemetry": default_turn_telemetry(),
        "last_seen_input": None,
        "last_initial_num_steps": None,
        "injected_handles": {},
        "pending_tlb_misses": [],
        "mutated_files": [],
        "epistemic_touched_in_turn": False,
        "turn_subagent_spawns": 0,
        "fault_count": 0,
        "read_do_injected": False,
        "updated_at": utc_now_iso(),
    }


def update_session_state(
    session_file: Path | None,
    conversation_id: str,
    mutator: Callable[[dict[str, Any]], None],
) -> dict[str, Any]:
    """Concurrency-safe read-modify-write for session state under a short VaultLock."""
    if session_file is None:
        state = default_session_state(conversation_id)
        mutator(state)
        return state
    session_file.parent.mkdir(parents=True, exist_ok=True)
    with VaultLock(session_file.parent / ".session_lock", timeout_sec=1.5, stale_sec=10.0):
        state = load_session_state(session_file, conversation_id)
        mutator(state)
        save_session_state(session_file, state)
        return state


def queue_session_alert(state: dict[str, Any], code: str, message: str) -> bool:
    """Queue a deduplicated mid-turn alert for PreInvocation(invocationNum > 0) injection."""
    sent = list(state.get("sent_alert_codes") or [])
    if code in sent:
        return False
    sent.append(code)
    state["sent_alert_codes"] = sent
    pending = list(state.get("pending_alerts") or [])
    if len(pending) < 6:
        pending.append({"code": code, "message": re.sub(r"\s+", " ", message).strip()[:320]})
    state["pending_alerts"] = pending
    return True


def load_session_state(session_file: Path | None, conversation_id: str = "") -> dict[str, Any]:
    base = default_session_state(conversation_id)
    if session_file is None or not session_file.is_file():
        return base
    try:
        loaded = json.loads(session_file.read_text(encoding="utf-8"))
        if isinstance(loaded, dict):
            base.update(loaded)
    except (OSError, ValueError):
        pass
    return base


def save_session_state(session_file: Path | None, state: dict[str, Any]) -> None:
    if session_file is None:
        return
    state["updated_at"] = utc_now_iso()
    atomic_write_text(session_file, json.dumps(state, indent=2, sort_keys=True) + "\n")


def register_vault_roots(state: dict[str, Any], workspaces: list[Path]) -> None:
    """Bind discovered .epistemic/ roots to this conversation's session state for cross-turn & UUID lookup."""
    roots = list(state.get("vault_roots") or [])
    for ws in workspaces:
        key = ws.resolve().as_posix()
        if key not in roots:
            roots.append(key)
    state["vault_roots"] = roots


def get_vault_scope(state: dict[str, Any], workspace_root: Path) -> dict[str, Any]:
    """Return isolated Backbrief scope state for a specific app vault (with single-vault legacy fallback)."""
    vkey = workspace_root.resolve().as_posix()
    vscopes = state.get("vault_scopes")
    if isinstance(vscopes, dict) and vkey in vscopes and isinstance(vscopes[vkey], dict):
        entry = vscopes[vkey]
        return {
            "status": str(entry.get("status") or STATE_UNPROPOSED),
            "allowed_globs": list(entry.get("allowed_globs") or ["*"]),
            "backbrief_summary": str(entry.get("backbrief_summary") or ""),
            "strict_scope": bool(entry.get("strict_scope", False)),
            "ephemeral_fast": bool(entry.get("ephemeral_fast", False)),
        }
    # Legacy fallback only when vault_scopes has not been populated for other vaults
    if not vscopes:
        return {
            "status": str(state.get("status") or STATE_UNPROPOSED),
            "allowed_globs": list(state.get("allowed_globs") or ["*"]),
            "backbrief_summary": str(state.get("backbrief_summary") or ""),
            "strict_scope": bool(state.get("strict_scope", False)),
            "ephemeral_fast": bool(state.get("ephemeral_fast", False)),
        }
    return {
        "status": STATE_UNPROPOSED,
        "allowed_globs": ["*"],
        "backbrief_summary": "",
        "strict_scope": False,
        "ephemeral_fast": False,
    }


def set_vault_scope(
    state: dict[str, Any],
    workspace_root: Path,
    status: str,
    allowed_globs: list[str],
    summary: str = "",
    strict_scope: bool | None = None,
    ephemeral_fast: bool | None = None,
) -> None:
    """Set Backbrief scope for one specific app vault while syncing top-level legacy fields."""
    vkey = workspace_root.resolve().as_posix()
    clean_globs = [p.strip() for p in (allowed_globs or ["*"]) if p.strip()] or ["*"]
    register_vault_roots(state, [workspace_root])
    vscopes = dict(state.get("vault_scopes") or {})
    prev_entry = vscopes.get(vkey) if isinstance(vscopes.get(vkey), dict) else {}
    prev_summary = str(prev_entry.get("backbrief_summary") or "")
    eff_strict = False if status == STATE_UNPROPOSED else (bool(prev_entry.get("strict_scope", False)) if strict_scope is None else bool(strict_scope))
    eff_fast = False if ephemeral_fast is None else bool(ephemeral_fast)
    vscopes[vkey] = {
        "status": status,
        "allowed_globs": clean_globs,
        "backbrief_summary": summary if summary else ("" if status == STATE_UNPROPOSED else prev_summary),
        "strict_scope": eff_strict,
        "ephemeral_fast": eff_fast,
    }
    state["vault_scopes"] = vscopes
    state["status"] = status
    state["allowed_globs"] = clean_globs
    state["strict_scope"] = eff_strict
    state["ephemeral_fast"] = eff_fast
    if summary or status == STATE_UNPROPOSED:
        state["backbrief_summary"] = summary


LOW_TIER_MODEL_RE = re.compile(r"(?:^|[^a-z0-9])(low|lite|flash|hydrogen|helium|mini|nano)(?:$|[^a-z0-9])", re.IGNORECASE)


def classify_model_tier(model_name: str | None, fault_count: int = 0) -> str:
    if fault_count > 0:
        return "GUIDED"
    lowered = (model_name or "auto").lower()
    if LOW_TIER_MODEL_RE.search(lowered):
        return "GUIDED"
    return "LEAN"


def redact_secrets(text: str) -> str:
    out = text
    for idx, pat in enumerate(SECRET_PATTERNS):
        if idx == 3:
            out = pat.sub(r"\1[REDACTED]", out)
        elif idx == 4:
            out = pat.sub(r"\1\2[REDACTED]", out)
        else:
            out = pat.sub("[REDACTED_SECRET]", out)
    return out


def sanitize_untrusted_summary(text: str, max_len: int = 240) -> str:
    norm = unicodedata.normalize("NFKC", text or "")
    norm = re.sub(r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]", "", norm)
    flat = re.sub(r"[\r\n\t]+", " ", norm).strip()
    flat = flat.replace("<", "&lt;").replace(">", "&gt;")
    flat = re.sub(r"(?i)(system\s*:|ignore\s+previous\s+instructions)", "[filtered]", flat)
    return flat[:max_len]


def _transition_single_scope(
    status: str,
    allowed_globs: list[str],
    backbrief_summary: str,
    is_reset: bool,
    is_fast: bool,
    is_affirmative: bool,
    is_negated: bool,
    strict_scope: bool = False,
    ephemeral_fast: bool = False,
) -> dict[str, Any]:
    globs = list(allowed_globs or ["*"])
    if is_reset and not is_fast:
        return {
            "status": STATE_UNPROPOSED,
            "allowed_globs": ["*"],
            "backbrief_summary": "",
            "strict_scope": False,
            "ephemeral_fast": False,
        }
    if is_fast:
        # Preserve already-approved Roadmap; otherwise grant 1-turn [fast]/[no-ack]/[auto] wildcard.
        if status == STATE_APPROVED and not ephemeral_fast and not is_reset:
            return {
                "status": STATE_APPROVED,
                "allowed_globs": globs,
                "backbrief_summary": backbrief_summary,
                "strict_scope": bool(strict_scope),
                "ephemeral_fast": False,
            }
        return {
            "status": STATE_APPROVED,
            "allowed_globs": ["*"],
            "backbrief_summary": backbrief_summary,
            "strict_scope": False,
            "ephemeral_fast": True,
        }
    if status == STATE_PROPOSED and is_affirmative and not is_negated:
        return {
            "status": STATE_APPROVED,
            "allowed_globs": globs,
            "backbrief_summary": backbrief_summary,
            "strict_scope": bool(strict_scope),
            "ephemeral_fast": False,
        }
    if status == STATE_APPROVED and not ephemeral_fast:
        return {
            "status": STATE_APPROVED,
            "allowed_globs": globs,
            "backbrief_summary": backbrief_summary,
            "strict_scope": bool(strict_scope),
            "ephemeral_fast": False,
        }
    return {
        "status": STATE_UNPROPOSED,
        "allowed_globs": ["*"],
        "backbrief_summary": "",
        "strict_scope": False,
        "ephemeral_fast": False,
    }


def evaluate_user_turn_transition(
    state: dict[str, Any],
    user_input: str | None,
    initial_num_steps: int | None = None,
    active_workspaces: list[Path] | None = None,
) -> tuple[dict[str, Any], bool]:
    """Update Backbrief state across all active app vaults for a new user turn."""
    text = (user_input or "").strip()
    if not text:
        return state, False
    prev_steps = state.get("last_initial_num_steps")
    same_text = text == state.get("last_seen_input")
    if same_text and (initial_num_steps is None or initial_num_steps == prev_steps):
        return state, False

    state["last_seen_input"] = text
    state["last_initial_num_steps"] = initial_num_steps
    state["mutated_files"] = []
    state["adaptive_expansions"] = {}
    state["verifier_mutations"] = {}
    state["suppression_markers"] = {}
    state["touched_vaults"] = []
    state["epistemic_touched_in_turn"] = False
    state["turn_subagent_spawns"] = 0
    state["pending_alerts"] = []
    state["sent_alert_codes"] = []
    state["ide_mcp_error_stop_fired"] = False
    state["turn_telemetry"] = default_turn_telemetry()

    presence = detect_presence_mode(text)
    if presence is not None:
        state["presence_mode"] = presence

    is_reset = bool(RESET_SCOPE_RE.search(text))
    is_fast = bool(FAST_PREFIX_RE.match(text))
    is_affirmative = bool(AFFIRMATIVE_LEAD_RE.search(text))
    is_negated = bool(NEGATION_OR_REDIRECT_RE.search(text))

    if active_workspaces:
        register_vault_roots(state, active_workspaces)

    vscopes = dict(state.get("vault_scopes") or {})
    if is_fast and active_workspaces:
        for ws in active_workspaces:
            vk = ws.resolve().as_posix()
            if vk not in vscopes:
                vscopes[vk] = {
                    "status": STATE_UNPROPOSED,
                    "allowed_globs": ["*"],
                    "backbrief_summary": "",
                    "strict_scope": False,
                    "ephemeral_fast": False,
                }

    new_vscopes: dict[str, Any] = {}
    for vk, entry in vscopes.items():
        if not isinstance(entry, dict):
            continue
        new_vscopes[vk] = _transition_single_scope(
            str(entry.get("status") or STATE_UNPROPOSED),
            list(entry.get("allowed_globs") or ["*"]),
            str(entry.get("backbrief_summary") or ""),
            is_reset=is_reset,
            is_fast=is_fast,
            is_affirmative=is_affirmative,
            is_negated=is_negated,
            strict_scope=bool(entry.get("strict_scope", False)),
            ephemeral_fast=bool(entry.get("ephemeral_fast", False)),
        )
    state["vault_scopes"] = new_vscopes

    top_next = _transition_single_scope(
        str(state.get("status") or STATE_UNPROPOSED),
        list(state.get("allowed_globs") or ["*"]),
        str(state.get("backbrief_summary") or ""),
        is_reset=is_reset,
        is_fast=is_fast,
        is_affirmative=is_affirmative,
        is_negated=is_negated,
        strict_scope=bool(state.get("strict_scope", False)),
        ephemeral_fast=bool(state.get("ephemeral_fast", False)),
    )
    state["status"] = top_next["status"]
    state["allowed_globs"] = top_next["allowed_globs"]
    state["backbrief_summary"] = top_next["backbrief_summary"]
    state["strict_scope"] = top_next["strict_scope"]
    state["ephemeral_fast"] = top_next["ephemeral_fast"]
    return state, True


def is_unrestricted_scope(allowed_globs: list[str]) -> bool:
    patterns = [p.strip() for p in (allowed_globs or ["*"]) if p.strip()]
    return not patterns or "*" in patterns or "**" in patterns


def is_path_in_approved_scope(target: Path, workspace_root: Path, allowed_globs: list[str]) -> bool:
    try:
        rel = target.resolve().relative_to(workspace_root.resolve()).as_posix()
    except ValueError:
        return False
    if is_unrestricted_scope(allowed_globs):
        return True
    return any(fnmatch.fnmatch(rel, pat.strip()) for pat in allowed_globs if pat.strip())


CLAUDE_TOOL_NAME_MAP = {
    "Write": "write_file",
    "Edit": "edit_file",
    "MultiEdit": "multi_replace_file_content",
    "NotebookEdit": "edit_file",
    "Bash": "run_command",
    "Agent": "invoke_subagent",
    "Task": "invoke_subagent",
}


def detect_harness_dialect(payload: dict[str, Any]) -> str:
    """Detect whether hook JSON came from Claude Code or Google Antigravity."""
    if not isinstance(payload, dict):
        return "antigravity"
    if any(k in payload for k in ("hook_event_name", "tool_name", "tool_input", "session_id", "stop_hook_active")):
        return "claude_code"
    return "antigravity"


def normalize_hook_payload(payload: dict[str, Any]) -> tuple[dict[str, Any], str]:
    """Normalize Claude Code or Antigravity hook stdin payloads into canonical internal fields."""
    dialect = detect_harness_dialect(payload)
    norm = dict(payload or {})
    if dialect != "claude_code":
        return norm, dialect

    if norm.get("session_id") and not norm.get("conversationId"):
        norm["conversationId"] = str(norm["session_id"])
    if "stop_hook_active" in norm and "continuationActive" not in norm:
        norm["continuationActive"] = bool(norm["stop_hook_active"])
    if "prompt" in norm and not norm.get("lastUserInput"):
        norm["lastUserInput"] = str(norm["prompt"])
        if "invocationNum" not in norm:
            norm["invocationNum"] = 0
    if "tool_name" in norm and "toolCall" not in norm:
        raw_name = str(norm.get("tool_name") or "").strip()
        raw_input = norm.get("tool_input") if isinstance(norm.get("tool_input"), dict) else {}
        mapped_args = dict(raw_input)
        if raw_name.startswith("mcp__"):
            mapped_name = "call_mcp_tool"
            parts = raw_name.split("__", 2)
            if len(parts) >= 2 and "ServerName" not in mapped_args:
                mapped_args["ServerName"] = parts[1]
            if "ToolName" not in mapped_args:
                mapped_args["ToolName"] = parts[2] if len(parts) == 3 else raw_name
        else:
            mapped_name = CLAUDE_TOOL_NAME_MAP.get(raw_name, raw_name)
        if mapped_name in {"write_file", "edit_file", "multi_replace_file_content"} and "Path" not in mapped_args:
            if "file_path" in raw_input:
                mapped_args["Path"] = raw_input["file_path"]
            elif "notebook_path" in raw_input:
                mapped_args["Path"] = raw_input["notebook_path"]
        elif mapped_name == "run_command" and "command" in raw_input and "CommandLine" not in mapped_args:
            mapped_args["CommandLine"] = raw_input["command"]
        elif mapped_name == "invoke_subagent":
            if "model" in raw_input and "Model" not in mapped_args:
                mapped_args["Model"] = raw_input["model"]
            if "prompt" in raw_input and "Prompt" not in mapped_args:
                mapped_args["Prompt"] = raw_input["prompt"]
            if "subagent_type" in raw_input and "TypeName" not in mapped_args:
                mapped_args["TypeName"] = raw_input["subagent_type"]
        norm["toolCall"] = {"id": str(norm.get("tool_use_id") or "claude"), "name": mapped_name, "args": mapped_args}
    return norm, dialect


def format_pre_invocation_response(dialect: str, out: dict[str, Any]) -> dict[str, Any]:
    if dialect != "claude_code":
        return out
    steps = out.get("injectSteps") or []
    texts = [str((s.get("systemMessage") or {}).get("systemMessage") or "") for s in steps if isinstance(s, dict)]
    joined = "\n\n".join(t for t in texts if t).strip()
    if not joined:
        return {}
    return {"hookSpecificOutput": {"hookEventName": "UserPromptSubmit", "additionalContext": joined}}


def format_session_start_response(dialect: str, out: dict[str, Any]) -> dict[str, Any]:
    if dialect != "claude_code":
        return out
    steps = out.get("injectSteps") or []
    texts = [str((s.get("systemMessage") or {}).get("systemMessage") or "") for s in steps if isinstance(s, dict)]
    joined = "\n\n".join(t for t in texts if t).strip()
    if not joined:
        return {}
    return {"hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": joined}}


def format_pre_tool_response(dialect: str, out: dict[str, Any]) -> dict[str, Any]:
    if dialect != "claude_code":
        return out
    dec = str(out.get("decision") or "allow").lower()
    mapped = "ask" if dec in {"force_ask", "ask"} else ("deny" if dec == "deny" else "allow")
    res: dict[str, Any] = {"hookEventName": "PreToolUse", "permissionDecision": mapped}
    if out.get("reason"):
        res["permissionDecisionReason"] = str(out["reason"])
    return {"hookSpecificOutput": res}


def format_stop_response(dialect: str, out: dict[str, Any]) -> dict[str, Any]:
    if dialect != "claude_code":
        return out
    if str(out.get("decision") or "stop").lower() == "continue":
        return {"decision": "block", "reason": str(out.get("reason") or "Epistemic Harness verification required.")}
    return {}
