"""Deterministic CLI and library API for Epistemic Vault operations (.epistemic/)."""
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

from session_state import (
    STATE_PROPOSED,
    VaultLock,
    atomic_write_text,
    load_jsonc_file,
    load_session_state,
    register_vault_roots,
    resolve_session_file,
    save_session_state,
    set_vault_scope,
    strip_jsonc,
    utc_now_iso,
)

TENSION_CHOICES = ("ALIGNED", "TEMPORAL_UPDATE", "SOURCE_CONFLICT", "PREMISE_CONFLICT")
SRC_ID_RE = re.compile(r"^SRC-\d{3,}$")
DEC_ID_RE = re.compile(r"^DEC-\d{3,}$")
STOPWORDS = {
    "the", "and", "for", "with", "that", "this", "from", "into", "when", "what",
    "where", "which", "have", "will", "your", "are", "not", "can", "use", "how",
}


def slugify(title: str, max_len: int = 42) -> str:
    slug = re.sub(r"[^a-z0-9]+", "_", title.lower()).strip("_")
    return (slug or "entry")[:max_len].rstrip("_")


def default_atlas_dict() -> dict[str, Any]:
    return {
        "schema_version": "1.2",
        "max_l1_entries": 64,
        "max_l1_bytes": 24000,
        "entries": [],
        "negative_results": [],
    }


def _bind_current_conversation_vault(root: Path, conversation_id: str = "", artifact_dir: str | None = None) -> None:
    """Record this vault root in the calling conversation's brain/<id>/scratch/ session state if running inside a chat."""
    import os
    if os.environ.get("EPISTEMIC_DISABLE_SESSION_BIND") == "1":
        return
    cid = (conversation_id or os.environ.get("ANTIGRAVITY_CONVERSATION_ID") or "").strip()
    if not cid and not artifact_dir:
        return
    payload = {"conversationId": cid, "artifactDirectoryPath": artifact_dir}
    sfile = resolve_session_file(payload, None)
    if sfile is None:
        return
    state = load_session_state(sfile, cid)
    register_vault_roots(state, [root.resolve()])
    save_session_state(sfile, state)


def init_vault(root: Path) -> dict[str, Any]:
    vault = root.resolve() / ".epistemic"
    for sub in ("raw", "raw/snapshots", "decisions", "prompts", "sub_atlases", "runtime"):
        (vault / sub).mkdir(parents=True, exist_ok=True)
    gitignore = vault / ".gitignore"
    if not gitignore.is_file():
        atomic_write_text(gitignore, "runtime/\nprompts/\n.vault.lock/\n")
    atlas_path = vault / "atlas.json"
    if not atlas_path.is_file():
        atomic_write_text(atlas_path, json.dumps(default_atlas_dict(), indent=2) + "\n")
    state_path = vault / "active_state.md"
    if not state_path.is_file():
        tpl = SCRIPT_DIR.parent / "vault_template" / "active_state.md"
        text = tpl.read_text(encoding="utf-8") if tpl.is_file() else "# Active Shift-Handoff State\n"
        atomic_write_text(state_path, text)
    return {"vault": vault.as_posix(), "atlas": atlas_path.as_posix()}


def _next_id(entries: list[dict[str, Any]], prefix: str, folder: Path | None = None) -> str:
    max_num = 0
    pat = re.compile(rf"^{re.escape(prefix)}-(\d+)$")
    for item in entries:
        m = pat.match(str(item.get("id", "")))
        if m:
            max_num = max(max_num, int(m.group(1)))
    if folder is not None and folder.is_dir():
        fpat = re.compile(rf"^{re.escape(prefix)}-(\d+)_")
        for f in folder.iterdir():
            m = fpat.match(f.name)
            if m:
                max_num = max(max_num, int(m.group(1)))
    return f"{prefix}-{max_num + 1:03d}"


def _alias_matches_query(alias: str, query_lower: str) -> bool:
    cand = alias.strip().lower()
    if not cand or cand in STOPWORDS:
        return False
    if len(cand) < 6:
        return re.search(rf"(?<![a-z0-9_]){re.escape(cand)}(?![a-z0-9_])", query_lower) is not None
    return cand in query_lower


def _score_entry(entry: dict[str, Any], query_lower: str, query_tokens: set[str]) -> int:
    score = 0
    eid = str(entry.get("id", "")).lower()
    term = str(entry.get("term", "")).lower()
    if eid and _alias_matches_query(eid, query_lower):
        score += 100
    if term and term in query_lower:
        score += 60
    for alias in entry.get("aliases") or []:
        if _alias_matches_query(str(alias), query_lower):
            score += 45 if " " in str(alias).strip() else 35
    term_tokens = {t for t in re.findall(r"[a-z0-9_]{3,}", term) if t not in STOPWORDS}
    overlap = len(query_tokens & term_tokens)
    score += overlap * 10
    return score


def lookup_atlas(
    root: Path,
    query: str,
    max_results: int = 8,
    include_sub_atlases: bool = True,
) -> dict[str, Any]:
    vault = root.resolve() / ".epistemic"
    atlas_path = vault / "atlas.json"
    atlas = load_jsonc_file(atlas_path)
    q_low = (query or "").lower()
    q_tokens = {t for t in re.findall(r"[a-z0-9_]{3,}", q_low) if t not in STOPWORDS}
    scored: list[tuple[int, dict[str, Any]]] = []
    sub_to_load: list[Path] = []
    for entry in atlas.get("entries") or []:
        if entry.get("status") != "VALID":
            continue
        if include_sub_atlases and entry.get("kind") == "sub_atlas":
            sub_to_load.append(root.resolve() / str(entry.get("path", "")))
        sc = _score_entry(entry, q_low, q_tokens)
        if sc > 0 and entry.get("kind") != "sub_atlas":
            scored.append((sc, entry))
    for sub_path in sub_to_load:
        if sub_path.is_file():
            sub_data = load_jsonc_file(sub_path)
            for sub_entry in sub_data.get("entries") or []:
                if sub_entry.get("status") == "VALID":
                    sc = _score_entry(sub_entry, q_low, q_tokens)
                    if sc > 0:
                        scored.append((sc, sub_entry))
    scored.sort(key=lambda pair: (-pair[0], str(pair[1].get("id", ""))))
    neg_hits: list[dict[str, Any]] = []
    for neg in atlas.get("negative_results") or []:
        idea = str(neg.get("rejected_idea", "")).lower()
        neg_tokens = {t for t in re.findall(r"[a-z0-9_]{4,}", idea) if t not in STOPWORDS}
        if len(q_tokens & neg_tokens) >= 2:
            neg_hits.append(neg)
    return {
        "matches": [item for _, item in scored[:max_results]],
        "negative_hits": neg_hits[:3],
    }


def _format_frontmatter(fields: dict[str, Any]) -> str:
    lines = ["---"]
    for key, val in fields.items():
        lines.append(f"{key}: {json.dumps(val, ensure_ascii=False)}")
    lines.append("---")
    return "\n".join(lines)


def _resolve_snapshot_text(root: Path, item: dict[str, Any]) -> str | None:
    inline_snap = item.get("snapshot")
    if isinstance(inline_snap, str) and inline_snap.strip():
        return inline_snap
    snap_file = item.get("snapshot_file")
    if isinstance(snap_file, str) and snap_file.strip():
        root_res = root.resolve()
        sf = Path(snap_file.strip())
        resolved = (sf if sf.is_absolute() else (root_res / sf)).resolve()
        try:
            resolved.relative_to(root_res)
        except ValueError as exc:
            raise ValueError(f"snapshot_file escapes workspace root: {snap_file}") from exc
        if not resolved.is_file():
            raise FileNotFoundError(f"snapshot_file not found: {snap_file}")
        return resolved.read_text(encoding="utf-8")
    return None


def _validate_and_stage_one_source(
    root: Path,
    vault: Path,
    entries: list[dict[str, Any]],
    item: dict[str, Any],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    tension = str(item.get("tension", "ALIGNED")).upper()
    if tension not in TENSION_CHOICES:
        raise ValueError(f"Invalid tension {tension}; expected one of {TENSION_CHOICES}")
    quote = str(item.get("quote", "")).strip()
    if len(quote) < 20:
        raise ValueError("Verbatim quote must be at least 20 characters")
    title = str(item["title"]).strip()
    uri = str(item["uri"]).strip()
    prior = str(item.get("prior") or "None recorded (blind cleanroom extraction).").strip()
    aliases = [str(a).strip() for a in (item.get("aliases") or []) if str(a).strip()]
    summary = str(item.get("summary") or title).strip()[:240]
    snap_text = _resolve_snapshot_text(root, item)

    req_id = str(item.get("id") or "auto").strip()
    src_id = _next_id(entries, "SRC", vault / "raw") if req_id.lower() == "auto" else req_id
    if not SRC_ID_RE.match(src_id):
        raise ValueError(f"Invalid source ID '{src_id}'; must match ^SRC-\\d{{3,}}$ or 'auto'")
    if any(e.get("id") == src_id for e in entries) or any((vault / "raw").glob(f"{src_id}_*.md")):
        raise FileExistsError(f"ALCOA+ Originality: {src_id} already exists; use --id auto and supersede")

    snap_rel: str | None = None
    if snap_text is not None:
        snap_rel = f".epistemic/raw/snapshots/{src_id}.txt"
        atomic_write_text(root.resolve() / snap_rel, snap_text)

    rel_path = f".epistemic/raw/{src_id}_{slugify(title)}.md"
    fm_dict: dict[str, Any] = {
        "id": src_id,
        "title": title,
        "status": "VALID",
        "superseded_by": None,
        "verified_at": utc_now_iso(),
        "source_uri": uri,
        "tension": tension,
        "aliases": aliases,
        "summary": summary,
    }
    if snap_rel is not None:
        fm_dict["snapshot_path"] = snap_rel
    fm = _format_frontmatter(fm_dict)
    body = (
        f"{fm}\n\n## Unverified Prior\n{prior}\n\n"
        f"## Verbatim Primary Evidence\n{quote}\n\n"
        f"## Tension Assessment\n`{tension}` — Verified against `{uri}`.\n"
    )
    atomic_write_text(root.resolve() / rel_path, body)
    updated_entries = [e for e in entries if e.get("id") != src_id]
    updated_entries.append({
        "id": src_id,
        "term": title,
        "aliases": aliases,
        "kind": "source",
        "status": "VALID",
        "superseded_by": None,
        "path": rel_path,
        "summary": summary,
    })
    rec: dict[str, Any] = {"id": src_id, "path": rel_path, "tension": tension}
    if snap_rel is not None:
        rec["snapshot_path"] = snap_rel
    return rec, updated_entries


def add_source(root: Path, payload: dict[str, Any] | list[dict[str, Any]]) -> dict[str, Any]:
    init_vault(root)
    vault = root.resolve() / ".epistemic"
    atlas_path = vault / "atlas.json"
    is_batch = isinstance(payload, list)
    items: list[dict[str, Any]]
    if is_batch:
        if not payload:
            raise ValueError("Source batch list cannot be empty")
        if not all(isinstance(x, dict) for x in payload):
            raise ValueError("Every item in source batch list must be a JSON object")
        items = list(payload)  # type: ignore[arg-type]
    elif isinstance(payload, dict):
        items = [payload]
    else:
        raise ValueError("Expected JSON object or JSON array for add_source")

    results: list[dict[str, Any]] = []
    with VaultLock(vault):
        atlas = load_jsonc_file(atlas_path)
        entries = list(atlas.get("entries") or [])
        for item in items:
            rec, entries = _validate_and_stage_one_source(root, vault, entries, item)
            results.append(rec)
        atlas["entries"] = entries
        atomic_write_text(atlas_path, json.dumps(atlas, indent=2) + "\n")

    if is_batch:
        return {"count": len(results), "ids": [r["id"] for r in results], "items": results}
    return results[0]


def add_decision(root: Path, payload: dict[str, Any]) -> dict[str, Any]:
    init_vault(root)
    vault = root.resolve() / ".epistemic"
    atlas_path = vault / "atlas.json"
    title = str(payload["title"]).strip()
    dilemma = str(payload["dilemma"]).strip()
    rejected_raw = payload.get("rejected") or []
    selected = str(payload["selected"]).strip()
    further = str(payload.get("further_checked") or "Checked listed alternatives.").strip()
    stopped = str(payload.get("stopped_reason") or "Invariants satisfied within runtime bounds.").strip()
    citations = [c.strip() for c in (payload.get("citations") or []) if str(c).strip()]
    aliases = [a.strip() for a in (payload.get("aliases") or []) if str(a).strip()]
    summary = str(payload.get("summary") or title).strip()[:240]
    with VaultLock(vault):
        atlas = load_jsonc_file(atlas_path)
        entries = list(atlas.get("entries") or [])
        negs = list(atlas.get("negative_results") or [])
        req_id = str(payload.get("id") or "auto").strip()
        dec_id = _next_id(entries, "DEC", vault / "decisions") if req_id.lower() == "auto" else req_id
        if not DEC_ID_RE.match(dec_id):
            raise ValueError(f"Invalid decision ID '{dec_id}'; must match ^DEC-\\d{{3,}}$ or 'auto'")
        if any(e.get("id") == dec_id for e in entries) or list((vault / "decisions").glob(f"{dec_id}_*.md")):
            raise FileExistsError(f"ALCOA+ Originality: decision card '{dec_id}' already exists; create a new DEC-NNN and supersede.")
        rel_path = f".epistemic/decisions/{dec_id}_{slugify(title)}.md"
        rej_lines: list[str] = []
        for item in rejected_raw:
            if isinstance(item, dict):
                opt, rsn = str(item.get("option", "")).strip(), str(item.get("reason", "")).strip()
            else:
                parts = str(item).split(":", 1)
                opt = parts[0].strip()
                rsn = parts[1].strip() if len(parts) > 1 else "Rejected due to trade-offs."
            if opt:
                rej_lines.append(f"- **{opt}**: {rsn}")
                neg_id = _next_id(negs, "NEG")
                negs.append({"id": neg_id, "rejected_idea": opt, "reason": rsn, "decision_ref": dec_id})
        cite_str = ", ".join(f"[[{c}]]" for c in citations) if citations else "None"
        fm = _format_frontmatter({
            "id": dec_id,
            "title": title,
            "status": "VALID",
            "superseded_by": None,
            "created_at": utc_now_iso(),
            "citations": citations,
            "aliases": aliases,
            "summary": summary,
        })
        body = (
            f"{fm}\n\n## Dilemma\n{dilemma}\n\n"
            f"## Options Rejected\n" + ("\n".join(rej_lines) or "- None recorded.") + "\n\n"
            f"## Option Selected\n{selected} (Citations: {cite_str})\n\n"
            f"## Exploration Boundary & Stopping Criteria\n"
            f"- **Further Options Checked**: {further}\n"
            f"- **Stopping Reason**: {stopped}\n"
        )
        atomic_write_text(root.resolve() / rel_path, body)
        entries = [e for e in entries if e.get("id") != dec_id]
        entries.append({
            "id": dec_id,
            "term": title,
            "aliases": aliases,
            "kind": "decision",
            "status": "VALID",
            "superseded_by": None,
            "path": rel_path,
            "summary": summary,
        })
        atlas["entries"] = entries
        atlas["negative_results"] = negs
        atomic_write_text(atlas_path, json.dumps(atlas, indent=2) + "\n")
    return {"id": dec_id, "path": rel_path}


def supersede_entry(root: Path, old_id: str, new_id: str) -> dict[str, Any]:
    vault = root.resolve() / ".epistemic"
    atlas_path = vault / "atlas.json"
    with VaultLock(vault):
        atlas = load_jsonc_file(atlas_path)
        entries = list(atlas.get("entries") or [])
        ids = {str(e.get("id")) for e in entries}
        if old_id not in ids or new_id not in ids:
            raise ValueError(f"Both {old_id} and {new_id} must exist in atlas.json")
        target_rel = None
        for entry in entries:
            if entry.get("id") == old_id:
                entry["status"] = "SUPERSEDED"
                entry["superseded_by"] = new_id
                target_rel = entry.get("path")
        if target_rel:
            md_path = root.resolve() / str(target_rel)
            if md_path.is_file():
                txt = md_path.read_text(encoding="utf-8")
                txt = re.sub(r'^status:\s*".*"$', 'status: "SUPERSEDED"', txt, count=1, flags=re.M)
                if re.search(r"^superseded_by:", txt, flags=re.M):
                    txt = re.sub(r"^superseded_by:.*$", f'superseded_by: "{new_id}"', txt, count=1, flags=re.M)
                else:
                    txt = txt.replace('status: "SUPERSEDED"', f'status: "SUPERSEDED"\nsuperseded_by: "{new_id}"', 1)
                atomic_write_text(md_path, txt)
        atomic_write_text(atlas_path, json.dumps(atlas, indent=2) + "\n")
    return {"superseded": old_id, "by": new_id}


def propose_backbrief(
    root: Path,
    conversation_id: str,
    summary: str,
    paths: list[str],
    artifact_dir: str | None = None,
    strict: bool = False,
    mode: str = "",
) -> dict[str, Any]:
    """Record a proposed per-vault Backbrief (NEVER sets APPROVED; only user turn or PostToolUse may approve)."""
    import os

    from session_state import PRESENCE_INTERACTIVE, PRESENCE_OVERNIGHT

    cid = (conversation_id or os.environ.get("ANTIGRAVITY_CONVERSATION_ID") or "").strip()
    payload = {"conversationId": cid, "artifactDirectoryPath": artifact_dir}
    resolved_root = root.resolve()
    sfile = resolve_session_file(payload, resolved_root)
    state = load_session_state(sfile, cid)
    globs = [p.strip() for p in paths if p.strip()] or ["*"]
    set_vault_scope(
        state,
        resolved_root,
        STATE_PROPOSED,
        globs,
        summary=summary.strip()[:500],
        strict_scope=bool(strict),
        ephemeral_fast=False,
    )
    ml = (mode or "").strip().lower()
    if ml in {"overnight", "autonomous"}:
        state["presence_mode"] = PRESENCE_OVERNIGHT
    elif ml == "interactive":
        state["presence_mode"] = PRESENCE_INTERACTIVE
    state["last_seen_input"] = None
    save_session_state(sfile, state)
    return {
        "status": STATE_PROPOSED,
        "vault": resolved_root.as_posix(),
        "allowed_globs": globs,
        "strict_scope": bool(strict),
        "presence_mode": str(state.get("presence_mode") or PRESENCE_INTERACTIVE),
        "session_file": sfile.as_posix() if sfile else "",
    }


def set_active_state(root: Path, objective: str, handles: list[str], blockers: str = "None") -> dict[str, Any]:
    init_vault(root)
    state_path = root.resolve() / ".epistemic" / "active_state.md"
    h_str = ", ".join(handles) if handles else "None"
    content = (
        f"# Active Shift-Handoff State\n\n"
        f"- **Updated At**: {utc_now_iso()}\n"
        f"- **Current Objective**: {objective.strip()}\n"
        f"- **Hot L1 Handles**: {h_str}\n"
        f"- **Open Blockers / Tensions**: {blockers.strip()}\n"
    )
    atomic_write_text(state_path, content)
    return {"active_state": state_path.as_posix()}


def compact_atlas(root: Path, domain: str, aliases: list[str], include_ids: list[str] | None = None) -> dict[str, Any]:
    """Move SUPERSEDED or explicitly listed cold entries into an L2 sub-atlas while keeping an L1 routing handle."""
    vault = root.resolve() / ".epistemic"
    atlas_path = vault / "atlas.json"
    slug = slugify(domain)
    sub_rel = f".epistemic/sub_atlases/{slug}.json"
    sub_path = root.resolve() / sub_rel
    target_set = set(include_ids or [])
    with VaultLock(vault):
        atlas = load_jsonc_file(atlas_path)
        entries = list(atlas.get("entries") or [])
        moved: list[dict[str, Any]] = []
        kept: list[dict[str, Any]] = []
        for entry in entries:
            eid = str(entry.get("id", ""))
            if entry.get("kind") != "sub_atlas" and (entry.get("status") == "SUPERSEDED" or eid in target_set):
                moved.append(entry)
            else:
                kept.append(entry)
        existing_sub = load_jsonc_file(sub_path) if sub_path.is_file() else {"domain": domain, "entries": []}
        sub_map = {str(e.get("id")): e for e in (existing_sub.get("entries") or [])}
        for item in moved:
            sub_map[str(item.get("id"))] = item
        existing_sub["entries"] = list(sub_map.values())
        atomic_write_text(sub_path, json.dumps(existing_sub, indent=2) + "\n")
        sub_id = _next_id(kept, "SUB")
        if not any(e.get("path") == sub_rel for e in kept):
            kept.append({
                "id": sub_id,
                "term": f"Sub-Atlas: {domain}",
                "aliases": [a.strip() for a in aliases if a.strip()] or [domain],
                "kind": "sub_atlas",
                "status": "VALID",
                "superseded_by": None,
                "path": sub_rel,
                "summary": f"L2 spillover sub-atlas for {domain} ({len(existing_sub['entries'])} entries).",
            })
        atlas["entries"] = kept
        atomic_write_text(atlas_path, json.dumps(atlas, indent=2) + "\n")
    return {"moved_count": len(moved), "sub_atlas": sub_rel}


def _read_stdin_json(allow_list: bool = False) -> Any:
    data = json.loads(strip_jsonc(sys.stdin.read()))
    if allow_list and isinstance(data, list):
        return data
    if not isinstance(data, dict):
        raise ValueError("Expected JSON object on stdin")
    return data


def _load_jsonc_object_or_list(path: Path) -> dict[str, Any] | list[dict[str, Any]]:
    data = json.loads(strip_jsonc(path.read_text(encoding="utf-8")))
    if not isinstance(data, (dict, list)):
        raise ValueError(f"Expected JSON object or array in {path}")
    return data


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Epistemic Vault deterministic CLI")
    sub = p.add_subparsers(dest="cmd", required=True)

    s_init = sub.add_parser("init")
    s_init.add_argument("--root", default=".")

    s_look = sub.add_parser("lookup")
    s_look.add_argument("--root", default=".")
    s_look.add_argument("--query", required=True)
    s_look.add_argument("--no-sub-atlases", action="store_true")

    s_src = sub.add_parser("add-source")
    s_src.add_argument("--root", default=".")
    s_src.add_argument("--from-stdin", action="store_true")
    s_src.add_argument("--json-file", default="")
    s_src.add_argument("--id", default="auto")
    s_src.add_argument("--title", default="")
    s_src.add_argument("--uri", default="")
    s_src.add_argument("--quote", default="")
    s_src.add_argument("--prior", default="")
    s_src.add_argument("--tension", default="ALIGNED")
    s_src.add_argument("--aliases", default="")
    s_src.add_argument("--summary", default="")
    s_src.add_argument("--snapshot", default="")
    s_src.add_argument("--snapshot-file", default="")

    s_dec = sub.add_parser("add-decision")
    s_dec.add_argument("--root", default=".")
    s_dec.add_argument("--from-stdin", action="store_true")
    s_dec.add_argument("--json-file", default="")
    s_dec.add_argument("--id", default="auto")
    s_dec.add_argument("--title", default="")
    s_dec.add_argument("--dilemma", default="")
    s_dec.add_argument("--rejected", action="append", default=[])
    s_dec.add_argument("--selected", default="")
    s_dec.add_argument("--further-checked", default="")
    s_dec.add_argument("--stopped-reason", default="")
    s_dec.add_argument("--citations", default="")
    s_dec.add_argument("--aliases", default="")
    s_dec.add_argument("--summary", default="")

    s_sup = sub.add_parser("supersede")
    s_sup.add_argument("--root", default=".")
    s_sup.add_argument("--old-id", required=True)
    s_sup.add_argument("--new-id", required=True)

    s_bb = sub.add_parser("propose-backbrief")
    s_bb.add_argument("--root", default=".")
    s_bb.add_argument("--conversation-id", default="")
    s_bb.add_argument("--artifact-dir", default="")
    s_bb.add_argument("--summary", required=True)
    s_bb.add_argument("--paths", default="*")
    s_bb.add_argument("--strict", action="store_true", help="Enforce hard strict glob fencing (opt-in)")
    s_bb.add_argument("--mode", choices=("", "interactive", "overnight", "autonomous"), default="")

    s_st = sub.add_parser("set-state")
    s_st.add_argument("--root", default=".")
    s_st.add_argument("--objective", required=True)
    s_st.add_argument("--handles", default="")
    s_st.add_argument("--blockers", default="None")

    s_cmp = sub.add_parser("compact")
    s_cmp.add_argument("--root", default=".")
    s_cmp.add_argument("--domain", required=True)
    s_cmp.add_argument("--aliases", default="")
    s_cmp.add_argument("--ids", default="")
    return p


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    root = Path(args.root)
    if args.cmd == "init":
        res = init_vault(root)
    elif args.cmd == "lookup":
        res = lookup_atlas(root, args.query, include_sub_atlases=not args.no_sub_atlases)
    elif args.cmd == "add-source":
        if args.json_file:
            src_payload = _load_jsonc_object_or_list(Path(args.json_file))
            if isinstance(src_payload, dict):
                if args.snapshot and "snapshot" not in src_payload:
                    src_payload["snapshot"] = args.snapshot
                if args.snapshot_file and "snapshot_file" not in src_payload:
                    src_payload["snapshot_file"] = args.snapshot_file
        elif args.from_stdin:
            src_payload = _read_stdin_json(allow_list=True)
        else:
            src_payload = {
                "id": args.id,
                "title": args.title,
                "uri": args.uri,
                "quote": args.quote,
                "prior": args.prior,
                "tension": args.tension,
                "aliases": [x for x in args.aliases.split(",") if x.strip()],
                "summary": args.summary,
                "snapshot": args.snapshot,
                "snapshot_file": args.snapshot_file,
            }
        res = add_source(root, src_payload)
    elif args.cmd == "add-decision":
        if args.json_file:
            payload = load_jsonc_file(Path(args.json_file))
        elif args.from_stdin:
            payload = _read_stdin_json()
        else:
            payload = {
                "id": args.id,
                "title": args.title,
                "dilemma": args.dilemma,
                "rejected": args.rejected,
                "selected": args.selected,
                "further_checked": args.further_checked,
                "stopped_reason": args.stopped_reason,
                "citations": [x for x in args.citations.split(",") if x.strip()],
                "aliases": [x for x in args.aliases.split(",") if x.strip()],
                "summary": args.summary,
            }
        res = add_decision(root, payload)
    elif args.cmd == "supersede":
        res = supersede_entry(root, args.old_id, args.new_id)
    elif args.cmd == "propose-backbrief":
        paths = [p for p in args.paths.split(",") if p.strip()]
        res = propose_backbrief(
            root,
            args.conversation_id,
            args.summary,
            paths,
            args.artifact_dir or None,
            strict=bool(args.strict),
            mode=str(args.mode or ""),
        )
    elif args.cmd == "set-state":
        handles = [h.strip() for h in args.handles.split(",") if h.strip()]
        res = set_active_state(root, args.objective, handles, args.blockers)
    elif args.cmd == "compact":
        aliases = [a.strip() for a in args.aliases.split(",") if a.strip()]
        ids = [i.strip() for i in args.ids.split(",") if i.strip()]
        res = compact_atlas(root, args.domain, aliases, ids)
    else:
        raise ValueError(f"Unhandled command {args.cmd}")
    _bind_current_conversation_vault(
        root,
        conversation_id=getattr(args, "conversation_id", ""),
        artifact_dir=getattr(args, "artifact_dir", "") or None,
    )
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
