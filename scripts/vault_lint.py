"""Deterministic Karpathy / ALCOA+ linter for .epistemic/ memory vaults."""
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

from session_state import load_jsonc_file, normalize_uri_or_path, strip_jsonc
from vault_cli import STOPWORDS

ID_RE = re.compile(r"^(SRC|DEC|PRM|SUB)-\d{3,}(\.\.\d{3,})?$")
WIKILINK_RE = re.compile(r"\[\[([A-Z]{3}-\d{3,})\]\]")
SRC_REQUIRED_HEADERS = ("## Unverified Prior", "## Verbatim Primary Evidence", "## Tension Assessment")
DEC_REQUIRED_HEADERS = (
    "## Dilemma",
    "## Options Rejected",
    "## Option Selected",
    "## Exploration Boundary & Stopping Criteria",
)


def _norm_ws(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def _extract_section(md_text: str, heading: str) -> str:
    idx = md_text.find(heading)
    if idx == -1:
        return ""
    rest = md_text[idx + len(heading):]
    nxt = re.search(r"^##\s+", rest, flags=re.M)
    body = rest[:nxt.start()] if nxt else rest
    return body.strip()


def _parse_frontmatter_fields(md_text: str) -> dict[str, Any]:
    m = re.match(r"^\s*---\r?\n(.*?)\r?\n---(?:\r?\n|$)", md_text, flags=re.S)
    if not m:
        return {}
    block = m.group(1)
    fields: dict[str, Any] = {}
    for key in ("title", "source_uri", "snapshot_path"):
        km = re.search(rf"^{key}:\s*(.+?)\s*$", block, flags=re.M)
        if km:
            raw_v = km.group(1).strip()
            if raw_v == "null":
                fields[key] = None
            elif raw_v.startswith('"') and raw_v.endswith('"'):
                try:
                    fields[key] = json.loads(raw_v)
                except Exception:
                    fields[key] = raw_v.strip('"')
            else:
                fields[key] = raw_v.strip("\"'")
    am = re.search(r"^aliases:\s*(\[.*?\])\s*$", block, flags=re.M | re.S)
    if am:
        try:
            parsed_al = json.loads(strip_jsonc(am.group(1)))
            if isinstance(parsed_al, list):
                fields["aliases"] = [str(x).strip() for x in parsed_al]
        except Exception:
            pass
    return fields


def _check_metadata_drift(eid: str, entry: dict[str, Any], md_text: str) -> list[dict[str, Any]]:
    issues: list[dict[str, Any]] = []
    if entry.get("status") != "VALID" or entry.get("kind") not in {"source", "decision"}:
        return issues
    fm = _parse_frontmatter_fields(md_text)
    card_title = str(fm.get("title") or "").strip()
    atlas_term = str(entry.get("term") or "").strip()
    if not card_title:
        issues.append({
            "id": eid,
            "rule": "VLT-METADATA-DRIFT",
            "message": "VALID card missing frontmatter 'title' required to match atlas.json 'term'",
        })
    elif card_title != atlas_term:
        issues.append({
            "id": eid,
            "rule": "VLT-METADATA-DRIFT",
            "message": f"atlas.json term '{atlas_term}' drifts from card frontmatter title '{card_title}'",
        })
    if "aliases" in fm:
        card_aliases = [str(x).strip() for x in (fm.get("aliases") or []) if str(x).strip()]
        atlas_aliases = [str(x).strip() for x in (entry.get("aliases") or []) if str(x).strip()]
        if card_aliases != atlas_aliases:
            issues.append({
                "id": eid,
                "rule": "VLT-METADATA-DRIFT",
                "message": f"atlas.json aliases {atlas_aliases} drift from card frontmatter aliases {card_aliases}",
            })
    return issues


def _lint_source_card(
    root: Path,
    eid: str,
    md_path: Path,
    verify_local_quotes: bool,
) -> list[dict[str, Any]]:
    issues: list[dict[str, Any]] = []
    text = md_path.read_text(encoding="utf-8")
    if not all(h in text for h in SRC_REQUIRED_HEADERS):
        missing = [h for h in SRC_REQUIRED_HEADERS if h not in text]
        issues.append({
            "id": eid,
            "rule": "VLT-SRC-HEADERS",
            "message": f"Source card missing required ALCOA+ verbatim sections: {', '.join(missing)}",
        })
        return issues

    quote = _extract_section(text, "## Verbatim Primary Evidence")
    if len(quote) < 20:
        issues.append({"id": eid, "rule": "VLT-SRC-QUOTE", "message": "Verbatim Primary Evidence < 20 chars"})
    fm = _parse_frontmatter_fields(text)
    uri = str(fm.get("source_uri") or "").strip() or None
    snap_decl = str(fm.get("snapshot_path") or "").strip()
    default_snap = root / ".epistemic" / "raw" / "snapshots" / f"{eid}.txt"
    snap_file: Path | None = None
    if snap_decl:
        cand_snap = (root / snap_decl).resolve()
        try:
            cand_snap.relative_to(root.resolve())
            snap_file = cand_snap
        except ValueError:
            issues.append({
                "id": eid,
                "rule": "VLT-PATH-ESCAPE",
                "message": f"Declared snapshot_path escapes workspace root: {snap_decl}",
            })
    elif default_snap.is_file():
        snap_file = default_snap

    if not uri:
        issues.append({"id": eid, "rule": "VLT-SRC-URI", "message": "Missing source_uri in frontmatter"})
    elif verify_local_quotes:
        is_local_uri = uri.startswith("file://") or bool(re.match(r"^[A-Za-z]:[/\\]", uri)) or not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", uri)
        if is_local_uri:
            outside_workspace = False
            if uri.startswith("file://"):
                local_file = normalize_uri_or_path(uri)
                if local_file is not None:
                    try:
                        local_file.relative_to(root.resolve())
                    except ValueError:
                        outside_workspace = True
                        local_file = None
            elif re.match(r"^[A-Za-z]:[/\\]", uri):
                local_file = Path(uri).resolve()
                try:
                    local_file.relative_to(root.resolve())
                except ValueError:
                    outside_workspace = True
                    local_file = None
            else:
                local_file = (root / uri).resolve()
                try:
                    local_file.relative_to(root.resolve())
                except ValueError:
                    issues.append({
                        "id": eid,
                        "rule": "VLT-PATH-ESCAPE",
                        "message": f"Relative source_uri escapes workspace root: {uri}",
                    })
                    return issues
            if outside_workspace or local_file is None or not local_file.is_file():
                if snap_file is not None and snap_file.is_file():
                    snap_norm = _norm_ws(snap_file.read_text(encoding="utf-8", errors="ignore"))
                    quote_norm = _norm_ws(quote).strip('"`')
                    if not quote_norm or quote_norm not in snap_norm:
                        issues.append({
                            "id": eid,
                            "rule": "VLT-SRC-VERBATIM-MISMATCH",
                            "message": f"Verbatim evidence span not found in fallback snapshot {snap_file.as_posix()}",
                        })
                else:
                    msg = (
                        f"External local source_uri requires an offline snapshot inside workspace: {uri}"
                        if outside_workspace
                        else f"Local source_uri not found on disk: {uri}"
                    )
                    issues.append({
                        "id": eid,
                        "rule": "VLT-SRC-MISSING-LOCAL-URI",
                        "message": msg,
                    })
            else:
                src_norm = _norm_ws(local_file.read_text(encoding="utf-8", errors="ignore"))
                quote_norm = _norm_ws(quote).strip('"`')
                if not quote_norm or quote_norm not in src_norm:
                    issues.append({
                        "id": eid,
                        "rule": "VLT-SRC-VERBATIM-MISMATCH",
                        "message": f"Verbatim evidence span not found in local source {local_file.as_posix()}",
                    })
        elif snap_file is not None:
            if not snap_file.is_file():
                issues.append({
                    "id": eid,
                    "rule": "VLT-SRC-MISSING-LOCAL-URI",
                    "message": f"Declared snapshot file not found on disk: {snap_decl}",
                })
            else:
                snap_norm = _norm_ws(snap_file.read_text(encoding="utf-8", errors="ignore"))
                quote_norm = _norm_ws(quote).strip('"`')
                if not quote_norm or quote_norm not in snap_norm:
                    issues.append({
                        "id": eid,
                        "rule": "VLT-SRC-VERBATIM-MISMATCH",
                        "message": f"Verbatim evidence span not found in snapshot {snap_file.as_posix()}",
                    })
    return issues


def _lint_decision_card(
    eid: str,
    status: str,
    md_path: Path,
    known_ids: set[str],
    superseded_ids: set[str],
) -> list[dict[str, Any]]:
    issues: list[dict[str, Any]] = []
    text = md_path.read_text(encoding="utf-8")
    for hdr in DEC_REQUIRED_HEADERS:
        if hdr not in text:
            issues.append({"id": eid, "rule": "VLT-DEC-HEADER", "message": f"Missing required heading '{hdr}'"})
    for target_id in WIKILINK_RE.findall(text):
        if target_id not in known_ids:
            issues.append({"id": eid, "rule": "VLT-BROKEN-LINK", "message": f"Broken [[{target_id}]] link"})
        elif status == "VALID" and target_id in superseded_ids:
            override_tag = f"[SUPERSEDED_OVERRIDE: {target_id}]"
            if override_tag not in text:
                issues.append({
                    "id": eid,
                    "rule": "VLT-STALE-CITATION",
                    "message": f"VALID decision cites SUPERSEDED [[{target_id}]] without {override_tag}",
                })
    return issues


def lint_vault(root: Path, verify_local_quotes: bool = False) -> dict[str, Any]:
    root = root.resolve()
    vault = root / ".epistemic"
    atlas_path = vault / "atlas.json"
    violations: list[dict[str, Any]] = []
    if not atlas_path.is_file():
        return {"ok": False, "violations": [{"id": "ATLAS", "rule": "VLT-MISSING", "message": "Missing .epistemic/atlas.json"}]}
    raw_bytes = atlas_path.stat().st_size
    try:
        atlas = load_jsonc_file(atlas_path)
    except Exception as exc:
        return {"ok": False, "violations": [{"id": "ATLAS", "rule": "VLT-JSONC", "message": f"JSONC parse error: {exc}"}]}

    max_bytes = int(atlas.get("max_l1_bytes", 24000))
    max_entries = int(atlas.get("max_l1_entries", 64))
    entries = atlas.get("entries") or []
    if raw_bytes > max_bytes:
        violations.append({"id": "ATLAS", "rule": "VLT-BYTE-CAP", "message": f"atlas.json is {raw_bytes}B > {max_bytes}B; run vault_cli.py compact"})
    if len(entries) > max_entries:
        violations.append({"id": "ATLAS", "rule": "VLT-ENTRY-CAP", "message": f"{len(entries)} entries > {max_entries}; run vault_cli.py compact"})

    known_ids: set[str] = set()
    superseded_ids: set[str] = set()
    active_aliases: dict[str, str] = {}
    sub_entries_all: list[dict[str, Any]] = []
    for sub_file in (vault / "sub_atlases").glob("*.json") if (vault / "sub_atlases").is_dir() else []:
        try:
            sub_data = load_jsonc_file(sub_file)
            for se in sub_data.get("entries") or []:
                if se.get("id"):
                    known_ids.add(str(se["id"]))
                    sub_entries_all.append(se)
                    if se.get("status") == "SUPERSEDED":
                        superseded_ids.add(str(se["id"]))
        except Exception as exc:
            violations.append({"id": sub_file.name, "rule": "VLT-SUB-JSONC", "message": str(exc)})

    for entry in entries:
        eid = str(entry.get("id", ""))
        if not ID_RE.match(eid):
            violations.append({"id": eid or "UNKNOWN", "rule": "VLT-ID-FORMAT", "message": f"Invalid ID '{eid}'"})
        if eid in known_ids:
            violations.append({"id": eid, "rule": "VLT-DUP-ID", "message": f"Duplicate entry ID '{eid}'"})
        known_ids.add(eid)
        if entry.get("status") == "SUPERSEDED":
            superseded_ids.add(eid)

    for entry in entries:
        eid = str(entry.get("id", ""))
        status = str(entry.get("status", ""))
        rel = str(entry.get("path", ""))
        target = (root / rel).resolve() if rel else None
        if target is not None:
            try:
                target.relative_to(root)
            except ValueError:
                violations.append({"id": eid, "rule": "VLT-PATH-ESCAPE", "message": f"Referenced path '{rel}' escapes workspace root"})
                continue
        if not rel or target is None or not target.is_file():
            violations.append({"id": eid, "rule": "VLT-MISSING-FILE", "message": f"Referenced path '{rel}' not found"})
            continue
        if status == "SUPERSEDED":
            sup_by = str(entry.get("superseded_by") or "")
            if not sup_by or sup_by not in known_ids:
                violations.append({"id": eid, "rule": "VLT-SUPERSEDED-REF", "message": f"Invalid superseded_by '{sup_by}'"})
        elif status == "VALID":
            for alias in entry.get("aliases") or []:
                al = str(alias).strip().lower()
                if len(al) < 2 or al in STOPWORDS:
                    violations.append({"id": eid, "rule": "VLT-WEAK-ALIAS", "message": f"Alias '{alias}' too short or stopword"})
                elif al in active_aliases and active_aliases[al] != eid:
                    violations.append({"id": eid, "rule": "VLT-DUP-ALIAS", "message": f"Alias '{alias}' collides with {active_aliases[al]}"})
                else:
                    active_aliases[al] = eid
        kind = entry.get("kind")
        if kind in {"source", "decision"}:
            violations.extend(_check_metadata_drift(eid, entry, target.read_text(encoding="utf-8")))
        if kind == "source":
            violations.extend(_lint_source_card(root, eid, target, verify_local_quotes))
        elif kind == "decision":
            violations.extend(_lint_decision_card(eid, status, target, known_ids, superseded_ids))

    # Also validate entries compacted into L2 sub_atlases (path containment, existence, metadata, decision links)
    for se in sub_entries_all:
        seid = str(se.get("id", ""))
        sstatus = str(se.get("status", ""))
        srel = str(se.get("path", ""))
        starget = (root / srel).resolve() if srel else None
        if starget is not None:
            try:
                starget.relative_to(root)
            except ValueError:
                violations.append({"id": seid, "rule": "VLT-PATH-ESCAPE", "message": f"Sub-atlas path '{srel}' escapes workspace root"})
                continue
        if not srel or starget is None or not starget.is_file():
            violations.append({"id": seid, "rule": "VLT-MISSING-FILE", "message": f"Sub-atlas path '{srel}' not found"})
            continue
        skind = se.get("kind")
        if skind in {"source", "decision"}:
            violations.extend(_check_metadata_drift(seid, se, starget.read_text(encoding="utf-8")))
        if skind == "decision":
            violations.extend(_lint_decision_card(seid, sstatus, starget, known_ids, superseded_ids))

    # Also enforce ALCOA+ headers and verbatim local quote verification on 100% of raw/SRC-*.md files on disk
    checked_raw_paths = {(root / str(e.get("path", ""))).resolve() for e in entries if e.get("kind") == "source" and e.get("path")}
    raw_dir = vault / "raw"
    if raw_dir.is_dir():
        for raw_md in sorted(raw_dir.glob("SRC-*.md")):
            if raw_md.resolve() not in checked_raw_paths:
                m_id = re.match(r"^(SRC-\d{3,})", raw_md.name)
                cid = m_id.group(1) if m_id else raw_md.stem
                violations.extend(_lint_source_card(root, cid, raw_md, verify_local_quotes))

    return {"ok": len(violations) == 0, "entry_count": len(entries), "bytes": raw_bytes, "violations": violations}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Lint .epistemic/ vault")
    p.add_argument("--root", default=".")
    p.add_argument("--verify-local-quotes", action="store_true")
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)
    report = lint_vault(Path(args.root), verify_local_quotes=args.verify_local_quotes)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        if report["ok"]:
            print(f"OK: vault clean ({report['entry_count']} L1 entries, {report['bytes']} bytes).")
        else:
            for v in report["violations"]:
                print(f"[{v['rule']}] {v['id']}: {v['message']}")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
