"""Zero-LLM-token pre-release Cleanroom Ship auditor and cleanroom exporter.

Detects private/in-house leakage (.epistemic/, review notes, .git history leaks), workstation home/drive
paths (both backslash and forward-slash), conversation UUIDs, .env/keyfile credentials across ALL non-binary
UTF-8 files, unpinned GitHub Actions, lying-verifier/sorry stubs, invalid JSON/Python/PowerShell ASTs
(injection-safe env passing), and exports clean public staging trees separated from in-house vaults.
"""
from __future__ import annotations

import argparse
import ast
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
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
    ".pytest_cache",
    ".ruff_cache",
}
IN_HOUSE_LEAK_FILENAMES = {
    "goldfish_review_report.md",
    "learning_proposal.md",
    "architecture_spec.md",
    "concepts_brief.md",
    "audit_and_redesign_plan.md",
}
SENSITIVE_FILENAMES_RE = re.compile(
    r"^(?:\.env(?:\..+)?|\.npmrc|\.pypirc|\.netrc|id_rsa(?:\.pub)?|id_ed25519(?:\.pub)?|.*\.(?:pem|key|p12|pfx|keystore))$",
    re.IGNORECASE,
)

WORKSTATION_PATH_RE = re.compile(
    r"(?:(?:file:///+)?[A-Z]:(?:[/\\]+|%5c|%2f)Users(?:[/\\]+|%5c|%2f)[A-Za-z0-9_.\-]+|"
    r"/Users/[A-Za-z0-9_.\-]+/|/home/[A-Za-z0-9_.\-]+/)",
    re.IGNORECASE,
)
SECRET_RE = re.compile(
    r"(AIza[0-9A-Za-z_\-]{20,}|sk-[A-Za-z0-9_\-]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|"
    r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)"
)
UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.IGNORECASE)
UNPINNED_GH_ACTION_RE = re.compile(r"^\s*-?\s*uses:\s*([A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-/]+)@([^\s#]+)", re.MULTILINE)
FULL_SHA40_RE = re.compile(r"^[0-9a-f]{40}$", re.IGNORECASE)
LEAN_SORRY_RE = re.compile(r"(?m)^\s*(?:sorry|admit)\b|\bby\s+sorry\b")
FIXTURE_EXEMPT_MARKER = "cleanroom:allow-fixture"


def _is_binary_file(path: Path) -> bool:
    try:
        with path.open("rb") as fh:
            chunk = fh.read(8192)
        if chunk.startswith((b"\xff\xfe", b"\xfe\xff")):
            return False
        return b"\x00" in chunk
    except OSError:
        return True


def _read_text_for_scan(path: Path) -> str | None:
    if _is_binary_file(path):
        return None
    try:
        raw = path.read_bytes()
    except OSError:
        return None
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="ignore")
    return raw.decode("utf-8", errors="ignore")


def _is_link_or_junction(path: Path) -> bool:
    if path.is_symlink():
        return True
    is_junction = getattr(os.path, "isjunction", None)
    return bool(is_junction and is_junction(path))


def _find_escaping_symlinks(root: Path, ignore_epistemic: bool) -> list[str]:
    root_res = root.resolve()
    escaping: list[str] = []
    for path in sorted(root.rglob("*")):
        rel_parts = path.relative_to(root).parts
        if any(part in SKIP_DIRS for part in rel_parts):
            continue
        if ignore_epistemic and rel_parts and rel_parts[0] == ".epistemic":
            continue
        if _is_link_or_junction(path):
            try:
                path.resolve().relative_to(root_res)
            except (OSError, ValueError):
                escaping.append(path.relative_to(root).as_posix())
    return escaping


def _iter_repo_files(root: Path, ignore_epistemic: bool) -> list[Path]:
    root_res = root.resolve()
    found: list[Path] = []
    for path in sorted(root.rglob("*")):
        rel_parts = path.relative_to(root).parts
        if any(part in SKIP_DIRS for part in rel_parts):
            continue
        if ignore_epistemic and rel_parts and rel_parts[0] == ".epistemic":
            continue
        if _is_link_or_junction(path):
            continue
        if path.is_file():
            try:
                path.resolve().relative_to(root_res)
            except (OSError, ValueError):
                continue
            found.append(path)
    return found


def _check_powershell_ast(ps1_path: Path) -> str | None:
    pwsh = shutil.which("powershell") or shutil.which("pwsh")
    if not pwsh:
        return None
    script = (
        "$errs = $null; $toks = $null; "
        "[System.Management.Automation.Language.Parser]::ParseFile($env:CLN_PS1_TARGET, [ref]$toks, [ref]$errs) | Out-Null; "
        "if ($errs.Count -gt 0) { $errs | ForEach-Object { Write-Output $_.Message }; exit 1 }"
    )
    env = dict(os.environ)
    env["CLN_PS1_TARGET"] = str(ps1_path.resolve())
    proc = subprocess.run([pwsh, "-NoProfile", "-Command", script], capture_output=True, text=True, env=env, timeout=10, check=False)
    if proc.returncode != 0:
        return (proc.stdout.strip() or proc.stderr.strip() or "PowerShell AST parse failure")[:240]
    return None


def _check_git_history_leaks(root: Path, violations: list[dict[str, Any]]) -> None:
    if not (root / ".git").exists() or not shutil.which("git"):
        return
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "log", "--all", "--name-only", "--pretty=format:"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if proc.returncode != 0:
            return
    except OSError:
        return

    leaked_hist: set[str] = set()
    for line in proc.stdout.splitlines():
        rel = line.strip().replace("\\", "/")
        if not rel:
            continue
        base = Path(rel).name.lower()
        if rel.startswith(".epistemic/") or base in IN_HOUSE_LEAK_FILENAMES or SENSITIVE_FILENAMES_RE.match(base):
            leaked_hist.add(rel)
    for item in sorted(leaked_hist)[:10]:
        violations.append({
            "severity": "P0",
            "rule": "CLN-GIT-HISTORY-LEAK",
            "file": item,
            "message": f"Sensitive or in-house path '{item}' exists in Git commit history; rewrite/cleanroom-export before public push.",
        })


def _check_file_content(
    fp: Path,
    rel: str,
    profile: str,
    violations: list[dict[str, Any]],
) -> None:
    suffix = fp.suffix.lower()
    if profile == "public-release" and SENSITIVE_FILENAMES_RE.match(fp.name):
        violations.append({
            "severity": "P0",
            "rule": "CLN-SECRET-FILE",
            "file": rel,
            "message": f"Sensitive credential/environment filename '{fp.name}' must not be included in a public release.",
        })

    if suffix == ".py":
        try:
            ast.parse(fp.read_text(encoding="utf-8", errors="ignore"), filename=rel)
        except SyntaxError as exc:
            violations.append({"severity": "P0", "rule": "CLN-PY-AST", "file": rel, "message": f"Python SyntaxError line {exc.lineno}: {exc.msg}"})
    elif suffix == ".json":
        try:
            json.loads(fp.read_text(encoding="utf-8"))
        except Exception as exc:
            violations.append({"severity": "P0", "rule": "CLN-JSON", "file": rel, "message": f"Invalid JSON: {exc}"})
    elif suffix == ".ps1":
        ps_err = _check_powershell_ast(fp)
        if ps_err:
            violations.append({"severity": "P0", "rule": "CLN-PS1-AST", "file": rel, "message": ps_err})

    text = _read_text_for_scan(fp)
    if text is None:
        return
    if rel.startswith("tests/"):
        scan_text = "\n".join(line for line in text.splitlines() if FIXTURE_EXEMPT_MARKER not in line)
    else:
        scan_text = text

    if SECRET_RE.search(scan_text):
        violations.append({"severity": "P0", "rule": "CLN-SECRET", "file": rel, "message": "Potential credential/private key pattern detected."})

    if WORKSTATION_PATH_RE.search(scan_text):
        sev = "P0" if profile == "public-release" else "P1"
        violations.append({"severity": sev, "rule": "CLN-HOME-PATH", "file": rel, "message": "Machine-specific user home path detected."})

    if profile == "public-release" and UUID_RE.search(scan_text):
        uuids = [u for u in UUID_RE.findall(scan_text) if u.lower() != "00000000-0000-0000-0000-000000000000"]
        if uuids:
            violations.append({
                "severity": "P0",
                "rule": "CLN-CHAT-UUID",
                "file": rel,
                "message": f"Possible internal conversation/session UUID leaked ({uuids[0]}).",
            })

    if suffix == ".lean" and LEAN_SORRY_RE.search(text):
        violations.append({"severity": "P0", "rule": "CLN-LEAN-SORRY", "file": rel, "message": "Lean proof contains sorry/admit placeholder."})

    if rel.startswith(".github/workflows/") and suffix in {".yml", ".yaml"}:
        for m in UNPINNED_GH_ACTION_RE.finditer(text):
            action, ref = m.group(1), m.group(2)
            if not FULL_SHA40_RE.match(ref):
                violations.append({
                    "severity": "P1",
                    "rule": "CLN-UNPINNED-ACTION",
                    "file": rel,
                    "message": f"GitHub Action '{action}@{ref}' is not pinned to a 40-char commit SHA.",
                })


def audit_repository(
    root: Path,
    profile: str = "public-release",
    run_ruff: bool = False,
) -> dict[str, Any]:
    """Run 0-token cleanroom release checks across a repository."""
    ws = root.resolve()
    if profile not in {"public-release", "plugin-dev"}:
        raise ValueError(f"Unsupported profile: {profile}")

    violations: list[dict[str, Any]] = []
    ignore_ep = profile == "plugin-dev"

    if profile == "public-release" and (ws / ".epistemic").exists():
        violations.append({
            "severity": "P0",
            "rule": "CLN-EPISTEMIC-DIR",
            "file": ".epistemic",
            "message": "In-house .epistemic/ vault directory is present; run cleanroom_audit.py export to stage a clean release tree.",
        })

    if not (ws / "README.md").is_file():
        violations.append({"severity": "P1", "rule": "CLN-NO-README", "file": "README.md", "message": "Missing root README.md."})
    if profile == "public-release" and not (ws / "LICENSE").is_file():
        violations.append({"severity": "P1", "rule": "CLN-NO-LICENSE", "file": "LICENSE", "message": "Missing canonical LICENSE file."})
    elif profile == "public-release" and not (ws / "LICENSE").read_text(encoding="utf-8", errors="ignore").strip():
        violations.append({"severity": "P1", "rule": "CLN-EMPTY-LICENSE", "file": "LICENSE", "message": "LICENSE file is empty."})

    if profile == "public-release":
        _check_git_history_leaks(ws, violations)

    for esc_rel in _find_escaping_symlinks(ws, ignore_epistemic=ignore_ep):
        violations.append({
            "severity": "P0",
            "rule": "CLN-SYMLINK-ESCAPE",
            "file": esc_rel,
            "message": "Symlink resolves outside repository root.",
        })

    files = _iter_repo_files(ws, ignore_epistemic=ignore_ep)
    for fp in files:
        rel = fp.relative_to(ws).as_posix()
        if profile == "public-release" and fp.name.lower() in IN_HOUSE_LEAK_FILENAMES:
            violations.append({
                "severity": "P0",
                "rule": "CLN-INHOUSE-DOC",
                "file": rel,
                "message": f"In-house planning/review artifact '{fp.name}' leaked into public release tree.",
            })
        _check_file_content(fp, rel, profile, violations)

    ruff_ran = False
    if run_ruff:
        if not shutil.which("ruff"):
            violations.append({"severity": "P1", "rule": "CLN-RUFF-MISSING", "file": ".", "message": "--run-ruff requested but 'ruff' binary not found on PATH."})
        else:
            ruff_ran = True
            proc = subprocess.run(["ruff", "check", str(ws)], capture_output=True, text=True, timeout=20, check=False)
            if proc.returncode != 0:
                preview = (proc.stdout.strip() or proc.stderr.strip()).splitlines()[:5]
                violations.append({
                    "severity": "P1",
                    "rule": "CLN-RUFF",
                    "file": ".",
                    "message": "ruff check failed: " + " | ".join(preview),
                })

    p0_count = sum(1 for v in violations if v["severity"] == "P0")
    p1_count = sum(1 for v in violations if v["severity"] == "P1")
    return {
        "ok": p0_count == 0 and (profile != "public-release" or p1_count == 0),
        "profile": profile,
        "files_scanned": len(files),
        "ruff_ran": ruff_ran,
        "p0_count": p0_count,
        "p1_count": p1_count,
        "violations": violations,
    }


def export_cleanroom_stage(
    src_root: Path,
    dst_root: Path,
    handoff_out: Path | None = None,
    force: bool = False,
) -> dict[str, Any]:
    """Export a clean public release staging copy from an in-house repo without .epistemic/ or private docs."""
    src = src_root.resolve()
    dst = dst_root.resolve()
    if dst == src or src in dst.parents:
        raise ValueError("Destination cleanroom staging directory must be strictly outside source repository.")
    if dst in src.parents:
        raise ValueError("Destination cleanroom staging directory cannot be an ancestor of source repository.")
    if dst == Path.home().resolve() or len(dst.parts) <= 2:
        raise ValueError("Refusing to export into home directory or shallow filesystem root.")
    escaping = _find_escaping_symlinks(src, ignore_epistemic=True)
    if escaping:
        raise ValueError(f"Refusing to export repository containing escaping symlinks: {escaping[:5]}")
    if dst.exists():
        if any(dst.iterdir()) and not force:
            raise ValueError("Destination already exists and is non-empty; pass an empty/new directory or --force.")
        shutil.rmtree(dst)
    dst.mkdir(parents=True, exist_ok=True)

    copied = 0
    skipped: list[str] = []
    for fp in _iter_repo_files(src, ignore_epistemic=True):
        rel = fp.relative_to(src)
        if fp.name.lower() in IN_HOUSE_LEAK_FILENAMES or SENSITIVE_FILENAMES_RE.match(fp.name):
            skipped.append(rel.as_posix())
            continue
        out_f = dst / rel
        out_f.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(fp, out_f)
        copied += 1

    handoff_copied = ""
    src_handoff = src / ".epistemic" / "handoff_ship.json"
    if handoff_out is not None and src_handoff.is_file():
        hout = handoff_out.resolve()
        if dst in hout.parents or hout == dst:
            raise ValueError("handoff_out must live outside the cleanroom staging directory.")
        hout.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src_handoff, hout)
        handoff_copied = hout.as_posix()

    return {
        "src": src.as_posix(),
        "dst": dst.as_posix(),
        "files_copied": copied,
        "skipped_private": skipped,
        "handoff_exported_to": handoff_copied,
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Zero-token Cleanroom Public Ship auditor & exporter")
    sub = p.add_subparsers(dest="cmd")

    # Backward-compatible default audit flags on root parser as well as explicit `audit` / `export`
    p.add_argument("--root", default=".")
    p.add_argument("--profile", choices=("public-release", "plugin-dev"), default="public-release")
    p.add_argument("--run-ruff", action="store_true")
    p.add_argument("--json", action="store_true")

    s_exp = sub.add_parser("export")
    s_exp.add_argument("--src", required=True)
    s_exp.add_argument("--dst", required=True)
    s_exp.add_argument("--handoff-out", default="")
    s_exp.add_argument("--force", action="store_true")

    args = p.parse_args(argv)
    if args.cmd == "export":
        res = export_cleanroom_stage(
            Path(args.src),
            Path(args.dst),
            Path(args.handoff_out) if args.handoff_out else None,
            force=args.force,
        )
        print(json.dumps(res, indent=2))
        return 0

    report = audit_repository(Path(args.root), profile=args.profile, run_ruff=args.run_ruff)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        status = "CLEAN" if report["ok"] else "BLOCKED"
        print(
            f"{status} [{report['profile']}]: scanned {report['files_scanned']} files "
            f"(P0={report['p0_count']}, P1={report['p1_count']})."
        )
        for v in report["violations"][:20]:
            print(f"  [{v['severity']}] {v['rule']} {v['file']}: {v['message']}")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
