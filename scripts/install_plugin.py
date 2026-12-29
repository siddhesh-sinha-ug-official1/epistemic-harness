"""Deterministic global installer and verifier for the Epistemic Harness plugin."""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DEST = Path.home() / ".gemini" / "config" / "plugins" / "epistemic-harness"

BUNDLE_FILES = ("plugin.json", "hooks.json", "README.md", "AGENTS.md")
OPTIONAL_BUNDLE_FILES = ("LICENSE", "LICENSE-EXCEPTIONS.md", "NOTICE")
BUNDLE_DIRS = (
    "rules",
    "agents",
    "skills",
    "scripts",
    "vault_template",
    "orchestration",
    "eval",
    "docs",
    "portable_gem",
)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _verify_bundle_hashes(repo_root: Path, dest: Path) -> dict[str, Any]:
    checked = 0
    mismatches: list[str] = []
    for fname in BUNDLE_FILES:
        s_file = repo_root / fname
        d_file = dest / fname
        checked += 1
        if not d_file.is_file() or _sha256(s_file) != _sha256(d_file):
            mismatches.append(fname)
    for fname in OPTIONAL_BUNDLE_FILES:
        s_file = repo_root / fname
        if s_file.is_file():
            d_file = dest / fname
            checked += 1
            if not d_file.is_file() or _sha256(s_file) != _sha256(d_file):
                mismatches.append(fname)

    for dname in BUNDLE_DIRS:
        s_dir = repo_root / dname
        for s_path in sorted(s_dir.rglob("*")):
            if not s_path.is_file():
                continue
            if "__pycache__" in s_path.parts or s_path.suffix in {".pyc", ".pyo"} or s_path.name == ".DS_Store":
                continue
            rel = s_path.relative_to(repo_root)
            d_path = dest / rel
            checked += 1
            if not d_path.is_file() or _sha256(s_path) != _sha256(d_path):
                mismatches.append(rel.as_posix())

    if mismatches:
        raise RuntimeError(f"SHA-256 mismatch between repo and installed plugin on: {mismatches}")
    return {"files_verified": checked, "sha256_match": True}


def install_plugin(dest: Path = DEFAULT_DEST) -> dict:
    repo = REPO_ROOT.resolve()
    dest = dest.resolve()
    home = Path.home().resolve()
    if dest == repo or repo in dest.parents or dest in repo.parents:
        raise ValueError(f"Refusing to install into repository or ancestor/descendant path: {dest}")
    if dest == home or len(dest.parts) <= 2:
        raise ValueError(f"Refusing to install into home directory or shallow filesystem root: {dest}")
    dest.mkdir(parents=True, exist_ok=True)

    for fname in BUNDLE_FILES:
        src = REPO_ROOT / fname
        if not src.is_file():
            raise FileNotFoundError(f"Missing required plugin file: {src}")
        shutil.copy2(src, dest / fname)
    for fname in OPTIONAL_BUNDLE_FILES:
        src = REPO_ROOT / fname
        if src.is_file():
            shutil.copy2(src, dest / fname)

    for dname in BUNDLE_DIRS:
        src_dir = REPO_ROOT / dname
        if not src_dir.is_dir():
            raise FileNotFoundError(f"Missing required plugin directory: {src_dir}")
        dst_dir = dest / dname
        if dst_dir.exists():
            shutil.rmtree(dst_dir)
        shutil.copytree(
            src_dir,
            dst_dir,
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo", ".DS_Store"),
        )

    hash_report = _verify_bundle_hashes(REPO_ROOT, dest)

    # Verify installed manifests and smoke-test SessionStart hook from installed location
    pjson = json.loads((dest / "plugin.json").read_text(encoding="utf-8"))
    hjson = json.loads((dest / "hooks.json").read_text(encoding="utf-8"))
    proc = subprocess.run(
        [sys.executable, "-B", str(dest / "scripts" / "hook_session_start.py")],
        input=json.dumps({"workspacePaths": []}),
        text=True,
        capture_output=True,
        timeout=5,
        check=True,
    )
    if proc.stdout.strip() != "{}":
        raise RuntimeError(f"Unexpected empty-workspace SessionStart output: {proc.stdout}")

    return {
        "installed_to": dest.as_posix(),
        "dir": dest.name,
        "name": pjson["name"],
        "version": pjson.get("version"),
        "hook_events": sorted(hjson.keys()),
        **hash_report,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Install and SHA-256-verify the Epistemic Harness plugin.")
    parser.add_argument("--dest", default=str(DEFAULT_DEST), help="Target plugin installation directory.")
    parser.add_argument("--dry-run", action="store_true", help="Print planned installation details without writing files.")
    args = parser.parse_args(argv)
    dest = Path(args.dest).resolve()
    if args.dry_run:
        planned = list(BUNDLE_FILES) + [f for f in OPTIONAL_BUNDLE_FILES if (REPO_ROOT / f).is_file()] + list(BUNDLE_DIRS)
        print(json.dumps({"dry_run": True, "dest": dest.as_posix(), "items": planned}, indent=2))
        return 0
    report = install_plugin(dest=dest)
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
