"""SessionStart lifecycle hook: injects single-vault L1 Atlas or multi-app vault directory + shift-handoff state."""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from session_state import (
    classify_model_tier,
    discover_all_vault_workspaces,
    format_session_start_response,
    load_jsonc_file,
    load_session_state,
    normalize_hook_payload,
    register_vault_roots,
    resolve_session_file,
    sanitize_untrusted_summary,
    save_session_state,
)

MAX_DIRECTORY_CHARS = 2500
READ_DO_CONTRACT = (
    "Read-Do Contract: (1) Speculative reads allowed first; register scoped Backbrief "
    "(propose-backbrief --paths \"globs\" or ask_question) before workspace writes (sticky per vault across turns inside approved globs). "
    "(2) Verify claims via primary sources; flag PRIOR vs EVIDENCE tension. "
    "(3) Log architectural dilemmas + rejected options to decisions/. "
    "(4) Orchestration Python/workflows must pass P10 static bounds."
)


def _build_l1_directory_block(entries: list[dict], negs: list[dict]) -> str:
    """Render a prefix-cached <= 2,500-char L1 Atlas table of contents for semantic synonym resolution."""
    header = "<l1_atlas_directory>"
    footer = "</l1_atlas_directory>"
    body_lines: list[str] = []
    for entry in entries:
        eid = sanitize_untrusted_summary(str(entry.get("id", "")), max_len=24)
        kind = sanitize_untrusted_summary(str(entry.get("kind", "source")), max_len=16)
        term = sanitize_untrusted_summary(str(entry.get("term", "")), max_len=90)
        raw_aliases = [sanitize_untrusted_summary(str(a), max_len=36) for a in (entry.get("aliases") or [])[:6]]
        alias_str = ", ".join(a for a in raw_aliases if a) or "-"
        body_lines.append(f"{eid} | {kind} | {term} | aliases: {alias_str}")
    for neg in negs:
        nid = sanitize_untrusted_summary(str(neg.get("id", "")), max_len=24)
        idea = sanitize_untrusted_summary(str(neg.get("rejected_idea", "")), max_len=85)
        rsn = sanitize_untrusted_summary(str(neg.get("reason", "")), max_len=95)
        body_lines.append(f"{nid} | negative | Avoid: {idea} ({rsn})")

    if not body_lines:
        return f"{header}\n(empty vault — add primary sources via vault_cli.py add-source)\n{footer}"

    kept: list[str] = []
    used = len(header) + len(footer) + 2
    reserve_suffix = 72
    total_items = len(body_lines)
    for idx, line in enumerate(body_lines):
        projected = used + len(line) + 1
        remaining = total_items - (idx + 1)
        budget = MAX_DIRECTORY_CHARS - (reserve_suffix if remaining > 0 else 0)
        if projected > budget:
            omitted = total_items - idx
            kept.append(f"... (+{omitted} more L1 items; query via vault_cli.py lookup)")
            break
        kept.append(line)
        used = projected

    block = f"{header}\n" + "\n".join(kept) + f"\n{footer}"
    return block[:MAX_DIRECTORY_CHARS]


def _extract_one_line_objective(vault_dir: Path) -> str:
    state_md = vault_dir / "active_state.md"
    if not state_md.is_file():
        return "No active objective recorded."
    txt = state_md.read_text(encoding="utf-8", errors="ignore")
    m = re.search(r"Current Objective\*\*:\s*(.+)", txt)
    if m:
        return sanitize_untrusted_summary(m.group(1).strip(), max_len=130)
    lines = [ln.strip() for ln in txt.splitlines() if ln.strip() and not ln.startswith("#")]
    return sanitize_untrusted_summary(lines[0], max_len=130) if lines else "Ready."


def build_single_vault_boot_summary(
    workspace: Path,
    cli_path: str,
    tier: str,
    include_contract: bool = True,
) -> tuple[str | None, str | None]:
    """Build (boot_text, parse_warning) for a single .epistemic/ vault."""
    vault = workspace / ".epistemic"
    atlas_path = vault / "atlas.json"
    try:
        atlas = load_jsonc_file(atlas_path)
    except Exception as exc:
        warn = f"**Epistemic Harness Warning**: Failed to parse `{atlas_path.as_posix()}` (`{exc}`). Fix JSONC syntax."
        return None, warn

    entries = [e for e in (atlas.get("entries") or []) if e.get("status") == "VALID"]
    negs = list(atlas.get("negative_results") or [])
    state_md = vault / "active_state.md"
    handoff = ""
    if state_md.is_file():
        lines = state_md.read_text(encoding="utf-8", errors="ignore").splitlines()[:20]
        handoff = "\n".join(lines).strip()

    msg_lines = [
        f"[EPISTEMIC_HARNESS_BOOT app={workspace.name} tier={tier} active_l1_entries={len(entries)}/{atlas.get('max_l1_entries', 64)}]",
        f"Vault root: {vault.as_posix()} | CLI: python \"{cli_path}\" --root \"{workspace.as_posix()}\"",
    ]
    if include_contract:
        msg_lines.append(READ_DO_CONTRACT)
    msg_lines.append(_build_l1_directory_block(entries, negs))
    if handoff:
        msg_lines.append(f"<shift_handoff_state>\n{handoff}\n</shift_handoff_state>")
    return "\n".join(msg_lines), None


def handle_session_start(payload: dict) -> dict:
    workspaces = discover_all_vault_workspaces(payload)
    if not workspaces:
        return {}

    cli_path = (SCRIPT_DIR / "vault_cli.py").resolve().as_posix()
    sfile = resolve_session_file(payload, workspaces[0])
    sstate = load_session_state(sfile, str(payload.get("conversationId") or ""))
    register_vault_roots(sstate, workspaces)
    tier = classify_model_tier(payload.get("modelName"), int(sstate.get("fault_count", 0)))

    if len(workspaces) == 1:
        ws = workspaces[0]
        boot_msg, warn = build_single_vault_boot_summary(ws, cli_path, tier, include_contract=True)
        if warn is not None:
            save_session_state(sfile, sstate)
            return {"injectSteps": [{"systemMessage": {"systemMessage": warn, "metadata": {"user_markdown": warn}}}]}
        booted = list(sstate.get("booted_vaults") or [])
        vkey = ws.resolve().as_posix()
        if vkey not in booted:
            booted.append(vkey)
        sstate["booted_vaults"] = booted
        sstate["read_do_injected"] = True
        save_session_state(sfile, sstate)
        return {"injectSteps": [{"systemMessage": {"systemMessage": boot_msg}}]}

    # Multi-app workspace (2+ independent app vaults discovered simultaneously):
    # Inject compact app directory now; PreInvocation lazily pages full L1 Atlas for whichever app(s) are targeted.
    sstate["read_do_injected"] = True
    save_session_state(sfile, sstate)
    dir_lines = ["<multi_vault_workspace_index>"]
    for ws in workspaces[:12]:
        vault = ws / ".epistemic"
        try:
            atlas = load_jsonc_file(vault / "atlas.json")
            valid_n = sum(1 for e in (atlas.get("entries") or []) if e.get("status") == "VALID")
            max_n = atlas.get("max_l1_entries", 64)
            cnt_str = f"{valid_n}/{max_n}"
        except Exception:
            cnt_str = "ERR"
        obj = _extract_one_line_objective(vault)
        dir_lines.append(f"{ws.name} | root={ws.as_posix()} | entries={cnt_str} | objective={obj}")
    if len(workspaces) > 12:
        dir_lines.append(f"... (+{len(workspaces) - 12} additional app vaults)")
    dir_lines.append("</multi_vault_workspace_index>")

    msg = "\n".join(
        [
            f"[EPISTEMIC_HARNESS_BOOT tier={tier} multi_app_vaults={len(workspaces)}]",
            f"CLI template: python \"{cli_path}\" <cmd> --root \"<app_root>\"",
            READ_DO_CONTRACT,
            "\n".join(dir_lines)[:MAX_DIRECTORY_CHARS],
        ]
    )
    return {"injectSteps": [{"systemMessage": {"systemMessage": msg}}]}


def main() -> int:
    try:
        raw = sys.stdin.read().strip()
        payload = json.loads(raw) if raw else {}
        norm, dialect = normalize_hook_payload(payload if isinstance(payload, dict) else {})
        out = handle_session_start(norm)
        print(json.dumps(format_session_start_response(dialect, out)))
    except Exception:
        print("{}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
