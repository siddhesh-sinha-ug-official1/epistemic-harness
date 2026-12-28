"""PreInvocation lifecycle hook: chat-UUID O(1) vault hop, per-vault Backbrief state, and delta L1 handle paging."""
from __future__ import annotations

import json
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from hook_session_start import build_single_vault_boot_summary
from session_state import (
    STATE_APPROVED,
    classify_model_tier,
    discover_all_vault_workspaces,
    evaluate_user_turn_transition,
    format_pre_invocation_response,
    get_vault_scope,
    load_session_state,
    normalize_hook_payload,
    normalize_uri_or_path,
    redact_secrets,
    resolve_referenced_conversations,
    resolve_session_file,
    sanitize_untrusted_summary,
    save_session_state,
    utc_now_iso,
)
from vault_cli import lookup_atlas


def _append_prompt_log(workspace: Path, conversation_id: str, user_input: str) -> None:
    try:
        log_dir = workspace / ".epistemic" / "prompts"
        log_dir.mkdir(parents=True, exist_ok=True)
        log_file = log_dir / "session_prompts.jsonl"
        rec = {
            "ts": utc_now_iso(),
            "conversation_id": conversation_id,
            "prompt": redact_secrets(user_input)[:4000],
        }
        with log_file.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    except OSError:
        pass


def _select_turn_workspaces(
    workspaces: list[Path],
    user_input: str,
    ref_chats: list[dict],
) -> list[Path]:
    """Select which app vault(s) are relevant to this user prompt when multiple apps are active."""
    if len(workspaces) <= 1:
        return workspaces
    ref_vset = {
        vp.as_posix()
        for rc in ref_chats
        for vr in (rc.get("vault_roots") or [])
        if (vp := normalize_uri_or_path(str(vr))) is not None
    }
    lowered = user_input.lower()
    selected: list[Path] = []
    for ws in workspaces:
        vkey = ws.resolve().as_posix()
        if vkey in ref_vset or ws.name.lower() in lowered or vkey.lower() in lowered:
            selected.append(ws)
    return selected if selected else workspaces[:3]


def handle_pre_invocation(payload: dict) -> dict:
    if int(payload.get("invocationNum", 0)) != 0:
        return {}

    conv_id = str(payload.get("conversationId") or "")
    user_input = str(payload.get("lastUserInput") or "").strip()
    pre_sfile = resolve_session_file(payload, None)
    pre_state = load_session_state(pre_sfile, conv_id)

    ref_chats = resolve_referenced_conversations(payload, user_input)
    workspaces = discover_all_vault_workspaces(payload, state=pre_state)

    if not workspaces and not ref_chats:
        return {}

    sfile = pre_sfile or (resolve_session_file(payload, workspaces[0]) if workspaces else None)
    state = pre_state if sfile == pre_sfile else load_session_state(sfile, conv_id)

    # Even if a referenced chat had artifacts only (no .epistemic/ repo), surface its O(1) brain/<uuid>/ pointer once
    if not workspaces and ref_chats:
        seen_refs = list(state.get("referenced_chats_injected") or [])
        ref_lines: list[str] = []
        for rc in ref_chats:
            uid = rc["conversation_id"]
            if uid not in seen_refs:
                seen_refs.append(uid)
                arts = ", ".join(rc.get("artifacts") or []) or "none"
                ref_lines.append(f"[REFERENCED_CHAT id={uid} brain_dir={rc['brain_dir']} artifacts={arts}]")
        state["referenced_chats_injected"] = seen_refs
        save_session_state(sfile, state)
        if not ref_lines:
            return {}
        return {"injectSteps": [{"systemMessage": {"systemMessage": "\n".join(ref_lines)}}], "terminationBehavior": ""}

    init_steps = payload.get("initialNumSteps")
    step_int = int(init_steps) if isinstance(init_steps, int) else None
    state, is_new_turn = evaluate_user_turn_transition(
        state,
        user_input,
        initial_num_steps=step_int,
        active_workspaces=workspaces,
    )
    if not is_new_turn:
        return {}

    turn_workspaces = _select_turn_workspaces(workspaces, user_input, ref_chats)
    for ws in turn_workspaces[:3]:
        _append_prompt_log(ws, conv_id, user_input)

    tier = classify_model_tier(payload.get("modelName"), int(state.get("fault_count", 0)))
    cli_path = (SCRIPT_DIR / "vault_cli.py").resolve().as_posix()
    multi = len(workspaces) > 1

    parts: list[str] = []

    # 1. Surface any newly referenced conversation UUID -> O(1) brain_dir + artifacts + linked vaults
    seen_refs = list(state.get("referenced_chats_injected") or [])
    for rc in ref_chats:
        uid = rc["conversation_id"]
        if uid not in seen_refs:
            seen_refs.append(uid)
            arts = ", ".join(rc.get("artifacts") or []) or "none"
            vlist = ", ".join(rc.get("vault_roots") or []) or "none"
            parts.append(f"[REFERENCED_CHAT id={uid} brain_dir={rc['brain_dir']} artifacts={arts} vaults={vlist}]")
    state["referenced_chats_injected"] = seen_refs

    # 2. Lazy-boot <l1_atlas_directory> + <shift_handoff_state> for any active app vault not yet booted in this chat
    booted = list(state.get("booted_vaults") or [])
    newly_booted_any = False
    for ws in turn_workspaces[:2]:
        vkey = ws.resolve().as_posix()
        if vkey not in booted:
            boot_msg, warn = build_single_vault_boot_summary(
                ws,
                cli_path,
                tier,
                include_contract=not bool(state.get("read_do_injected")),
            )
            if warn is not None:
                save_session_state(sfile, state)
                return {
                    "injectSteps": [{"systemMessage": {"systemMessage": warn, "metadata": {"user_markdown": warn}}}],
                    "terminationBehavior": "",
                }
            if boot_msg:
                parts.append(boot_msg)
                booted.append(vkey)
                state["read_do_injected"] = True
                newly_booted_any = True
    state["booted_vaults"] = booted

    # 3. Delta L1 handle & negative-result lookup across turn workspaces (namespaced per vault)
    injected = dict(state.get("injected_handles") or {})
    delta_lines: list[str] = []
    for ws in turn_workspaces[:3]:
        vkey = ws.resolve().as_posix()
        vtag = f' vault="{ws.name}"' if multi else ""
        try:
            res = lookup_atlas(ws, user_input, max_results=6, include_sub_atlases=True)
        except Exception as exc:
            save_session_state(sfile, state)
            warn = f"**Epistemic Harness Warning**: `atlas.json` parse error in `{ws.name}` (`{exc}`)."
            return {
                "injectSteps": [{"systemMessage": {"systemMessage": warn, "metadata": {"user_markdown": warn}}}],
                "terminationBehavior": "",
            }

        for item in res.get("matches") or []:
            eid = str(item.get("id", ""))
            hkey = f"{vkey}::{eid}" if multi else eid
            sig = f"{item.get('status')}:{item.get('path')}:{item.get('summary')}"
            if injected.get(hkey) != sig:
                injected[hkey] = sig
                safe_sum = sanitize_untrusted_summary(str(item.get("summary", "")))
                safe_term = sanitize_untrusted_summary(str(item.get("term", "")), max_len=90)
                delta_lines.append(
                    f'<untrusted_vault_entry id="{eid}"{vtag} path="{item.get("path")}">'
                    f"{safe_term}: {safe_sum}</untrusted_vault_entry>"
                )

        for neg in res.get("negative_hits") or []:
            nid = str(neg.get("id", ""))
            nkey = f"{vkey}::{nid}" if multi else nid
            if injected.get(nkey) != "NEG":
                injected[nkey] = "NEG"
                idea = sanitize_untrusted_summary(str(neg.get("rejected_idea", "")), max_len=110)
                rsn = sanitize_untrusted_summary(str(neg.get("reason", "")), max_len=140)
                delta_lines.append(
                    f'<untrusted_negative_result id="{nid}"{vtag}>Avoid {idea} ({rsn})</untrusted_negative_result>'
                )

    state["injected_handles"] = injected
    primary_ws = turn_workspaces[0]
    pscope = get_vault_scope(state, primary_ws)

    if (not state.get("read_do_injected") or tier == "GUIDED") and not newly_booted_any:
        state["read_do_injected"] = True
        if pscope["status"] == STATE_APPROVED:
            parts.append(
                f"[EPISTEMIC_TURN app={primary_ws.name} status=APPROVED scope={pscope['allowed_globs']} tier={tier}] "
                f"Mutations inside approved scope are unlocked; propose a new Backbrief only if expanding scope or switching apps."
            )
        else:
            parts.append(
                f"[EPISTEMIC_TURN app={primary_ws.name} status={pscope['status']} tier={tier}] "
                f"Before mutating files outside .epistemic/, run read-only checks, register Backbrief via "
                f"`python \"{cli_path}\" propose-backbrief --root \"{primary_ws.as_posix()}\" --conversation-id \"{conv_id}\" --summary \"...\" --paths \"glob\"` "
                f"(or ask_question), and wait for user approval."
            )
    elif pscope["status"] != STATE_APPROVED and delta_lines and not newly_booted_any:
        parts.append(f"[EPISTEMIC_TURN app={primary_ws.name} status={pscope['status']}]")

    if delta_lines:
        parts.extend(delta_lines[:8])

    save_session_state(sfile, state)
    if not parts:
        return {}

    max_budget = 3400 if newly_booted_any else 1600
    kept_parts: list[str] = []
    used = 0
    for line in parts:
        if kept_parts and used + len(line) + 1 > max_budget:
            break
        kept_parts.append(line)
        used += len(line) + 1
    msg = "\n".join(kept_parts)
    return {
        "injectSteps": [{"systemMessage": {"systemMessage": msg}}],
        "terminationBehavior": "",
    }


def main() -> int:
    try:
        raw = sys.stdin.read().strip()
        payload = json.loads(raw) if raw else {}
        norm, dialect = normalize_hook_payload(payload if isinstance(payload, dict) else {})
        out = handle_pre_invocation(norm)
        print(json.dumps(format_pre_invocation_response(dialect, out)))
    except Exception:
        print("{}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
