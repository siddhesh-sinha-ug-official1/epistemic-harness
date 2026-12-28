"""Generalized N-model adaptive capability allocator, Pareto canary calibrator, and escalation controller.

Implements:
- Policy-driven model governance (hard ban on inherit/omitted models, customizable denied_model_patterns,
  mandatory explicit justification, official external egm-* compatibility, and monoculture self-audit denial).
- Capability-aware multi-dimensional Pareto frontier computation over an arbitrary configured pool of
  (family, effort) models (zero hardcoded tier counts or surface metaphors).
- UCB-guided canary probe-before-scale calibration with revocable multi-trial/canary locking.
- Unified Cascade-Routing (arXiv:2410.10347) + AutoMix utility optimization (R = P - lambda * C) with
  clean-slate rollback baseline reset (fixing partial-score deadlock), SuperScout verified Failure Packets,
  strictly-increasing-cost diminishing-returns stopping, 2-strike brake, and VaultLock atomic store updates.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import sys
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from session_state import VaultLock, atomic_write_text, load_jsonc_file, utc_now_iso

REPO_ROOT = SCRIPT_DIR.parent
DEFAULT_POLICY_PATH = REPO_ROOT / "eval" / "model_policy.json"
DEFAULT_STORE_PATH = REPO_ROOT / "eval" / "calibration_store.json"

INDEPENDENT_AUDIT_CUE_RE = re.compile(
    r"\b(independent\s+(?:hostile\s+)?(?:cross[- ]?)?audit|cold\s+review|blind\s+audit|hostile\s+review)\b",
    re.IGNORECASE,
)


def resolve_policy_path(root: Path | None = None) -> Path:
    if root is not None:
        ws_override = root.resolve() / ".epistemic" / "model_policy.json"
        if ws_override.is_file():
            return ws_override
        repo_pol = root.resolve() / "eval" / "model_policy.json"
        if repo_pol.is_file():
            return repo_pol
    return DEFAULT_POLICY_PATH


def resolve_store_path(root: Path | None = None) -> Path:
    if root is not None:
        ws_store = root.resolve() / ".epistemic" / "runtime" / "calibration_store.json"
        if ws_store.parent.is_dir():
            return ws_store
        repo_store = root.resolve() / "eval" / "calibration_store.json"
        if repo_store.is_file():
            return repo_store
    return DEFAULT_STORE_PATH


def detect_active_profile(policy: dict[str, Any], profile_name: str | None = None) -> str:
    profiles = policy.get("profiles") or {}
    if profile_name and profile_name in profiles:
        return profile_name
    env_override = os.environ.get("EPISTEMIC_MODEL_PROFILE", "").strip()
    if env_override and env_override in profiles:
        return env_override
    if os.environ.get("CLAUDE_PLUGIN_ROOT") and "claude_code" in profiles:
        return "claude_code"
    if (os.environ.get("CODEX_HOME") or os.environ.get("OPENAI_CODEX")) and "codex_cli" in profiles:
        return "codex_cli"
    return str(policy.get("active_profile") or next(iter(profiles.keys()), "antigravity_gen4"))


def load_policy(root: Path | None = None, policy_path: Path | None = None) -> dict[str, Any]:
    path = policy_path or resolve_policy_path(root)
    if not path.is_file():
        return {
            "schema_version": "1.1",
            "active_profile": "antigravity_gen4",
            "enforcement": {
                "deny_inherit": True,
                "require_explicit_model": True,
                "require_justification": True,
                "allow_external_egm_without_reason_tag": True,
                "justification_patterns": [r"\[MODEL_REASON\s*:", r"\bMODEL_REASON\s*:", r"\bWHY\s*:"],
                "block_self_independent_audit": True,
                "max_concurrent_subagents": 6,
                "max_coordinator_depth": 1,
                "denied_model_patterns": [r"^inherit$", r"^flash$", r"^flash_lite$", r"^pro$", r"flash", r"gemini[-\s_]*3"],
            },
            "task_criticality_lambda": {},
            "read_only_mcp_tools": [],
            "profiles": {},
        }
    return load_jsonc_file(path)


def load_store(store_path: Path | None = None, root: Path | None = None) -> dict[str, Any]:
    path = store_path or resolve_store_path(root)
    if not path.is_file():
        return {"schema_version": "1.0", "updated_at": utc_now_iso(), "task_classes": {}}
    data = load_jsonc_file(path)
    data.setdefault("task_classes", {})
    return data


def resolve_task_lambda(task_class: str, policy: dict[str, Any], override: float | None = None) -> float:
    if override is not None:
        if override < 0:
            raise ValueError(f"lambda_cost must be >= 0, got {override}")
        return float(override)
    lmap = policy.get("task_criticality_lambda") or {}
    return float(lmap.get(task_class, 0.04))


def is_model_denied(model_name: str, policy: dict[str, Any]) -> tuple[bool, str]:
    enf = policy.get("enforcement") or {}
    raw = (model_name or "").strip()
    if not raw:
        if enf.get("require_explicit_model", True):
            return True, "Model was omitted (implicit inherit is prohibited by policy)."
        return False, ""
    if raw.lower() == "inherit" and enf.get("deny_inherit", True):
        return True, "Model='inherit' is explicitly banned by policy; choose the cheapest proven eligible model."
    for pat in enf.get("denied_model_patterns") or []:
        try:
            if re.search(pat, raw, re.IGNORECASE):
                return True, f"Model '{raw}' matches denied policy pattern '{pat}'."
        except re.error:
            continue
    return False, ""


def validate_subagent_call(
    model_name: str,
    subagent_type: str,
    prompt_text: str,
    parent_model: str = "",
    policy: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Validate a subagent invocation against policy-driven model bans, justification, and audit rules."""
    pol = policy or load_policy()
    enf = pol.get("enforcement") or {}

    denied, reason = is_model_denied(model_name, pol)
    if denied:
        return {"ok": False, "code": "POL-MODEL-DENIED", "reason": reason}

    stype_l = (subagent_type or "").strip().lower()
    is_external_egm = stype_l.startswith("egm-") and bool(enf.get("allow_external_egm_without_reason_tag", True))

    if enf.get("require_justification", True) and not is_external_egm:
        pats = enf.get("justification_patterns") or [r"\[MODEL_REASON\s*:", r"\bMODEL_REASON\s*:", r"\bWHY\s*:"]
        has_reason = any(re.search(p, prompt_text or "", re.IGNORECASE) for p in pats)
        if not has_reason:
            return {
                "ok": False,
                "code": "POL-MODEL-REASON-MISSING",
                "reason": (
                    f"Subagent call using Model='{model_name}' must justify its model choice in the prompt "
                    f"(include '[MODEL_REASON: <why cheaper eligible models are insufficient or cite calibration>]')."
                ),
            }

    if enf.get("block_self_independent_audit", True):
        same_model = bool(parent_model and model_name and parent_model.strip().lower() == model_name.strip().lower())
        if stype_l == "self" and INDEPENDENT_AUDIT_CUE_RE.search(prompt_text or "") and (same_model or not parent_model):
            return {
                "ok": False,
                "code": "POL-SELF-AUDIT-MONOCULTURE",
                "reason": (
                    "Monoculture self-audit blocked: do not claim an independent/hostile audit using "
                    "type='self' on the parent model. Use a distinct cold reviewer persona (e.g. egm-*) "
                    "or a different model family."
                ),
            }

    return {"ok": True, "code": "OK", "reason": "Subagent model policy satisfied."}


def get_eligible_candidates(
    policy: dict[str, Any],
    profile_name: str | None = None,
    excluded_models: set[str] | None = None,
    task_class: str | None = None,
) -> list[dict[str, Any]]:
    prof_key = detect_active_profile(policy, profile_name)
    prof = (policy.get("profiles") or {}).get(prof_key) or {}
    excl = {m.strip().lower() for m in (excluded_models or set())}
    eligible: list[dict[str, Any]] = []
    for cand in prof.get("candidates") or []:
        cid = str(cand.get("id") or "").strip()
        if not cid or cid.lower() in excl:
            continue
        denied, _ = is_model_denied(cid, policy)
        if not denied:
            eligible.append(cand)
    if task_class:
        capable = [c for c in eligible if task_class in (c.get("capabilities") or [])]
        if capable:
            eligible = capable
    eligible.sort(key=lambda c: (float(c.get("relative_cost", 1.0)), str(c.get("id", ""))))
    return eligible


def _estimate_candidate_stats(
    cand: dict[str, Any],
    task_class: str,
    store: dict[str, Any],
    prior_strength: float = 4.0,
) -> dict[str, Any]:
    cid = str(cand["id"])
    prior_map = cand.get("prior_pass") or {}
    prior_p = float(prior_map.get(task_class, prior_map.get("scoped_edit", 0.6)))
    prior_p = max(0.05, min(0.98, prior_p))
    alpha0 = prior_p * prior_strength
    beta0 = (1.0 - prior_p) * prior_strength

    tc_rec = (store.get("task_classes") or {}).get(task_class) or {}
    m_rec = (tc_rec.get("models") or {}).get(cid) or {}
    obs = int(m_rec.get("observations", 0))
    alpha = alpha0 + float(m_rec.get("success_weight", 0.0))
    beta = beta0 + float(m_rec.get("failure_weight", 0.0))
    mean_p = alpha / (alpha + beta)
    std_p = math.sqrt((alpha * beta) / (((alpha + beta) ** 2) * (alpha + beta + 1.0)))
    ucb_p = min(0.995, mean_p + (0.5 * std_p))
    lcb_p = max(0.0, mean_p - std_p)
    base_cost = float(cand.get("relative_cost", 1.0))
    eff_cost = float(m_rec.get("ema_relative_cost", base_cost))
    return {
        "id": cid,
        "family": str(cand.get("family", "unknown")),
        "effort": str(cand.get("effort", "unknown")),
        "observations": obs,
        "expected_pass": round(mean_p, 4),
        "ucb_pass": round(ucb_p, 4),
        "lcb_pass": round(lcb_p, 4),
        "uncertainty": round(std_p, 4),
        "effective_cost": round(eff_cost, 4),
        "capabilities": list(cand.get("capabilities") or []),
    }


def compute_pareto_frontier(
    task_class: str,
    policy: dict[str, Any],
    store: dict[str, Any],
    profile_name: str | None = None,
    excluded_models: set[str] | None = None,
    equivalence_eps: float = 0.02,
    use_ucb: bool = False,
) -> dict[str, Any]:
    """Compute the non-dominated Pareto set (cost vs expected/UCB pass rate) over eligible capable models."""
    candidates = get_eligible_candidates(policy, profile_name=profile_name, excluded_models=excluded_models, task_class=task_class)
    stats = [_estimate_candidate_stats(c, task_class, store) for c in candidates]
    score_key = "ucb_pass" if use_ucb else "expected_pass"
    stats.sort(key=lambda s: (s["effective_cost"], -s[score_key], s["id"]))

    pareto: list[dict[str, Any]] = []
    pruned: list[dict[str, Any]] = []
    best_p_so_far = -1.0
    best_id_so_far = ""
    for item in stats:
        if item[score_key] <= best_p_so_far + equivalence_eps:
            pruned.append({**item, "dominated_by": best_id_so_far})
        else:
            pareto.append(item)
            best_p_so_far = item[score_key]
            best_id_so_far = item["id"]

    locked = ((store.get("task_classes") or {}).get(task_class) or {}).get("locked_model")
    return {
        "task_class": task_class,
        "locked_model": locked,
        "pareto_frontier": pareto,
        "pruned_dominated": pruned,
    }


def plan_canary_probe(
    task_class: str,
    batch_size: int,
    policy: dict[str, Any],
    store: dict[str, Any],
    profile_name: str | None = None,
    max_probes: int = 2,
    min_observations_to_lock: int = 1,
    pass_floor: float = 0.72,
) -> dict[str, Any]:
    """Select small-chunk canary probe candidate(s) across the Pareto frontier before scaling a batch."""
    if batch_size < 1:
        raise ValueError(f"batch_size must be >= 1, got {batch_size}")
    if max_probes < 1 or max_probes > 4:
        raise ValueError(f"max_probes must be in 1..4, got {max_probes}")

    tc_rec = (store.get("task_classes") or {}).get(task_class) or {}
    locked = tc_rec.get("locked_model")
    if locked:
        denied, _ = is_model_denied(str(locked), policy)
        elig_map = {c["id"]: c for c in get_eligible_candidates(policy, profile_name=profile_name)}
        if not denied and str(locked) in elig_map:
            lstat = _estimate_candidate_stats(elig_map[str(locked)], task_class, store)
            if lstat["expected_pass"] >= pass_floor:
                return {
                    "mode": "USE_LOCKED_WINNER",
                    "task_class": task_class,
                    "batch_size": batch_size,
                    "selected_model": locked,
                    "canary_probes": [],
                    "reason": f"Task class '{task_class}' calibrated and locked to '{locked}' (p={lstat['expected_pass']}).",
                }

    # For single one-off tasks (batch_size < 3), skip multi-model canary overhead and pre-route directly
    if batch_size < 3:
        routed = route_one_off(task_class, policy=policy, store=store, profile_name=profile_name)
        return {
            "mode": "DIRECT_ONE_OFF_ROUTE",
            "task_class": task_class,
            "batch_size": batch_size,
            "selected_model": routed.get("selected_model"),
            "canary_probes": [],
            "reason": "One-off task (batch_size < 3): pre-routed via empirical net utility without multi-model canary overhead.",
        }

    # Use UCB exploration before pruning so uncalibrated distinct families get a fair canary shot
    pf = compute_pareto_frontier(task_class, policy, store, profile_name=profile_name, equivalence_eps=0.0, use_ucb=True)
    frontier = pf["pareto_frontier"]
    if not frontier:
        return {"mode": "NO_ELIGIBLE_MODELS", "task_class": task_class, "canary_probes": []}

    uncalibrated = [c for c in frontier if c["observations"] < min_observations_to_lock and c["ucb_pass"] >= 0.45]
    pool = uncalibrated or frontier
    probes: list[dict[str, Any]] = []
    seen_families: set[str] = set()
    for cand in pool:
        if len(probes) >= max_probes:
            break
        if cand["family"] not in seen_families or len(pool) <= max_probes:
            probes.append(cand)
            seen_families.add(cand["family"])
    if not probes:
        probes = frontier[:max_probes]

    return {
        "mode": "CANARY_PROBE_BEFORE_SCALE",
        "task_class": task_class,
        "batch_size": batch_size,
        "canary_chunk_count": 1,
        "canary_probes": probes,
        "reason": (
            f"Run 1 representative small chunk across {len(probes)} lowest-cost Pareto candidate(s) "
            f"with fixed deterministic verifiers; lock the lowest equivalent passing model for the remaining {batch_size - 1} chunks."
        ),
    }


def route_one_off(
    task_class: str,
    policy: dict[str, Any],
    store: dict[str, Any],
    lambda_cost: float | None = None,
    current_score: float = 0.0,
    tried_models: set[str] | None = None,
    profile_name: str | None = None,
    min_cost_exclusive: float = 0.0,
) -> dict[str, Any]:
    """Unified Cascade-Routing (Algorithm 3 + AutoMix R = P - lambda*C) treating STOP as a 0-cost action."""
    lam = resolve_task_lambda(task_class, policy, override=lambda_cost)
    candidates = get_eligible_candidates(policy, profile_name=profile_name, excluded_models=tried_models, task_class=task_class)
    if min_cost_exclusive > 0.0:
        higher = [c for c in candidates if float(c.get("relative_cost", 1.0)) > min_cost_exclusive]
        if higher:
            candidates = higher
    scored: list[dict[str, Any]] = []
    for cand in candidates:
        st = _estimate_candidate_stats(cand, task_class, store)
        exp_gain = max(0.0, st["expected_pass"] - current_score)
        net_val = round(exp_gain - (lam * st["effective_cost"]), 5)
        scored.append({**st, "expected_marginal_gain": round(exp_gain, 4), "net_utility": net_val})

    scored.sort(key=lambda s: (-s["net_utility"], s["effective_cost"], s["id"]))
    best = scored[0] if scored else None
    if best is None or best["net_utility"] <= 0.0:
        return {
            "action": "STOP",
            "selected_model": None,
            "lambda_used": lam,
            "reason": "No remaining eligible model offers positive expected marginal utility over cost (lambda threshold).",
            "evaluated_candidates": scored[:6],
        }
    return {
        "action": "DISPATCH",
        "selected_model": best["id"],
        "lambda_used": lam,
        "net_utility": best["net_utility"],
        "expected_marginal_gain": best["expected_marginal_gain"],
        "effective_cost": best["effective_cost"],
        "justification_tag": (
            f"[MODEL_REASON: task={task_class}; selected={best['id']} (p={best['expected_pass']}, "
            f"cost={best['effective_cost']}, net_u={best['net_utility']}) over {len(scored)} eligible candidates]"
        ),
        "evaluated_candidates": scored[:6],
    }


def build_failure_packet(
    task_id: str,
    failed_model: str,
    repro_command: str,
    exit_code: int,
    verified_diagnostics: list[str],
    verified_symbols: list[str] | None = None,
    rollback_ref: str = "",
) -> dict[str, Any]:
    """SuperScout-style sandbox-verified Failure Packet stripping unverified reasoning before escalation."""
    clean_diags = [re.sub(r"\s+", " ", d).strip()[:280] for d in verified_diagnostics if d.strip()][:12]
    sig_blob = f"{exit_code}\x1f" + "\n".join(clean_diags[:4])
    failure_digest = hashlib.sha256(sig_blob.encode()).hexdigest()[:12]
    return {
        "task_id": task_id,
        "failed_model": failed_model,
        "rollback_ref": rollback_ref,
        "repro_command": repro_command.strip(),
        "exit_code": int(exit_code),
        "failure_digest": failure_digest,
        "verified_diagnostics": clean_diags,
        "verified_symbols": list(verified_symbols or [])[:15],
        "unverified_reasoning_stripped": True,
    }


def _candidate_cost_map(policy: dict[str, Any], profile_name: str | None = None) -> dict[str, float]:
    return {c["id"]: float(c.get("relative_cost", 1.0)) for c in get_eligible_candidates(policy, profile_name=profile_name)}


def evaluate_escalation(
    task_class: str,
    attempts: list[dict[str, Any]],
    policy: dict[str, Any],
    store: dict[str, Any],
    lambda_cost: float | None = None,
    min_marginal_gain: float = 0.05,
    profile_name: str | None = None,
) -> dict[str, Any]:
    """Decide STOP_PASS, STOP_DIMINISHING_RETURNS, or ESCALATE_CLEAN_SLATE from verified attempt history."""
    if not attempts:
        return route_one_off(task_class, policy, store, lambda_cost=lambda_cost, profile_name=profile_name)

    last = attempts[-1]
    last_score = float(last.get("score", 0.0))
    last_hard_pass = bool(last.get("hard_gate_passed", False))
    if last_hard_pass and last_score >= 1.0:
        return {
            "action": "STOP_PASS",
            "selected_model": str(last.get("model_id", "")),
            "rollback_required": False,
            "reason": "Fixed non-vacuous verifier passed cleanly; eligible to lock for equivalent chunks.",
        }

    # 2-Strike Brake: identical verified failure digest repeated
    digests = [str(a.get("failure_digest") or "") for a in attempts if a.get("failure_digest")]
    if len(digests) >= 2 and digests[-1] == digests[-2]:
        return {
            "action": "STOP_DIMINISHING_RETURNS",
            "selected_model": None,
            "rollback_required": True,
            "reason": (
                f"2-Strike Brake triggered: identical verified failure digest '{digests[-1]}' repeated across "
                f"consecutive attempts. Zoom out or surface root blocker to human."
            ),
        }

    # Diminishing-returns stop ONLY across strictly increasing cost/effort rungs (not two same-tier canary probes)
    cost_map = _candidate_cost_map(policy, profile_name=profile_name)
    if len(attempts) >= 2:
        prev_m = str(attempts[-2].get("model_id") or "")
        curr_m = str(last.get("model_id") or "")
        prev_c = cost_map.get(prev_m, 1.0)
        curr_c = cost_map.get(curr_m, 1.0)
        observed_delta = last_score - float(attempts[-2].get("score", 0.0))
        if curr_c > prev_c * 1.25 and observed_delta < min_marginal_gain:
            return {
                "action": "STOP_DIMINISHING_RETURNS",
                "selected_model": None,
                "rollback_required": True,
                "reason": (
                    f"Marginal verified gain ({observed_delta:.3f}) across cost escalation "
                    f"({prev_m} -> {curr_m}) fell below stopping threshold ({min_marginal_gain:.3f}); halting."
                ),
            }

    tried = {str(a.get("model_id") or "") for a in attempts if a.get("model_id")}
    # Clean-slate rollback resets discarded partial utility to 0.0 so a 0.80 failed attempt never deadlocks escalation!
    retained_baseline = last_score if last_hard_pass else 0.0
    max_tried_cost = max((cost_map.get(m, 0.0) for m in tried), default=0.0)
    nxt = route_one_off(
        task_class,
        policy=policy,
        store=store,
        lambda_cost=lambda_cost,
        current_score=retained_baseline,
        tried_models=tried,
        profile_name=profile_name,
        min_cost_exclusive=max_tried_cost,
    )
    if nxt["action"] == "STOP":
        return {
            "action": "STOP_DIMINISHING_RETURNS",
            "selected_model": None,
            "rollback_required": True,
            "reason": nxt["reason"],
        }
    return {
        "action": "ESCALATE_CLEAN_SLATE",
        "selected_model": nxt["selected_model"],
        "rollback_required": True,
        "net_utility": nxt["net_utility"],
        "justification_tag": nxt["justification_tag"],
        "reason": (
            f"Roll back failed edits from '{last.get('model_id')}', pass sandbox-verified Failure Packet ONLY, "
            f"and escalate to '{nxt['selected_model']}' (net_u={nxt['net_utility']})."
        ),
    }


def record_outcome(
    store_path: Path,
    task_class: str,
    model_id: str,
    passed: bool,
    score: float,
    tokens_used: int = 0,
    latency_sec: float = 0.0,
    relative_cost: float | None = None,
    policy: dict[str, Any] | None = None,
    profile_name: str | None = None,
    lock_canary: bool = False,
    min_observations_to_lock: int = 2,
    pass_floor: float = 0.72,
) -> dict[str, Any]:
    """Update Bayesian posterior under VaultLock, auto-revoking stale locks on failure."""
    pol = policy or load_policy()
    denied, reason = is_model_denied(model_id, pol)
    if denied:
        raise ValueError(f"Cannot record outcome for policy-denied model: {reason}")

    store_path = store_path.resolve()
    with VaultLock(store_path.parent):
        store = load_store(store_path=store_path)
        tc_map = store.setdefault("task_classes", {})
        tc = tc_map.setdefault(task_class, {"locked_model": None, "models": {}})
        m_rec = tc["models"].setdefault(
            model_id,
            {"observations": 0, "success_weight": 0.0, "failure_weight": 0.0, "avg_tokens": 0.0, "avg_latency_sec": 0.0},
        )
        n_prev = int(m_rec["observations"])
        n_new = n_prev + 1
        clipped_score = max(0.0, min(1.0, float(score)))
        m_rec["observations"] = n_new
        m_rec["success_weight"] = round(float(m_rec["success_weight"]) + (1.0 if passed else clipped_score), 4)
        m_rec["failure_weight"] = round(float(m_rec["failure_weight"]) + (0.0 if passed else (1.0 - clipped_score)), 4)
        if tokens_used > 0:
            m_rec["avg_tokens"] = round(((float(m_rec["avg_tokens"]) * n_prev) + tokens_used) / n_new, 1)
        if latency_sec > 0:
            m_rec["avg_latency_sec"] = round(((float(m_rec["avg_latency_sec"]) * n_prev) + latency_sec) / n_new, 2)
        if relative_cost is not None and relative_cost > 0:
            prev_c = float(m_rec.get("ema_relative_cost", relative_cost))
            m_rec["ema_relative_cost"] = round((0.7 * prev_c) + (0.3 * relative_cost), 4)

        elig_list = get_eligible_candidates(pol, profile_name=profile_name)
        elig_map = {c["id"]: c for c in elig_list}
        cur_locked = tc.get("locked_model")

        # Immediately revoke stale lock if the locked model fails or posterior drops below pass_floor
        if cur_locked == model_id and not passed:
            tc["locked_model"] = None
            cur_locked = None
        elif cur_locked and cur_locked in elig_map:
            l_est = _estimate_candidate_stats(elig_map[cur_locked], task_class, store)
            if l_est["expected_pass"] < pass_floor:
                tc["locked_model"] = None
                cur_locked = None

        # Lock cheapest verified passing candidate on explicit canary lock or repeated verified passes
        if passed and model_id in elig_map:
            m_est = _estimate_candidate_stats(elig_map[model_id], task_class, store)
            eligible_to_lock = lock_canary or (n_new >= min_observations_to_lock and m_est["lcb_pass"] >= pass_floor - 0.05)
            if eligible_to_lock:
                new_cost = float(elig_map[model_id].get("relative_cost", 1.0))
                cur_cost = float(elig_map[cur_locked].get("relative_cost", 999.0)) if cur_locked in elig_map else 999.0
                if cur_locked is None or new_cost <= cur_cost:
                    tc["locked_model"] = model_id

        store["updated_at"] = utc_now_iso()
        atomic_write_text(store_path, json.dumps(store, indent=2, sort_keys=True) + "\n")
    return {"task_class": task_class, "model_id": model_id, "locked_model": tc.get("locked_model"), "record": m_rec}


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Generalized N-model adaptive capability allocator & policy validator")
    sub = p.add_subparsers(dest="cmd", required=True)

    s_val = sub.add_parser("validate-call")
    s_val.add_argument("--root", default="")
    s_val.add_argument("--model", default="")
    s_val.add_argument("--subagent-type", default="research")
    s_val.add_argument("--prompt", default="")
    s_val.add_argument("--parent-model", default="")

    s_par = sub.add_parser("pareto")
    s_par.add_argument("--root", default="")
    s_par.add_argument("--task-class", required=True)
    s_par.add_argument("--profile", default="")

    s_can = sub.add_parser("canary")
    s_can.add_argument("--root", default="")
    s_can.add_argument("--task-class", required=True)
    s_can.add_argument("--batch-size", type=int, default=5)
    s_can.add_argument("--max-probes", type=int, default=2)
    s_can.add_argument("--profile", default="")

    s_rt = sub.add_parser("route")
    s_rt.add_argument("--root", default="")
    s_rt.add_argument("--task-class", required=True)
    s_rt.add_argument("--lambda-cost", type=float, default=None)
    s_rt.add_argument("--current-score", type=float, default=0.0)
    s_rt.add_argument("--tried", default="")
    s_rt.add_argument("--profile", default="")

    s_rec = sub.add_parser("record")
    s_rec.add_argument("--root", default="")
    s_rec.add_argument("--store", default="")
    s_rec.add_argument("--task-class", required=True)
    s_rec.add_argument("--model", required=True)
    s_rec.add_argument("--profile", default="")
    s_rec.add_argument("--passed", action="store_true")
    s_rec.add_argument("--lock-canary", action="store_true")
    s_rec.add_argument("--score", type=float, default=1.0)
    s_rec.add_argument("--tokens", type=int, default=0)
    s_rec.add_argument("--latency", type=float, default=0.0)

    s_esc = sub.add_parser("escalate")
    s_esc.add_argument("--root", default="")
    s_esc.add_argument("--task-class", required=True)
    s_esc.add_argument("--attempts-json", required=True)
    s_esc.add_argument("--lambda-cost", type=float, default=None)
    s_esc.add_argument("--min-gain", type=float, default=0.05)
    s_esc.add_argument("--profile", default="")
    return p


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    root = Path(args.root).resolve() if getattr(args, "root", "") else None
    pol = load_policy(root=root)
    store_path = Path(args.store).resolve() if getattr(args, "store", "") else resolve_store_path(root)
    store = load_store(store_path=store_path)

    if args.cmd == "validate-call":
        res = validate_subagent_call(args.model, args.subagent_type, args.prompt, args.parent_model, pol)
        print(json.dumps(res, indent=2))
        return 0 if res["ok"] else 1
    if args.cmd == "pareto":
        res = compute_pareto_frontier(args.task_class, pol, store, profile_name=args.profile or None)
    elif args.cmd == "canary":
        res = plan_canary_probe(args.task_class, args.batch_size, pol, store, profile_name=args.profile or None, max_probes=args.max_probes)
    elif args.cmd == "route":
        tried = {t.strip() for t in args.tried.split(",") if t.strip()}
        res = route_one_off(
            args.task_class,
            pol,
            store,
            lambda_cost=args.lambda_cost,
            current_score=args.current_score,
            tried_models=tried,
            profile_name=args.profile or None,
        )
    elif args.cmd == "record":
        res = record_outcome(
            store_path=store_path,
            task_class=args.task_class,
            model_id=args.model,
            passed=args.passed,
            score=args.score,
            tokens_used=args.tokens,
            latency_sec=args.latency,
            policy=pol,
            profile_name=args.profile or None,
            lock_canary=args.lock_canary,
        )
    elif args.cmd == "escalate":
        attempts = json.loads(Path(args.attempts_json).read_text(encoding="utf-8"))
        res = evaluate_escalation(
            args.task_class,
            attempts,
            pol,
            store,
            lambda_cost=args.lambda_cost,
            min_marginal_gain=args.min_gain,
            profile_name=args.profile or None,
        )
    else:
        raise ValueError(f"Unknown command: {args.cmd}")
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
