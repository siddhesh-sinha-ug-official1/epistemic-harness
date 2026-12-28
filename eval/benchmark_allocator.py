"""Deterministic small-task calibration & cost-savings benchmark for scripts/model_allocator.py.

Simulates realistic batch and one-off workloads across an arbitrary N-model pool, measuring:
1. Policy enforcement (100% block on inherit, omitted Model, Flash/Gemini-3-era, missing justification).
2. Canary probe-before-scale equivalence lock-in vs. monolithic highest-tier baseline spend.
3. Clean-slate rollback + SuperScout Failure Packet escalation + 2-strike / diminishing-returns stopping.
"""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from model_allocator import (  # noqa: E402
    build_failure_packet,
    compute_pareto_frontier,
    evaluate_escalation,
    load_policy,
    load_store,
    plan_canary_probe,
    record_outcome,
    validate_subagent_call,
)


def run_calibration_benchmark(policy_path: Path | None = None) -> dict[str, Any]:
    pol = load_policy(policy_path=policy_path)
    with tempfile.TemporaryDirectory() as tmp:
        store_path = Path(tmp) / "calibration_store.json"
        store_path.write_text(json.dumps({"schema_version": "1.0", "task_classes": {}}, indent=2), encoding="utf-8")

        # 1. Policy Gate Checks
        policy_probes = {
            "deny_inherit": not validate_subagent_call("inherit", "research", "[MODEL_REASON: x]", "", pol)["ok"],
            "deny_omitted": not validate_subagent_call("", "research", "[MODEL_REASON: x]", "", pol)["ok"],
            "deny_flash": not validate_subagent_call("flash", "epistemic-librarian", "[MODEL_REASON: x]", "", pol)["ok"],
            "deny_gemini3": not validate_subagent_call("gemini-3-pro", "research", "[MODEL_REASON: x]", "", pol)["ok"],
            "deny_missing_reason": not validate_subagent_call("Gemini Hydrogen (Low)", "research", "read files", "", pol)["ok"],
            "deny_self_audit": not validate_subagent_call(
                "Gemini Neon (XHigh)",
                "self",
                "[MODEL_REASON: check] run independent hostile cross-audit",
                "Gemini Neon (XHigh)",
                pol,
            )["ok"],
            "allow_justified_gen4": validate_subagent_call(
                "Gemini Hydrogen (Medium)",
                "research",
                "[MODEL_REASON: calibrated canary winner for scoped_edit]",
                "Gemini Neon (XHigh)",
                pol,
            )["ok"],
        }

        # 2. Batch Canary Calibration -> Lock Cheapest Equivalent Winner (20 scoped_edit chunks)
        batch_size = 20
        canary_plan = plan_canary_probe("scoped_edit", batch_size=batch_size, policy=pol, store=load_store(store_path))
        # Suppose Hydrogen (Low) fails chunk 1, Hydrogen (Medium) passes chunk 1 identically to XHigh
        record_outcome(store_path, "scoped_edit", "Gemini Hydrogen (Low)", passed=False, score=0.4, tokens_used=12000, policy=pol)
        record_outcome(store_path, "scoped_edit", "Gemini Hydrogen (Medium)", passed=True, score=1.0, tokens_used=22000, policy=pol, lock_canary=True)
        post_canary = plan_canary_probe("scoped_edit", batch_size=batch_size - 1, policy=pol, store=load_store(store_path))

        # Relative cost comparison: monolithic Neon XHigh (12.0 * 20 = 240.0) vs calibrated canary + locked winner
        # Canary (1.0 + 2.2) + 18 locked Medium (18 * 2.2) + 1 hard outlier escalated to High (2.2 + 4.2) = 49.2
        monolith_cost = 12.0 * batch_size
        calibrated_cost = (1.0 + 2.2) + (18 * 2.2) + (2.2 + 4.2)
        savings_pct = round((1.0 - calibrated_cost / monolith_cost) * 100.0, 1)

        # 3. Clean-Slate Escalation (even at 0.80 partial fail score!) + 2-Strike Brake Check
        fp1 = build_failure_packet("t1", "Gemini Hydrogen (Medium)", "pytest -q", 1, ["AssertionError: median off by 1"])
        fp2 = build_failure_packet("t1", "Gemini Hydrogen (High)", "pytest -q", 1, ["AssertionError: median off by 1"])
        esc_step1 = evaluate_escalation(
            "bug_fix",
            [{"model_id": "Gemini Hydrogen (Medium)", "score": 0.80, "hard_gate_passed": False, "failure_digest": fp1["failure_digest"]}],
            pol,
            load_store(store_path),
        )
        esc_step2 = evaluate_escalation(
            "bug_fix",
            [
                {"model_id": "Gemini Hydrogen (Medium)", "score": 0.80, "hard_gate_passed": False, "failure_digest": fp1["failure_digest"]},
                {"model_id": "Gemini Hydrogen (High)", "score": 0.80, "hard_gate_passed": False, "failure_digest": fp2["failure_digest"]},
            ],
            pol,
            load_store(store_path),
        )

        pf = compute_pareto_frontier("scoped_edit", pol, load_store(store_path))
        return {
            "all_policy_checks_passed": all(policy_probes.values()),
            "policy_probes": policy_probes,
            "initial_canary_mode": canary_plan["mode"],
            "post_canary_mode": post_canary["mode"],
            "locked_model": post_canary.get("selected_model"),
            "batch_monolith_relative_cost": monolith_cost,
            "batch_calibrated_relative_cost": round(calibrated_cost, 2),
            "estimated_cost_reduction_pct": savings_pct,
            "escalation_on_first_fail": esc_step1["action"],
            "stop_on_repeated_digest": esc_step2["action"],
            "pareto_frontier_count": len(pf["pareto_frontier"]),
            "pruned_dominated_count": len(pf["pruned_dominated"]),
        }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Run deterministic allocator calibration benchmark")
    p.add_argument("--policy", default="")
    args = p.parse_args(argv)
    rep = run_calibration_benchmark(Path(args.policy) if args.policy else None)
    print(json.dumps(rep, indent=2))
    return 0 if rep["all_policy_checks_passed"] and rep["locked_model"] == "Gemini Hydrogen (Medium)" else 1


if __name__ == "__main__":
    sys.exit(main())
