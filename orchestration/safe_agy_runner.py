"""Bounded runtime guards for standalone Google Antigravity Python SDK orchestrations.

Note: `run_workflow` scripts run in an isolated environment where local workspace modules
cannot be imported; use self-contained slicing + `with_budget` in `run_workflow` (see
`skills/p10-orchestration/SKILL.md`), and use this module in standalone Python SDK scripts.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
import warnings
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypeVar

T = TypeVar("T")

MAX_SDK_CALLS = 100
MAX_SDK_TOKENS = 1_000_000
MAX_SUBAGENT_DEPTH = 3

HALT_STOP_REASONS = {
    "MAX_MODEL_CALLS_EXCEEDED",
    "MAX_TOOL_CALLS_EXCEEDED",
    "MAX_INPUT_TOKENS_EXCEEDED",
    "MAX_OUTPUT_TOKENS_EXCEEDED",
    "MAX_TOTAL_TOKENS_EXCEEDED",
    "RESOURCE_EXHAUSTED",
}


class BudgetHaltError(RuntimeError):
    """Raised when an orchestration exceeds dry-run ceilings or hits an SDK budget StopReason."""


class CircuitBreakerTripped(RuntimeError):
    """Raised when consecutive agent steps fail to change state/observation fingerprints."""


class DuplicateExecutionBlocked(RuntimeError):
    """Raised when a mutating step with an already-committed idempotency key is retried."""


@dataclass(frozen=True)
class OrchestrationBudget:
    max_model_calls: int = 12
    max_tool_calls: int = 30
    max_input_tokens: int = 100_000
    max_output_tokens: int = 20_000
    max_total_tokens: int = 120_000
    max_workflow_cached_tokens: int = 400_000
    max_fanout: int = 8
    max_steps: int = 12
    max_subagent_depth: int = 2
    est_tokens_per_task: int = 8_000
    est_cached_multiplier: float = 3.0
    max_usd: float = 2.00
    usd_per_1k_net_tokens: float = 0.005


def estimate_dry_run(task_count: int, budget: OrchestrationBudget, mode: str = "sdk") -> dict[str, Any]:
    """Pre-dispatch estimator validating fan-out, call, token, and USD ceilings before API spend."""
    if task_count <= 0:
        raise ValueError(f"task_count must be positive, got {task_count}")
    if mode not in {"sdk", "workflow"}:
        raise ValueError(f"mode must be 'sdk' or 'workflow', got {mode}")
    est_net_tokens = task_count * budget.est_tokens_per_task
    est_wf_total = int(est_net_tokens * budget.est_cached_multiplier)
    est_usd = round((est_net_tokens / 1000.0) * budget.usd_per_1k_net_tokens, 4)

    reasons: list[str] = []
    if task_count > budget.max_fanout:
        reasons.append(f"task_count {task_count} > max_fanout {budget.max_fanout}")
    if task_count > budget.max_model_calls:
        reasons.append(f"task_count {task_count} > max_model_calls {budget.max_model_calls}")
    if est_net_tokens > budget.max_total_tokens:
        reasons.append(f"estimated_net_tokens {est_net_tokens} > max_total_tokens {budget.max_total_tokens}")
    if mode == "workflow" and est_wf_total > budget.max_workflow_cached_tokens:
        reasons.append(
            f"estimated_workflow_total_tokens {est_wf_total} > max_workflow_cached_tokens {budget.max_workflow_cached_tokens}"
        )
    if est_usd > budget.max_usd:
        reasons.append(f"estimated_usd ${est_usd:.4f} > max_usd ${budget.max_usd:.4f}")

    if reasons:
        raise BudgetHaltError("Dry-run ceiling exceeded: " + "; ".join(reasons))

    return {
        "ok": True,
        "mode": mode,
        "task_count": task_count,
        "estimated_net_tokens": est_net_tokens,
        "estimated_workflow_total_tokens": est_wf_total,
        "estimated_usd": est_usd,
    }


def clamp_fanout(items: Sequence[T], max_fanout: int = 8) -> list[T]:
    if max_fanout < 1 or max_fanout > 16:
        raise ValueError(f"max_fanout must be between 1 and 16 under P10-R4, got {max_fanout}")
    materialized = list(items)
    if len(materialized) > max_fanout:
        warnings.warn(
            f"Clamping fan-out from {len(materialized)} items to P10 ceiling {max_fanout}",
            RuntimeWarning,
            stacklevel=2,
        )
        return materialized[:max_fanout]
    return materialized


class StagnationCircuitBreaker:
    """Trips when `max_identical_consecutive` consecutive steps produce identical fingerprints."""

    def __init__(self, max_identical_consecutive: int = 2) -> None:
        if max_identical_consecutive < 2:
            raise ValueError("max_identical_consecutive must be >= 2")
        self.max_identical_consecutive = max_identical_consecutive
        self._last_digest: str | None = None
        self._consecutive: int = 0

    def record_step(self, action_signature: str, observation_signature: str) -> str:
        payload = f"{action_signature}\x1f{observation_signature}".encode()
        digest = hashlib.sha256(payload).hexdigest()
        if digest == self._last_digest:
            self._consecutive += 1
        else:
            self._last_digest = digest
            self._consecutive = 1
        if self._consecutive >= self.max_identical_consecutive:
            raise CircuitBreakerTripped(
                f"Stagnation circuit breaker tripped after {self._consecutive} identical steps ({digest[:12]})"
            )
        return digest


class IdempotencyLedger:
    """File-backed SHA-256 registry blocking duplicate mutating tool calls across retries."""

    def __init__(self, ledger_path: Path) -> None:
        self.ledger_path = ledger_path.resolve()

    def _load(self) -> dict[str, Any]:
        if not self.ledger_path.is_file():
            return {"committed": {}}
        return json.loads(self.ledger_path.read_text(encoding="utf-8"))

    def _save(self, data: dict[str, Any]) -> None:
        self.ledger_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.ledger_path.parent / f".{self.ledger_path.name}.{os.getpid()}.{time.monotonic_ns()}.tmp"
        tmp.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        os.replace(tmp, self.ledger_path)

    def compute_key(self, intent_hash: str, step_id: str, tool_name: str, args: dict[str, Any]) -> str:
        canonical = json.dumps(
            {"intent": intent_hash, "step": step_id, "tool": tool_name, "args": args},
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def check_and_record(self, intent_hash: str, step_id: str, tool_name: str, args: dict[str, Any]) -> str:
        key = self.compute_key(intent_hash, step_id, tool_name, args)
        data = self._load()
        committed = dict(data.get("committed") or {})
        if key in committed:
            raise DuplicateExecutionBlocked(
                f"Duplicate side-effect blocked for tool '{tool_name}' at step '{step_id}' (key={key[:12]})"
            )
        committed[key] = {"tool": tool_name, "step_id": step_id, "ts": time.time()}
        data["committed"] = committed
        self._save(data)
        return key


def check_stop_reason(response_or_reason: Any) -> str:
    """Inspect ChatResponse.stop_reason (after awaiting .text()) or raw StopReason enum/string."""
    raw = getattr(response_or_reason, "stop_reason", response_or_reason)
    name = getattr(raw, "name", str(raw or "UNSPECIFIED"))
    normalized = name.split(".")[-1].upper()
    if normalized in HALT_STOP_REASONS:
        raise BudgetHaltError(f"Agent execution halted by budget/quota StopReason: {normalized}")
    return normalized


def _build_sdk_spec_dict(
    system_instructions: str,
    b: OrchestrationBudget,
    allowed_tools: Sequence[str],
    workspaces: Sequence[str],
    enable_subagents: bool,
    allowed_subagents: Sequence[str],
) -> dict[str, Any]:
    return {
        "system_instructions": system_instructions,
        "workspaces": list(workspaces),
        "budget_config": {
            "max_model_calls": b.max_model_calls,
            "max_tool_calls": b.max_tool_calls,
            "max_input_tokens": b.max_input_tokens,
            "max_output_tokens": b.max_output_tokens,
            "max_total_tokens": b.max_total_tokens,
        },
        "capabilities": {
            "enable_subagents": enable_subagents,
            "max_subagent_depth": b.max_subagent_depth,
            "allowed_subagents": list(allowed_subagents),
            "run_command_config": {"enable_sandbox": True},
        },
        "policies": ["deny_all", *[f"allow:{t}" for t in allowed_tools]],
    }


def build_safe_sdk_config(
    system_instructions: str,
    budget: OrchestrationBudget | None = None,
    allowed_tools: Sequence[str] = ("view_file", "list_directory", "search_directory", "find_file"),
    workspaces: Sequence[str] = (),
    enable_subagents: bool = False,
    allowed_subagents: Sequence[str] = (),
) -> Any:
    """Construct a P10-compliant LocalAgentConfig (or validated spec dict if SDK is unavailable)."""
    b = budget or OrchestrationBudget()
    if b.max_subagent_depth < 0 or b.max_subagent_depth > MAX_SUBAGENT_DEPTH:
        raise ValueError(f"max_subagent_depth must be between 0 and {MAX_SUBAGENT_DEPTH}")
    if not (1 <= b.max_model_calls <= MAX_SDK_CALLS and 1 <= b.max_tool_calls <= MAX_SDK_CALLS):
        raise ValueError(f"max_model_calls and max_tool_calls must be in 1..{MAX_SDK_CALLS}")
    if not (1 <= b.max_total_tokens <= MAX_SDK_TOKENS):
        raise ValueError(f"max_total_tokens must be in 1..{MAX_SDK_TOKENS}")
    spec = _build_sdk_spec_dict(
        system_instructions, b, allowed_tools, workspaces, enable_subagents, allowed_subagents
    )
    try:
        from google.antigravity import LocalAgentConfig, types  # type: ignore
        from google.antigravity.hooks import policy  # type: ignore

        pols = [policy.deny_all(), *[policy.allow(t) for t in allowed_tools]]
        if workspaces:
            pols.insert(0, policy.workspace_only(list(workspaces)))
        return LocalAgentConfig(
            system_instructions=system_instructions,
            workspaces=list(workspaces) if workspaces else None,
            budget_config=types.BudgetConfig(
                max_model_calls=max(1, min(b.max_model_calls, MAX_SDK_CALLS)),
                max_tool_calls=max(1, min(b.max_tool_calls, MAX_SDK_CALLS)),
                max_input_tokens=max(1, min(b.max_input_tokens, MAX_SDK_TOKENS)),
                max_output_tokens=max(1, min(b.max_output_tokens, MAX_SDK_TOKENS)),
                max_total_tokens=max(1, min(b.max_total_tokens, MAX_SDK_TOKENS)),
            ),
            capabilities=types.CapabilitiesConfig(
                enable_subagents=enable_subagents,
                max_subagent_depth=max(0, min(b.max_subagent_depth, MAX_SUBAGENT_DEPTH)),
                allowed_subagents=list(allowed_subagents) if enable_subagents else [],
                run_command_config=types.RunCommandConfig(enable_sandbox=True),
            ),
            policies=pols,
        )
    except ImportError:
        return spec
