---
name: p10-orchestration
description: >-
  Applies NASA JPL Power-of-10 safety-critical rules and policy-driven model
  allocation governance to Python scripts, subagent calls, and run_workflow
  orchestrations to prevent runaway token spend, inherit leaks, and infinite loops.
---

# Power-of-10 AI Orchestration & Model Policy Runbook

> **Complexity Contract** — *When to skip:* plain non-orchestration scripts with no LLM SDK or `run_workflow` calls. *Expected overhead:* minimal (0-token AST check). *Lightweight fallback:* run `p10_orchestration_lint.py <file>` directly on orchestration entrypoints.

Every `invoke_subagent` call, every `run_workflow` call, and every Python script importing `google.antigravity` is statically audited by `hook_pre_tool_use.py` (`p10_orchestration_lint.py` + `model_allocator.py`) before execution.

## Model Policy & Swarm Ceilings (Enforced in `PreToolUse`)

1. **Hard `deny` on `model="inherit"` and Omitted `Model`**: Every subagent invocation MUST pass an explicit eligible model from `eval/model_policy.json`.
2. **Hard `deny` on Policy-Banned Models**: Any model matching `denied_model_patterns` in `eval/model_policy.json` (by default `flash`, `flash_lite`, legacy generic `pro`, and Gemini-3-era or older models) is rejected before dispatch.
3. **Mandatory Justification**: Every subagent prompt MUST include `[MODEL_REASON: ...]` explaining why that model was selected (citing a calibration lock-in or why cheaper eligible models are insufficient).
4. **No Monoculture Self-Audits**: Claiming an "independent" or "hostile" review via `type="self"` on the exact same model as the parent is denied.
5. **Swarm Concurrency & Watchdog Ceilings**: Keep concurrent active subagents `<= 6`, coordinator nesting depth `<= 1`, and per-subagent timeouts `<= 300s`. Use `model_allocator.py canary` before scaling recurring batches (`>= 3` chunks).

## The 8 Mandatory AST Invariants (`P10-R1` .. `P10-R8`)

1. **`P10-R1` (No Recursion)**: Zero direct or mutual call cycles across functions or methods.
2. **`P10-R2` (Bounded Loops)**: Zero `while` loops or `itertools.count`/`cycle`; iterate via `for step in range(MAX_STEPS):`.
3. **`P10-R3` (Mandatory Compile-Time Budget Envelope)**:
   - SDK scripts: every `LocalAgentConfig` / `LiteRTAgentConfig` / `LocalOpenAIAgentConfig` must pass `budget_config=types.BudgetConfig(...)` with integer bounds provably in `1..1_000_000` tokens (`max_total_tokens`/`max_input_tokens`) and `1..100` calls (`max_model_calls`/`max_tool_calls`).
   - `run_workflow` scripts: wrap orchestration inside `await with_budget(callable_fn, max_tokens=..., max_agents=..., max_seconds=...)` taking **exactly 1 positional argument** (`callable_fn`) and compile-time integer ceilings (`max_agents` in `1..16`, `max_tokens` in `1..1_000_000`, `max_seconds`/`timeout` in `1..600` — never dynamic `len(items)` expressions!).
4. **`P10-R4` (Bounded Fan-Out & Subagent Depth)**:
   - `parallel(items, fn)` and `pipeline(items, ...)` must receive a literal `<= 16` list, an upper-bounded slice `items[:MAX_FANOUT]` (`MAX_FANOUT <= 16`), or `clamp_fanout(items, 6)`.
   - SDK configs must pass `capabilities=types.CapabilitiesConfig(enable_subagents=False)` or `max_subagent_depth` provably in `0..3`.
5. **`P10-R5` (Function Size & Assertion Density)**: Keep functions `<= 60` non-blank/non-comment code lines, with `>= 2` assertions/guards (`assert`, `raise`, `check_stop_reason`, `estimate_dry_run`, or `.stop_reason` checks) in entry functions.
6. **`P10-R6` (Safe Cancellation Unwinding)**: Never use bare `except:` or swallow `BaseException` / `CancelledError`. When wrapping `with_budget` in `try ... except Exception:`, always place `except BudgetExceeded: raise` first.
7. **`P10-R7` (Await, Return, Schema & `StopReason` Verification)**: Never leave `with_budget(...)`, `parallel(...)`, `pipeline(...)`, or `agent(...)` un-awaited; never discard `.chat(...)` or `agent(...)` returns; supply `schema` on workflow `agent` calls; inspect `response.stop_reason` after `await response.text()`.
8. **`P10-R8` (No Dynamic Exec & Least Privilege)**: Zero `eval`/`exec`/`compile`/`__import__`, and never use `policy.allow_all()`.

## Compliant Self-Contained `run_workflow` Template

```python
MAX_FANOUT = 6

async def run_audit(scope):
    targets = args.get("files", [])[:MAX_FANOUT]
    assert len(targets) <= MAX_FANOUT, "Fan-out exceeded ceiling"
    results = await parallel(
        targets,
        lambda path: agent(
            f"[MODEL_REASON: read-only file audit routed to lowest eligible Gen-4 model] Audit {path} for unhandled errors. Return 3 bullets max.",
            {"type": "string"},
            role=f"Audit {path}",
            model="Gemini Hydrogen (Low)",
        ),
    )
    assert len(results) == len(targets), "Incomplete parallel return"
    return results

try:
    output = await with_budget(run_audit, max_tokens=180_000, max_agents=6, max_seconds=180)
    print(output)
except BudgetExceeded:
    raise
except Exception as exc:
    log("Workflow halted safely:", exc)
    raise
```

## Deterministic Verification Commands

```powershell
python "<plugin_dir>/scripts/p10_orchestration_lint.py" my_orchestrator.py
python "<plugin_dir>/scripts/model_allocator.py" pareto --root "." --task-class scoped_edit
python "<plugin_dir>/eval/benchmark_allocator.py"
```
