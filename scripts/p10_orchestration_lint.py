"""NASA JPL Power-of-10 static AST verifier for Antigravity SDK & run_workflow scripts."""
from __future__ import annotations

import argparse
import ast
import json
import sys
from pathlib import Path
from typing import Any

SDK_CONFIG_CLASSES = {"LocalAgentConfig", "LiteRTAgentConfig", "LocalOpenAIAgentConfig"}
WORKFLOW_PRIMITIVES = {"with_budget", "agent", "parallel", "pipeline"}
DYNAMIC_EXEC_CALLS = {"eval", "exec", "compile", "__import__"}
CANCEL_EXCEPT_NAMES = {"BaseException", "CancelledError", "AntigravityCancelledError"}


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def _full_attr_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        left = _full_attr_name(node.value)
        return f"{left}.{node.attr}" if left else node.attr
    return ""


def _kw_map(call: ast.Call) -> dict[str, ast.AST]:
    return {kw.arg: kw.value for kw in call.keywords if kw.arg is not None}


def _is_none_const(node: ast.AST | None) -> bool:
    return node is None or (isinstance(node, ast.Constant) and node.value is None)


def _detect_orchestration_tree(tree: ast.AST, workflow_mode: bool = False) -> tuple[bool, bool]:
    """Return (is_orchestration, is_workflow_style)."""
    if workflow_mode:
        return True, True
    has_sdk = False
    call_names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.startswith("google.antigravity"):
                    has_sdk = True
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            imported = {a.name for a in node.names}
            if (
                mod.startswith("google.antigravity")
                or (mod == "google" and "antigravity" in imported)
                or (imported & (SDK_CONFIG_CLASSES | {"BudgetConfig"}))
            ):
                has_sdk = True
        elif isinstance(node, ast.Call):
            cname = _call_name(node.func)
            call_names.add(cname)
            is_bare = isinstance(node.func, ast.Name)
            if cname in SDK_CONFIG_CLASSES or (is_bare and cname in {"run_workflow", "invoke_subagent", "start_subagent"}):
                has_sdk = True
            elif cname == "import_module" and node.args:
                arg0 = node.args[0]
                if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str) and arg0.value.startswith("google.antigravity"):
                    has_sdk = True
    is_wf = "with_budget" in call_names
    return (has_sdk or is_wf), is_wf


def _count_code_lines(source_lines: list[str], fn_node: ast.AST) -> int:
    start = getattr(fn_node, "lineno", 1)
    end = getattr(fn_node, "end_lineno", start)
    doc_range: set[int] = set()
    body = getattr(fn_node, "body", [])
    if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) and isinstance(body[0].value.value, str):
        d0 = getattr(body[0], "lineno", start)
        d1 = getattr(body[0], "end_lineno", d0)
        doc_range = set(range(d0, d1 + 1))
    count = 0
    for lineno in range(start, min(end, len(source_lines)) + 1):
        if lineno in doc_range:
            continue
        stripped = source_lines[lineno - 1].strip()
        if stripped and not stripped.startswith("#"):
            count += 1
    return count


def _check_recursion(tree: ast.AST) -> list[dict[str, Any]]:
    violations: list[dict[str, Any]] = []
    defs: dict[str, int] = {}
    edges: dict[str, set[str]] = {}

    def visit_scope(nodes: list[ast.stmt], prefix: str = "", in_class: bool = False) -> None:
        for stmt in nodes:
            if isinstance(stmt, ast.ClassDef):
                visit_scope(stmt.body, prefix=f"{prefix}{stmt.name}.", in_class=True)
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qname = f"{prefix}{stmt.name}"
                defs[qname] = stmt.lineno
                callees: set[str] = set()
                for sub in ast.walk(stmt):
                    if isinstance(sub, ast.Call):
                        if isinstance(sub.func, ast.Name):
                            callees.add(sub.func.id)
                            callees.add(f"{qname}.{sub.func.id}")
                            if prefix:
                                callees.add(f"{prefix}{sub.func.id}")
                        elif (
                            in_class
                            and isinstance(sub.func, ast.Attribute)
                            and isinstance(sub.func.value, ast.Name)
                            and sub.func.value.id == "self"
                        ):
                            callees.add(f"{prefix}{sub.func.attr}")
                edges[qname] = callees
                # Also recurse into nested function definitions
                visit_scope(stmt.body, prefix=f"{qname}.", in_class=False)

    if isinstance(tree, ast.Module):
        visit_scope(tree.body)
    for start_fn, lineno in defs.items():
        stack: list[tuple[str, list[str]]] = []
        seen: set[str] = set()
        for n in edges.get(start_fn, set()):
            if n in defs:
                if n == start_fn:
                    violations.append({"line": lineno, "rule": "P10-R1", "message": f"Recursive call cycle prohibited: {start_fn} -> {start_fn}"})
                    stack.clear()
                    break
                if n not in seen:
                    seen.add(n)
                    stack.append((n, [start_fn, n]))
        for _ in range(len(defs) * len(defs) + 8):
            if not stack:
                break
            curr, path = stack.pop()
            for nxt in edges.get(curr, set()):
                if nxt not in defs:
                    continue
                if nxt == start_fn:
                    chain = " -> ".join([*path, nxt])
                    violations.append({"line": lineno, "rule": "P10-R1", "message": f"Recursive call cycle prohibited: {chain}"})
                    stack.clear()
                    break
                if nxt not in seen:
                    seen.add(nxt)
                    stack.append((nxt, [*path, nxt]))
    return violations


def _collect_int_constants(tree: ast.AST) -> dict[str, int]:
    consts: dict[str, int] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            val = node.value
            if isinstance(val, ast.Constant) and isinstance(val.value, int) and not isinstance(val.value, bool):
                consts[node.targets[0].id] = val.value
            elif isinstance(val, ast.UnaryOp) and isinstance(val.op, ast.USub) and isinstance(val.operand, ast.Constant) and isinstance(val.operand.value, int):
                consts[node.targets[0].id] = -val.operand.value
    return consts


def _eval_bounded_int(expr: ast.AST, int_consts: dict[str, int]) -> int | None:
    if isinstance(expr, ast.Constant) and isinstance(expr.value, int) and not isinstance(expr.value, bool):
        return expr.value
    if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.USub) and isinstance(expr.operand, ast.Constant) and isinstance(expr.operand.value, int):
        return -expr.operand.value
    if isinstance(expr, ast.Name) and expr.id in int_consts:
        return int_consts[expr.id]
    if isinstance(expr, ast.Call) and _call_name(expr.func) == "int" and len(expr.args) == 1:
        return _eval_bounded_int(expr.args[0], int_consts)
    return None


def _eval_int_interval(expr: ast.AST, int_consts: dict[str, int]) -> tuple[int | None, int | None]:
    """Sound compile-time interval analysis [lo, hi] for integer expressions (constants and min/max clamps)."""
    exact = _eval_bounded_int(expr, int_consts)
    if exact is not None:
        return exact, exact
    if isinstance(expr, ast.Call) and expr.args and not expr.keywords:
        fn = _call_name(expr.func)
        if fn == "int" and len(expr.args) == 1:
            return _eval_int_interval(expr.args[0], int_consts)
        sub_bounds = [_eval_int_interval(a, int_consts) for a in expr.args if not isinstance(a, ast.Starred)]
        if len(sub_bounds) != len(expr.args) or not sub_bounds:
            return None, None
        if fn == "min":
            lo = min(b[0] for b in sub_bounds) if all(b[0] is not None for b in sub_bounds) else None
            known_his = [b[1] for b in sub_bounds if b[1] is not None]
            hi = min(known_his) if known_his else None
            return lo, hi
        if fn == "max":
            known_los = [b[0] for b in sub_bounds if b[0] is not None]
            lo = max(known_los) if known_los else None
            hi = max(b[1] for b in sub_bounds) if all(b[1] is not None for b in sub_bounds) else None
            return lo, hi
    return None, None


def _is_provably_in_range(expr: ast.AST | None, int_consts: dict[str, int], lo_min: int, hi_max: int) -> bool:
    if expr is None:
        return False
    lo, hi = _eval_int_interval(expr, int_consts)
    return lo is not None and hi is not None and lo >= lo_min and hi <= hi_max


def _is_bounded_fanout_expr(expr: ast.AST, bounded_vars: set[str], int_consts: dict[str, int]) -> bool:
    if isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
        return len(expr.elts) <= 16
    if isinstance(expr, ast.Name) and expr.id in bounded_vars:
        return True
    if isinstance(expr, ast.Call) and _call_name(expr.func) == "clamp_fanout":
        if len(expr.args) >= 2:
            lim = _eval_bounded_int(expr.args[1], int_consts)
            return lim is not None and 1 <= lim <= 16
        kws = _kw_map(expr)
        if "max_fanout" in kws:
            lim = _eval_bounded_int(kws["max_fanout"], int_consts)
            return lim is not None and 1 <= lim <= 16
        return True
    if isinstance(expr, ast.Subscript) and isinstance(expr.slice, ast.Slice) and expr.slice.upper is not None:
        bound_val = _eval_bounded_int(expr.slice.upper, int_consts)
        lower_ok = expr.slice.lower is None or ((lv := _eval_bounded_int(expr.slice.lower, int_consts)) is not None and lv >= 0)
        step_ok = expr.slice.step is None or ((sv := _eval_bounded_int(expr.slice.step, int_consts)) is not None and sv > 0)
        return bound_val is not None and 1 <= bound_val <= 16 and lower_ok and step_ok
    return False


def _collect_bounded_vars(scope_node: ast.AST, int_consts: dict[str, int]) -> set[str]:
    bounded: set[str] = set()
    for node in ast.walk(scope_node):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            if _is_bounded_fanout_expr(node.value, bounded, int_consts):
                bounded.add(node.targets[0].id)
    return bounded


def _check_sdk_config_call(call: ast.Call, allow_dev_policy: bool, int_consts: dict[str, int]) -> list[dict[str, Any]]:
    issues: list[dict[str, Any]] = []
    kws = _kw_map(call)
    bcfg = kws.get("budget_config")
    if _is_none_const(bcfg):
        issues.append({"line": call.lineno, "rule": "P10-R3", "message": f"{_call_name(call.func)} missing mandatory budget_config=types.BudgetConfig(...)"})
    elif isinstance(bcfg, ast.Call) and _call_name(bcfg.func) == "BudgetConfig":
        bkws = _kw_map(bcfg)
        tok_node = bkws.get("max_total_tokens") or bkws.get("max_input_tokens")
        call_node = bkws.get("max_model_calls") or bkws.get("max_tool_calls")
        if _is_none_const(tok_node) or _is_none_const(call_node):
            issues.append({
                "line": bcfg.lineno,
                "rule": "P10-R3",
                "message": "BudgetConfig(...) must set both a token ceiling (max_total_tokens/max_input_tokens) and call ceiling (max_model_calls/max_tool_calls)",
            })
        else:
            if not _is_provably_in_range(tok_node, int_consts, 1, 1_000_000):
                issues.append({"line": bcfg.lineno, "rule": "P10-R3", "message": "BudgetConfig token ceiling must be provably bounded in 1..1_000_000"})
            if not _is_provably_in_range(call_node, int_consts, 1, 100):
                issues.append({"line": bcfg.lineno, "rule": "P10-R3", "message": "BudgetConfig call ceiling must be provably bounded in 1..100"})
    cap = kws.get("capabilities")
    if not isinstance(cap, ast.Call) or _call_name(cap.func) != "CapabilitiesConfig":
        issues.append({
            "line": call.lineno,
            "rule": "P10-R4",
            "message": f"{_call_name(call.func)} must pass capabilities=types.CapabilitiesConfig(enable_subagents=False) or max_subagent_depth<=3",
        })
    else:
        ckws = _kw_map(cap)
        en_sub = ckws.get("enable_subagents")
        sub_off = isinstance(en_sub, ast.Constant) and en_sub.value is False
        depth = ckws.get("max_subagent_depth")
        depth_ok = _is_provably_in_range(depth, int_consts, 0, 3)
        if not (sub_off or depth_ok):
            issues.append({
                "line": cap.lineno,
                "rule": "P10-R4",
                "message": "CapabilitiesConfig leaves subagents enabled without integer max_subagent_depth in 0..3",
            })
    if not allow_dev_policy and "policies" in kws:
        for sub in ast.walk(kws["policies"]):
            if isinstance(sub, ast.Call) and _call_name(sub.func) == "allow_all":
                issues.append({"line": sub.lineno, "rule": "P10-R8", "message": "policy.allow_all() prohibited; use deny_all() + explicit tool allowlist"})
    return issues


def _check_with_budget_call(call: ast.Call, int_consts: dict[str, int], fn_defs: dict[str, ast.AST] | None = None) -> list[dict[str, Any]]:
    issues: list[dict[str, Any]] = []
    if not call.args:
        issues.append({"line": call.lineno, "rule": "P10-R3", "message": "with_budget() missing target callable argument"})
    elif len(call.args) != 1 or any(isinstance(a, ast.Starred) for a in call.args):
        issues.append({
            "line": call.lineno,
            "rule": "P10-R3",
            "message": f"with_budget() accepts exactly 1 positional argument (callable/awaitable), got {len(call.args)}; pass limits as keywords",
        })
    else:
        arg0 = call.args[0]
        if isinstance(arg0, (ast.Call, ast.Await)):
            issues.append({"line": call.lineno, "rule": "P10-R3", "message": "Pass a callable (lambda or async def) to with_budget(), not an eager call/awaitable"})
        elif isinstance(arg0, ast.Name) and fn_defs and arg0.id in fn_defs:
            target_fn = fn_defs[arg0.id]
            if isinstance(target_fn, ast.FunctionDef):
                returns_promise = any(
                    isinstance(sub, ast.Return)
                    and isinstance(sub.value, ast.Call)
                    and _call_name(sub.value.func) in {"parallel", "pipeline", "agent", "with_budget"}
                    for sub in ast.walk(target_fn)
                )
                if not returns_promise:
                    issues.append({
                        "line": call.lineno,
                        "rule": "P10-R3",
                        "message": f"with_budget() target '{arg0.id}' is a synchronous 'def' not returning a workflow promise; use 'async def'",
                    })
    kws = _kw_map(call)
    mtok = kws.get("max_tokens")
    magt = kws.get("max_agents")
    if _is_none_const(mtok) or _is_none_const(magt):
        issues.append({"line": call.lineno, "rule": "P10-R3", "message": "with_budget() requires non-None max_tokens and max_agents"})
    else:
        if not _is_provably_in_range(mtok, int_consts, 1, 1_000_000):
            issues.append({"line": call.lineno, "rule": "P10-R3", "message": "with_budget() max_tokens must be provably bounded in 1..1_000_000 (not dynamic/unbounded)"})
        if not _is_provably_in_range(magt, int_consts, 1, 16):
            issues.append({"line": call.lineno, "rule": "P10-R3", "message": "with_budget() max_agents must be provably bounded in 1..16 (never len(items) or >16)"})
    msec = kws.get("max_seconds")
    mto = kws.get("timeout")
    has_sec = not _is_none_const(msec)
    has_to = not _is_none_const(mto)
    if has_sec == has_to:
        issues.append({"line": call.lineno, "rule": "P10-R3", "message": "with_budget() requires exactly one of max_seconds or timeout"})
    else:
        t_node = msec if has_sec else mto
        if not _is_provably_in_range(t_node, int_consts, 1, 600):
            issues.append({"line": call.lineno, "rule": "P10-R3", "message": "with_budget() max_seconds/timeout must be provably bounded in 1..600"})
    return issues


def _check_unbudgeted_workflow_calls(tree: ast.AST) -> list[dict[str, Any]]:
    """Ensure workflow agent/parallel/pipeline calls sit inside with_budget or helpers transitively called by it."""
    fn_map: dict[str, list[ast.AST]] = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            fn_map.setdefault(node.name, []).append(node)

    budgeted_fn_names: set[str] = set()
    budgeted_nodes: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and _call_name(node.func) == "with_budget" and node.args:
            target = node.args[0]
            if isinstance(target, ast.Name):
                budgeted_fn_names.add(target.id)
            else:
                for sub in ast.walk(target):
                    budgeted_nodes.add(id(sub))
                    if isinstance(sub, ast.Call) and _call_name(sub.func) in fn_map:
                        budgeted_fn_names.add(_call_name(sub.func))

    # Transitively propagate budgeted_fn_names across intra-module & nested helper calls
    queue = list(budgeted_fn_names)
    for _ in range(len(fn_map) * 2 + 4):
        if not queue:
            break
        curr = queue.pop()
        for fn_ast in fn_map.get(curr) or []:
            for sub in ast.walk(fn_ast):
                budgeted_nodes.add(id(sub))
                if isinstance(sub, ast.Call):
                    callee = _call_name(sub.func)
                    if callee in fn_map and callee not in budgeted_fn_names:
                        budgeted_fn_names.add(callee)
                        queue.append(callee)

    issues: list[dict[str, Any]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and _call_name(node.func) in {"agent", "parallel", "pipeline"}:
            if id(node) not in budgeted_nodes:
                issues.append({
                    "line": node.lineno,
                    "rule": "P10-R3",
                    "message": f"Workflow '{_call_name(node.func)}()' call executes outside any with_budget(...) scope",
                })
    return issues


def _count_guard_statements(scope_node: ast.AST) -> int:
    guards = 0
    for sub in ast.walk(scope_node):
        if isinstance(sub, (ast.Assert, ast.Raise)):
            guards += 1
        elif isinstance(sub, ast.Call) and _call_name(sub.func) in {"check_stop_reason", "estimate_dry_run", "validate_schema"}:
            guards += 1
        elif isinstance(sub, ast.Attribute) and sub.attr == "stop_reason":
            guards += 1
    return guards


def _check_exceptions(tree: ast.AST) -> list[dict[str, Any]]:
    issues: list[dict[str, Any]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Try):
            continue
        wraps_budget = any(isinstance(sub, ast.Call) and _call_name(sub.func) == "with_budget" for stmt in node.body for sub in ast.walk(stmt))
        saw_budget_exceeded = False
        for h in node.handlers:
            reraises = any(isinstance(sub, ast.Raise) for sub in ast.walk(h))
            if h.type is None:
                if not reraises:
                    issues.append({"line": h.lineno, "rule": "P10-R6", "message": "Bare 'except:' swallows CancelledError/BudgetExceeded without re-raising"})
                continue
            names = {_call_name(e) for e in (h.type.elts if isinstance(h.type, ast.Tuple) else [h.type])}
            if "BudgetExceeded" in names:
                if not reraises:
                    issues.append({"line": h.lineno, "rule": "P10-R6", "message": "Handler catching BudgetExceeded must re-raise"})
                else:
                    saw_budget_exceeded = True
            if (names & CANCEL_EXCEPT_NAMES) and not reraises:
                issues.append({"line": h.lineno, "rule": "P10-R6", "message": f"Handler catching {sorted(names & CANCEL_EXCEPT_NAMES)} must re-raise"})
            if wraps_budget and "Exception" in names and not saw_budget_exceeded and not reraises:
                issues.append({"line": h.lineno, "rule": "P10-R6", "message": "'except Exception' around with_budget() must be preceded by 'except BudgetExceeded: raise'"})
    return issues


def _check_returns_and_schemas(tree: ast.AST, is_workflow: bool) -> list[dict[str, Any]]:
    issues: list[dict[str, Any]] = []
    parent_map: dict[int, ast.AST] = {
        id(child): parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)
    }
    promise_factory_fns: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            fn_name = _call_name(node.func)
            if fn_name == "with_budget" and node.args and isinstance(node.args[0], ast.Name):
                promise_factory_fns.add(node.args[0].id)
            elif fn_name in {"parallel", "pipeline"} and len(node.args) >= 2 and isinstance(node.args[1], ast.Name):
                promise_factory_fns.add(node.args[1].id)

    def _is_consumed_promise(call_node: ast.Call) -> bool:
        parent = parent_map.get(id(call_node))
        if isinstance(parent, ast.Await):
            return True
        if isinstance(parent, ast.Lambda) and parent.body is call_node:
            lp = parent_map.get(id(parent))
            if isinstance(lp, ast.Call) and _call_name(lp.func) in {"with_budget", "parallel", "pipeline"}:
                return True
        if isinstance(parent, ast.Return) and parent.value is call_node:
            cur: ast.AST | None = parent
            for _ in range(32):
                cur = parent_map.get(id(cur)) if cur is not None else None
                if cur is None or isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    break
            if isinstance(cur, ast.FunctionDef) and cur.name in promise_factory_fns:
                return True
        return False

    agent_handles_without_schema: set[str] = set()
    agent_handles_all: dict[str, int] = {}
    agent_handles_used: set[str] = set()
    has_chat_call = False
    has_stop_check = False

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            if isinstance(node.value, ast.Call) and _call_name(node.value.func) == "agent":
                hname = node.targets[0].id
                agent_handles_all[hname] = node.lineno
                kws = _kw_map(node.value)
                has_schema = len(node.value.args) >= 2 or not _is_none_const(kws.get("schema"))
                if not has_schema:
                    agent_handles_without_schema.add(hname)
        elif isinstance(node, ast.Await) and isinstance(node.value, ast.Name):
            agent_handles_used.add(node.value.id)
        elif isinstance(node, ast.Expr):
            val = node.value.value if isinstance(node.value, ast.Await) else node.value
            if isinstance(val, ast.Call):
                cname = _call_name(val.func)
                if cname in {"chat", "agent", *agent_handles_all}:
                    issues.append({"line": node.lineno, "rule": "P10-R7", "message": f"Return value of '{cname}(...)' must not be discarded"})

    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr == "stop_reason":
            has_stop_check = True
        elif isinstance(node, ast.Call):
            cname = _call_name(node.func)
            if cname == "check_stop_reason":
                has_stop_check = True
            elif cname == "chat" and isinstance(node.func, ast.Attribute):
                has_chat_call = True
            elif is_workflow and cname in {"with_budget", "parallel", "pipeline"}:
                if not _is_consumed_promise(node):
                    issues.append({
                        "line": node.lineno,
                        "rule": "P10-R7",
                        "message": f"Workflow '{cname}(...)' returns an awaitable/promise and must be awaited",
                    })
            elif is_workflow and cname == "agent":
                parent = parent_map.get(id(node))
                is_handle_assign = isinstance(parent, ast.Assign) and len(parent.targets) == 1 and isinstance(parent.targets[0], ast.Name) and parent.value is node
                kws = _kw_map(node)
                has_schema = len(node.args) >= 2 or not _is_none_const(kws.get("schema"))
                if not has_schema and not is_handle_assign:
                    issues.append({"line": node.lineno, "rule": "P10-R7", "message": "Single-use workflow agent() call requires positional or keyword schema"})
                if not is_handle_assign and not _is_consumed_promise(node):
                    issues.append({
                        "line": node.lineno,
                        "rule": "P10-R7",
                        "message": "Workflow 'agent(...)' call is never awaited and not returned directly to parallel/pipeline/with_budget",
                    })
            elif is_workflow and cname in agent_handles_all:
                agent_handles_used.add(cname)
                if cname in agent_handles_without_schema:
                    kws = _kw_map(node)
                    has_schema = len(node.args) >= 2 or not _is_none_const(kws.get("schema"))
                    if not has_schema:
                        issues.append({"line": node.lineno, "rule": "P10-R7", "message": f"Turn call on handle '{cname}(...)' requires schema"})
                if not _is_consumed_promise(node):
                    issues.append({
                        "line": node.lineno,
                        "rule": "P10-R7",
                        "message": f"Turn call on agent handle '{cname}(...)' returns a lazy promise and must be awaited",
                    })

    if is_workflow:
        for hname, hline in agent_handles_all.items():
            if hname not in agent_handles_used:
                issues.append({
                    "line": hline,
                    "rule": "P10-R7",
                    "message": f"Agent handle '{hname}' created via agent() is never awaited or called",
                })

    if has_chat_call and not has_stop_check:
        issues.append({"line": 1, "rule": "P10-R7", "message": "Agent .chat() used without inspecting response.stop_reason or check_stop_reason()"})
    return issues


def _resolve_local_import_files(tree: ast.AST, base_dir: Path) -> list[Path]:
    found: list[Path] = []
    for node in ast.walk(tree):
        candidates: list[Path] = []
        if isinstance(node, ast.Import):
            for al in node.names:
                rel = base_dir.joinpath(*al.name.split("."))
                candidates.extend([rel.with_suffix(".py"), rel / "__init__.py"])
        elif isinstance(node, ast.ImportFrom):
            anchor = base_dir
            for _ in range(max(0, (node.level or 0) - 1)):
                anchor = anchor.parent
            pkg = anchor.joinpath(*node.module.split(".")) if node.module else anchor
            candidates.extend([pkg.with_suffix(".py"), pkg / "__init__.py"])
            for al in node.names:
                if al.name != "*":
                    sub = pkg / al.name
                    candidates.extend([sub.with_suffix(".py"), sub / "__init__.py"])
        for cand in candidates:
            if cand.is_file() and cand.resolve() not in found:
                found.append(cand.resolve())
    return found


def lint_python_source(
    source: str,
    filename: str = "<inline>",
    force: bool = False,
    workflow_mode: bool = False,
    allow_dev_policy: bool = False,
    base_dir: Path | None = None,
    _depth: int = 0,
) -> dict[str, Any]:
    try:
        tree = ast.parse(source, filename=filename)
    except SyntaxError as exc:
        if not (force or workflow_mode):
            orch_hints = (
                "antigravity",
                "LocalAgentConfig",
                "LiteRTAgentConfig",
                "LocalOpenAIAgentConfig",
                "BudgetConfig",
                "with_budget",
                "run_workflow",
                "invoke_subagent",
                "start_subagent",
            )
            if not any(h in source for h in orch_hints):
                return {"checked": False, "ok": True, "violations": []}
        return {
            "checked": True,
            "ok": False,
            "violations": [{"file": filename, "line": exc.lineno or 1, "rule": "P10-SYNTAX", "message": str(exc)}],
        }

    is_orch, is_wf = _detect_orchestration_tree(tree, workflow_mode=workflow_mode)
    violations: list[dict[str, Any]] = []

    if base_dir is not None and _depth < 3:
        for imp_file in _resolve_local_import_files(tree, base_dir):
            if imp_file.as_posix() == filename:
                continue
            sub_rep = lint_python_source(
                imp_file.read_text(encoding="utf-8", errors="ignore"),
                filename=imp_file.as_posix(),
                force=False,
                allow_dev_policy=allow_dev_policy,
                base_dir=imp_file.parent,
                _depth=_depth + 1,
            )
            if sub_rep["checked"]:
                is_orch = True
                violations.extend(sub_rep["violations"])

    if not (force or is_orch):
        return {"checked": False, "ok": True, "violations": []}

    lines = source.splitlines()
    for v in _check_recursion(tree):
        violations.append({"file": filename, **v})

    int_consts = _collect_int_constants(tree)
    bounded_vars = _collect_bounded_vars(tree, int_consts)
    fn_defs: dict[str, ast.AST] = {
        n.name: n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    saw_with_budget = False
    saw_wf_work = False

    imported_itertools_unbounded: set[str] = set()
    itertools_aliases: set[str] = set()
    for imp in ast.walk(tree):
        if isinstance(imp, ast.Import):
            for alias in imp.names:
                if alias.name == "itertools":
                    itertools_aliases.add(alias.asname or "itertools")
        elif isinstance(imp, ast.ImportFrom) and imp.module == "itertools":
            for alias in imp.names:
                if alias.name in {"count", "cycle"}:
                    imported_itertools_unbounded.add(alias.asname or alias.name)

    for node in ast.walk(tree):
        if isinstance(node, ast.While):
            violations.append({"file": filename, "line": node.lineno, "rule": "P10-R2", "message": "Unbounded 'while' prohibited in orchestration code; use 'for _ in range(MAX_STEPS)'"})
        elif isinstance(node, ast.Call):
            cname = _call_name(node.func)
            full_name = _full_attr_name(node.func)
            is_unbounded_iter = (
                full_name in {f"{a}.count" for a in itertools_aliases} | {f"{a}.cycle" for a in itertools_aliases}
                or (isinstance(node.func, ast.Name) and node.func.id in imported_itertools_unbounded)
            )
            if is_unbounded_iter:
                violations.append({"file": filename, "line": node.lineno, "rule": "P10-R2", "message": f"Unbounded iterator '{full_name}' prohibited"})
            if cname in DYNAMIC_EXEC_CALLS:
                violations.append({"file": filename, "line": node.lineno, "rule": "P10-R8", "message": f"Dynamic code execution '{cname}()' prohibited"})
            if not allow_dev_policy and cname == "allow_all":
                violations.append({"file": filename, "line": node.lineno, "rule": "P10-R8", "message": "policy.allow_all() prohibited in P10 orchestration scripts"})
            if cname in SDK_CONFIG_CLASSES:
                for v in _check_sdk_config_call(node, allow_dev_policy, int_consts):
                    violations.append({"file": filename, **v})
            if cname == "with_budget":
                saw_with_budget = True
                for v in _check_with_budget_call(node, int_consts, fn_defs):
                    violations.append({"file": filename, **v})
            if cname in {"agent", "parallel", "pipeline"} and (is_wf or workflow_mode):
                saw_wf_work = True
            if cname in {"parallel", "pipeline"} and node.args:
                if not _is_bounded_fanout_expr(node.args[0], bounded_vars, int_consts):
                    violations.append({
                        "file": filename,
                        "line": node.lineno,
                        "rule": "P10-R4",
                        "message": f"{cname}(items, ...) requires constant-bounded slice items[:N] (1<=N<=16), literal <=16, or clamp_fanout(..., N<=16)",
                    })

    if (is_wf or workflow_mode) and saw_wf_work:
        if not saw_with_budget:
            violations.append({"file": filename, "line": 1, "rule": "P10-R3", "message": "Workflow agent/parallel/pipeline script missing mandatory with_budget(...) envelope"})
        else:
            for v in _check_unbudgeted_workflow_calls(tree):
                violations.append({"file": filename, **v})

    entry_checked = False
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            code_lines = _count_code_lines(lines, node)
            if code_lines > 60:
                violations.append({"file": filename, "line": node.lineno, "rule": "P10-R5", "message": f"Function '{node.name}' has {code_lines} code lines (> 60 limit)"})
            is_entry = any(
                isinstance(sub, ast.Call) and _call_name(sub.func) in {"Agent", "with_budget", "chat"}
                for sub in ast.walk(node)
            )
            if is_entry:
                entry_checked = True
                if _count_guard_statements(node) < 2:
                    violations.append({"file": filename, "line": node.lineno, "rule": "P10-R5", "message": f"Orchestration entry function '{node.name}' requires >= 2 assertion/validation checks"})

    if not entry_checked and (saw_with_budget or workflow_mode):
        if _count_guard_statements(tree) < 2:
            violations.append({"file": filename, "line": 1, "rule": "P10-R5", "message": "Top-level orchestration workflow requires >= 2 assertion/validation checks"})

    for v in _check_exceptions(tree):
        violations.append({"file": filename, **v})
    for v in _check_returns_and_schemas(tree, is_workflow=(is_wf or workflow_mode)):
        violations.append({"file": filename, **v})

    dedup: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, int, str, str]] = set()
    for item in violations:
        key = (str(item["file"]), int(item["line"]), str(item["rule"]), str(item["message"]))
        if key not in seen_keys:
            seen_keys.add(key)
            dedup.append(item)
    return {"checked": True, "ok": len(dedup) == 0, "violations": dedup}


def lint_file(path: Path, force: bool = False, workflow_mode: bool = False, allow_dev_policy: bool = False) -> dict[str, Any]:
    if not path.is_file():
        return {"checked": True, "ok": False, "violations": [{"file": path.as_posix(), "line": 1, "rule": "P10-IO", "message": "File not found"}]}
    src = path.read_text(encoding="utf-8")
    return lint_python_source(
        src,
        filename=path.as_posix(),
        force=force,
        workflow_mode=workflow_mode,
        allow_dev_policy=allow_dev_policy,
        base_dir=path.resolve().parent,
    )


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="NASA JPL Power-of-10 AST linter for AI orchestration code")
    p.add_argument("path", nargs="?", help="Path to Python script (or omit with --stdin)")
    p.add_argument("--stdin", action="store_true", help="Read Python source from stdin")
    p.add_argument("--force", action="store_true", help="Force P10 linting regardless of imports")
    p.add_argument("--workflow", action="store_true", help="Lint as a run_workflow script")
    p.add_argument("--allow-dev-policy", action="store_true", help="Permit policy.allow_all() for local dev tests")
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)

    if args.stdin:
        rep = lint_python_source(
            sys.stdin.read(),
            filename="<stdin>",
            force=True,
            workflow_mode=args.workflow,
            allow_dev_policy=args.allow_dev_policy,
        )
    elif args.path:
        rep = lint_file(
            Path(args.path),
            force=args.force,
            workflow_mode=args.workflow,
            allow_dev_policy=args.allow_dev_policy,
        )
    else:
        p.error("Provide a file path or --stdin")
        return 2

    if args.json:
        print(json.dumps(rep, indent=2))
    else:
        if rep["ok"]:
            status = "P10 verified" if rep["checked"] else "Skipped (non-orchestration script)"
            print(f"OK: {status}.")
        else:
            for v in rep["violations"]:
                print(f"{v['file']}:{v['line']}: {v['rule']}: {v['message']}")
    return 0 if rep["ok"] else 2


if __name__ == "__main__":
    sys.exit(main())
