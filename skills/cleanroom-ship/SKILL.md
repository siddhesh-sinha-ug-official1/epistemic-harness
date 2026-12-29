---
name: cleanroom-ship
description: >-
  Mode 2 (Cleanroom Public Ship & GitHub Release): Runs in a SEPARATE fresh
  release chat with zero in-house build history to scrub private/personal
  artifacts (.epistemic/, workstation paths, chat UUIDs, review notes, secrets),
  run 0-token AST/license/hygiene gates (cleanroom_audit.py), verify Product Soul
  and end-user UX/distributables, validate a cold fresh clone + live remote CI,
  and require explicit "Push/Release Go" before any external push or deploy.
---

# Cleanroom Public Ship Mode (Mode 2 — Separate Release Chat)

> **Complexity Contract** — *When to skip:* internal/local-only commits not pushed publicly. *Expected overhead:* medium (0-token audit + cold-stage tests + 1 bounded red-team). *Lightweight fallback:* run `cleanroom_audit.py audit --profile public-release --run-ruff` standalone for quick hygiene checks.

Run this workflow in a **fresh, isolated release chat** whenever publishing an in-house project to GitHub, a package registry, or external users. Treat the in-house workspace as **dirty untrusted input** until every zero-token and cold-audit gate passes.

## 1. Cleanroom Export Boundary & Zero-Token Gatekeeper (Mandatory First Step)
Never push directly from an in-house directory containing `.epistemic/` or internal review artifacts (and never let active `.epistemic/` Stop hooks re-contaminate the release tree). If starting from an in-house workspace, first stage a clean copy strictly outside the source tree:

```powershell
python "<plugin_dir>/scripts/cleanroom_audit.py" export --src "<inhouse_dir>" --dst "<clean_staging_dir>" --handoff-out "<outside_scratch>/handoff_ship.json"
python "<plugin_dir>/scripts/cleanroom_audit.py" --root "<clean_staging_dir>" --profile public-release --run-ruff
```

Resolve **100% of `P0` and `P1` findings** before spending LLM tokens on prose or review:
- **Zero Private / In-House Leakage (Working Tree + Git History)**: No `.epistemic/` directory, no `goldfish_review_report.md`, `ARCHITECTURE_SPEC.md`, `learning_proposal.md`, backup folders, workstation home paths (`<USER_HOME_PATH>`, custom local drive letters, backslash or forward-slash), internal conversation UUIDs, `.env*`/`*.pem`/`*.key` credential files, or leaked historical paths in `.git` history (`CLN-GIT-HISTORY-LEAK`).
- **Zero Lying Verifiers or Placeholders**: Zero Lean `sorry`/`admit`, zero silently skipped tests, zero mock-only "green" demos.
- **Clean ASTs & Supply Chain**: Valid Python AST (`ruff` clean if Python), valid PowerShell AST (`Parser::ParseFile` on every `.ps1`), valid JSON/XML manifests, canonical verbatim `LICENSE` + third-party SPDX `NOTICE`, and 40-char SHA-pinned GitHub Actions (`uses: owner/repo@<sha40>`).

## 2. Cleanroom Export Boundary (Keep In-House History Private)
- Export ONLY the explicit public-manifest allowlist into a clean release branch, worktree, or staging directory (never commit `.epistemic/`, `scratch/`, or raw session artifacts into Git history).
- Verify Git author/email hygiene (e.g., GitHub `noreply` address if desired) and spotless `git status`.

## 3. Product Craft, Soul & End-User Distribution Audit
1. **De-Slop Without Flattening Product Soul**:
   - Strip AI clichés (generic `ColorScheme.fromSeed` defaults, boastful engineering badges, hype/fluff, leaked planning notes, internal developer jargon like `"V calendar"` in end-user UI).
   - **Preserve Intentional Product Soul** recorded in the handoff manifest — never overwrite deliberate brand/visual identity with generic minimalism.
2. **Primary-Source Domain Data Audit**:
   - Verify every shipped constant, institutional preset, threshold, or external claim against a cited primary source (using a low-cost policy-eligible extraction model — never `inherit` or denied legacy/Flash models).
3. **End-User Distribution Parity**:
   - For public apps/tools, verify end-user installability (clickable installer/binary/package, updater or clear upgrade path, feedback/issue link, `SHA256SUMS.txt` for binary releases) — not dev-only local scripts.
4. **Concise Human Docs Written Once**:
   - Crisp `README.md` (clear value prop, exact runnable Quick Start, honest constraints — no wall-of-text bloat) and present-tense `docs/ARCHITECTURE.md` (zero internal chat/review baggage).

## 4. Cold Fresh-Clone Smoke Test & Non-Self Red-Team
1. **Fresh-Clone Smoke Audit** *(cheapest calibrated execution model)*: Clone or copy to an isolated temp directory with clean environment/PATH and run the exact Quick Start, launchers, build, and test commands from `README.md`.
2. **Single Bounded Cold Red-Team** *(isolated non-self reviewer — use `egm` or a distinct model family, never `type="self"` on the parent model; cap at `<= 2` rounds)*:
   - Check security/path-traversal (`%5c`, `../`), OS/driver/anti-cheat policy compliance, license consistency, and user-facing clarity.
   - Patch verified `P0/P1` findings and re-run `cleanroom_audit.py` + affected tests.

## 5. Human-Gated Ship, Live Remote CI & Safe Teardown
1. **GATE — `"Push/Release Go"` (HARD STOP)**: Present a concise 3-bullet TL;DR + audit table (`cleanroom_audit.py`, tests, cold-clone smoke, red-team) and **STOP** before running `git push`, tagging, publishing packages, or deploying.
2. **Verify Live Remote CI (Never Fake-Green)**: After `"Push/Release Go"`, watch remote GitHub Actions / release workflows (`<= 15 min` timeout) until **100% green (`0` errors/warnings)** and verify uploaded release assets/checksums.
3. **Deterministic PID-Tree Safe Teardown**:
   - Terminate all spawned preview servers, subagents, and background tasks via tracked PIDs (`taskkill /F /T /PID <pid>` on Windows; `kill -- -<pgid>` on POSIX — never by broad image name).
   - Delete ONLY the dedicated temporary staging/scratch directory (never pre-existing user files), confirm clean `git status`, and declare `SHIPPED`.
