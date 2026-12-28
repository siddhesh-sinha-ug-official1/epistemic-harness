# Per-Message Read-Do Wrapper & Vault Canvas Template (`02_per_message_wrapper.md`)

In long browser chats (20+ turns) where middle-window attention decays, prepend or append the 3-line **Per-Message Read-Do Footer** below (via a text-expander snippet like `;eph`), and keep one side-pane **Canvas / Artifact** holding the Vault template underneath.

---

## 1. Zero-Friction Per-Message Footer Snippet (Optional Recency Anchor)

```text
---
[READ-DO]: 1) Emit [TLB_LOOKUP] against Vault aliases first. 2) Unless prefixed [fast] or confirming a pending Backbrief, emit [BACKBRIEF_ACK] (intent + unfilled assumptions + target scope) and pause for go-ahead. 3) Verify claims via primary sources; emit [TENSION_CHECK] on weight/source conflicts, [DECISION_COMMIT] on dilemmas, and [P10_CHECK] on orchestration code.
```

*(Prefix trivial 1-line prompts with `[fast]` to bypass the Backbrief pause.)*

---

## 2. Starter Canvas / Artifact Vault Template (`VAULT_SNAPSHOT.md`)

Create one Canvas/Artifact with this template so the model updates it in place across turns—and paste it into Turn 1 of a fresh chat instead of relying on lossy auto-compaction:

```markdown
# Epistemic Vault Snapshot

## Active Shift-Handoff State
- **Current Objective**: [1-2 lines]
- **Approved Backbrief**: [None | Summary]
- **Open Tensions / Questions**: [None | List]

## L1 Atlas (TLB Alias Index — Max 64 Active Entries)
| ID | Term | Aliases | Status | Summary |
| :--- | :--- | :--- | :--- | :--- |
| SRC-001 | Example Source | alias1, acronym2 | VALID | Verified claim summary + URL |

## Negative-Result Registry (Known Dead Ends)
- `NEG-001`: [Rejected option] — [Concrete technical failure reason]

## Verbatim Source Cards (`raw/`)
### SRC-001 — [Title] (`VALID`)
- **URI**: [Exact URL or file citation]
- **Prior**: [1-line unverified expectation]
- **Verbatim Quote**: "[Exact text span]"
- **Tension**: `ALIGNED | TEMPORAL_UPDATE | SOURCE_CONFLICT | PREMISE_CONFLICT`

## Decision Log (`decisions/`)
### DEC-001 — [Dilemma Title] (`VALID`)
- **Dilemma**: [...]
- **Rejected**: Option A (reason); Option B (reason)
- **Selected**: Option C (`[[SRC-001]]`)
- **Stopping Criteria**: [Further options checked & why exploration stopped]
```
