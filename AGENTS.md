# Epistemic Harness (`AGENTS.md`)

Follow the canonical behavioral rules in [`rules/AGENTS.md`](rules/AGENTS.md) and load workflows on demand from `skills/` (`in-house-build`, `cleanroom-ship`, `epistemic-vault`, `p10-orchestration`).

- **In-House Development**: Activate `skills/in-house-build/SKILL.md` inside private dev chats (`.epistemic/` memory, Analogy De-Literalization, `scripts/model_allocator.py`, `scripts/changelist_ledger.py`, zero-collision `egm` composition).
- **Cleanroom Public Ship**: Run `python scripts/cleanroom_audit.py export --src <inhouse> --dst <staging> --handoff-out <scratch/handoff_ship.json>`, then open a fresh release chat using `skills/cleanroom-ship/SKILL.md`.
- **Cross-Harness Guide**: See [`docs/harnesses.md`](docs/harnesses.md) for Antigravity, Claude Code, OpenAI Codex, Cursor, and IDE MCP setup.
