# Documentation Index — `simply_hook_executor`

All durable repository documentation lives under `docs/` (only `README.md` and `AGENT.MD` stay at the repository root; zero working/scratch `.md` files are committed in Git).

## Quick Orientation by Role

| Role | Start with | Purpose |
| :--- | :--- | :--- |
| **Operators & Users** | [README.md](../README.md) · [specs/GOALS.md](specs/GOALS.md) · [../.agents/skills/use-hook-executor/SKILL.md](../.agents/skills/use-hook-executor/SKILL.md) | Overview, mission, network placement, and API/CLI skill |
| **Planner / Spec Auditor** | [specs/FEATURES.md](specs/FEATURES.md) · [specs/GOALS.md](specs/GOALS.md) | Active `REQ-XXX` requirement catalog, Gherkin acceptance scenarios, and trust boundaries |
| **Backend Architects & Devs** | [../AGENT.MD](../AGENT.MD) · [contracts/API_REFERENCE.md](contracts/API_REFERENCE.md) · [contracts/RBAC_MODEL.md](contracts/RBAC_MODEL.md) · [architecture/FILE_MAP.MD](architecture/FILE_MAP.MD) | Rust/Axum architecture, endpoint contracts, normative RBAC rules, and module map |
| **Database Engineers** | [contracts/SCHEMA.MD](contracts/SCHEMA.MD) · [contracts/RBAC_MODEL.md](contracts/RBAC_MODEL.md) | SQL-agnostic SeaORM migrations, tables, indexes, and master uniqueness constraints |
| **Frontend Architects & Devs** | [contracts/UI_CONTRACT.md](contracts/UI_CONTRACT.md) · [contracts/API_REFERENCE.md](contracts/API_REFERENCE.md) | Breeze Dark theme, header `.identity-pill`, DOM IDs, subpath safety, and responsiveness |
| **QA / Black-Box Verifiers** | [specs/FEATURES.md](specs/FEATURES.md) · [contracts/API_REFERENCE.md](contracts/API_REFERENCE.md) · [contracts/UI_CONTRACT.md](contracts/UI_CONTRACT.md) | Black-box `REQ-XXX` verification inputs (`tests_blackbox/`, `scripts/verify_req_traceability.sh`) |

## Complete `docs/` Inventory

- [specs/GOALS.md](specs/GOALS.md) — Core goals, non-goals, local/SSH execution boundaries, and network placement.
- [specs/FEATURES.md](specs/FEATURES.md) — Normative STDD `REQ-001`..`REQ-015` specification and Gherkin acceptance scenarios.
- [contracts/API_REFERENCE.md](contracts/API_REFERENCE.md) — Exhaustive HTTP API contract, auth postures (`CANONICAL_V1`, `API_KEY_ONLY`, `HMAC_ONLY`, `NONE`), and error envelopes.
- [contracts/SCHEMA.MD](contracts/SCHEMA.MD) — Database schema, SeaORM entities, migrations, FK behaviors, and indexes.
- [contracts/RBAC_MODEL.md](contracts/RBAC_MODEL.md) — Byte-identical normative authorization & RBAC specification shared with `simply_ip_vault`.
- [contracts/UI_CONTRACT.md](contracts/UI_CONTRACT.md) — Breeze Dark Vanilla HTML/CSS/JS SPA contract, DOM IDs, and viewport/accessibility invariants.
- [architecture/FILE_MAP.MD](architecture/FILE_MAP.MD) — Module-by-module source map, test suite inventory, and ownership boundaries.
