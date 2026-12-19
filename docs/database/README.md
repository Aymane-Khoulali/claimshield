# ClaimShield — Database design documentation

**Final implementation:** [Final physical entity-relationship model and data dictionary](final-physical-schema.md) · [Editable final ERD](diagrams/claimshield-erd-final.drawio) · [Classification, ownership, CIA and threat analysis](data-classification.md). The original November review materials below are retained as design history, not as the final physical schema.

---

# ClaimShield — Revised Database Design Review Package

**Version:** 2.1 · 9 November 2026 (coordination edits to Asaad’s v2 design)  
**Audience:** Aymane and the ClaimShield team / Asaad's Issue #3 deliverables  
**Status:** Review drafts, not executable MySQL schema.

## Files

| File | Purpose |
|---|---|
| `database-design.md` | Updated logical schema, all columns/types, PK/FK/UQ/cardinality register, one-active-role & assignment constraints, terminal workflow, MVP/optional split and review checklist |
| `claimshield-erd.drawio` | Editable diagrams.net **4-tab** ERD with crow's-foot connectors |
| `claimshield-erd.png` | Insurance core: customers → policies → claims ← statuses |
| `claimshield-erd-workflow.png` | Active adjuster assignments, assessments, documents and status history |
| `claimshield-erd-access.png` | Identity and application RBAC with optional role-permission catalogue |
| `claimshield-erd-logging-draft.png` | **Provisional** audit/security logging relationships for Heba alignment |
| `data-classification.md` | Sensitive data classification, CIA analysis, STRIDE-style threat model, must-have vs optional controls and validation plan |

## Review decisions applied

1. Crow's-foot 1 / 0..1 / 0..M cardinalities split across readable ERD tabs.
2. **One active role per user** via historical `user_roles` with `revoked_at` + generated unique `active_user_id`.
3. **One active adjuster per claim** via historical `claim_assignments` with `unassigned_at` + generated unique `active_claim_id`.
4. `APPROVED` / `REJECTED` are **terminal**, with no reopen/withdrawal in V1.
5. `audit_logs` / `security_events` are **pending Heba**; do not finalize their SQL yet.
6. Essential V1 schema/functions separated from optional advanced features.
7. **Coordination update (Aymane):** Correct assessment versions are appended while `RECOMMENDED` and before final decision; `permissions` and `role_permissions` are **deferred beyond V1**, retained in the ERD solely as a future extension. Issue reference corrected to #3.

## How to review

Open `claimshield-erd.drawio` in diagrams.net and select each tab. The PNGs are convenient WhatsApp previews. Review §4 of `database-design.md` for the full FK register, including actor FKs abbreviated in the diagrams. Please approve the ERD and open questions **before** writing or executing any MySQL schema.

**Authorship:** Original v2 architecture, diagrams and analysis by Asaad; narrow coordination edits to these Markdown files by Aymane. ERD drawings/PNG previews remain Asaad’s original v2 and show the optional future RBAC catalogue.

**Not included by design:** `CREATE TABLE` SQL, migrations, database seeding, executed tests, or claims that a MySQL 8.4 deployment has been validated.
