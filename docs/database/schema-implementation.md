# ClaimShield — Phase 2A: Core MySQL Database Implementation

> **Historical phase record.** The implemented schema and final ERD are documented in [Final physical schema](final-physical-schema.md). November draft language and original approval/evidence records below are preserved for provenance and do not describe outstanding implementation work.

**Owner:** Asaad — Database Design & Data Protection (Issue #2)
**Target:** MySQL **8.4** / InnoDB / `utf8mb4_0900_ai_ci`
**Scope:** core tables, fictional fixture data, relational verification
**Status:** **MySQL 8.4.13 schema, seed data, and 21/21 constraint checks validated in Asaad’s disposable local database on 18 November 2026; final ERD sign-off pending**
**Source review package:** `claimshield-review-deliverables-v2(1).zip`, version **2.0**, 8 November 2026.

> **Design reconciliation updated:** The approved v2.1 coordination document dated 9 November 2026 confirms that ERD diagrams were unchanged from v2.0, but assessment-correction and permissions-catalogue scope were clarified. Aymane separately approved retaining the optional permissions tables and strengthening the assessment/assignment FK. Design reconciliation was initially documentation-level; Asaad subsequently executed the SQL on MySQL 8.4.13 and recorded 21 PASS / 0 FAIL. Final four-tab ERD sign-off remains pending. See `docs/database/v2.1-reconciliation.md`.

## 1. Included files

| File | Purpose |
| --- | --- |
| `database/schema.sql` | Builds core tables, constraints, indexes, generated active-row keys. Does not create or drop a database. |
| `database/seeds.sql` | Loads **fictional** roles, users, customers, policies, claims, assignment history, versioned assessments, document metadata and status history. |
| `database/verify_constraints.sql` | Attempts rejected/allowed operations in a **rolled-back transaction**, checks fixture integrity, and prints PASS/FAIL results. |
| `docs/database/schema-implementation.md` | This guide: setup, verification, boundaries and coordination decisions. |

**Not included:** Heba's `audit_logs`, `security_events`, logging triggers, runtime user grants, PHP controllers/services, production data, backup/restore or incident simulation.

## 2. Safely create a disposable MySQL 8.4 database

Use a local MySQL 8.4 instance where you are authorized to create schemas. **Never run these scripts on an existing or production database.** The verification procedure **requires** the exact database name `claimshield_phase2a_test` as a guard. The schema and seed scripts are intended for a newly created, empty database; they are **not** repeatable migrations.

From the project root in a shell that supports stdin redirection (e.g. Linux/macOS shell or Windows **Command Prompt**):

```bash
mysql --version
mysql -u root -p -e "CREATE DATABASE claimshield_phase2a_test CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;"
mysql --default-character-set=utf8mb4 -u root -p claimshield_phase2a_test < database/schema.sql
mysql --default-character-set=utf8mb4 -u root -p claimshield_phase2a_test < database/seeds.sql
mysql --default-character-set=utf8mb4 -u root -p claimshield_phase2a_test < database/verify_constraints.sql
```

The `root` login above is for a **local throwaway lab only**. Prefer an authorized schema/migration user with the necessary privileges; **never use root credentials in PHP**. In MySQL Workbench, select `claimshield_phase2a_test` as the default schema, then run the three `.sql` files in the same order. The verification script needs `CREATE ROUTINE` (and permission to drop its own helper routine).

For additional manual inspection:

```sql
USE claimshield_phase2a_test;
SHOW TABLES;
SHOW CREATE TABLE claims;
SHOW CREATE TABLE user_roles;
SHOW CREATE TABLE claim_assignments;
SELECT user_id, email, account_status FROM users ORDER BY user_id;
SELECT claim_id, claim_number, status_id, row_version FROM claims ORDER BY claim_id;
SELECT claim_id, assignment_id, assessor_user_id, assessment_version
  FROM claim_assessments ORDER BY claim_id, assessment_version;
```

In PHP, set the connection session time zone to UTC (`SET time_zone = '+00:00'`) and use PDO prepared statements. This ensures `CURRENT_TIMESTAMP(6)` values use UTC, as expected by the schema. Input email normalization and file hashing/content inspection are PHP responsibilities.

### Windows automated verification (recommended)

The supplied `scripts/run-phase2a-windows.ps1` performs all four steps on **the user's own Windows PC**: verifies the *server* is MySQL 8.4, refuses an already existing `claimshield_phase2a_test`, creates the disposable database, loads the three SQL scripts, and preserves the **complete** unmodified verification output in `evidence/phase2a/mysql84-verification.log`. It fails if the expected `21 / 21 / 0` summary and 21 PASS rows are not observed. Follow `evidence/phase2a/README-WINDOWS.txt` to set a local MySQL login path with `mysql_config_editor` and run the script.

**Execution update (18 November 2026):** Asaad ran the Windows verification workflow against a new disposable database on MySQL 8.4.13. The preserved local log reports successful schema/seed execution and 21 PASS / 0 FAIL. This document is being updated from that log; the integrator has not independently rerun the commands. Final ERD/SQL review remains required before merge.

## 3. Verified runtime results and test scope

**Recorded execution:** 18 November 2026, 19:56:45 UTC, MySQL **8.4.13**, `claimshield_phase2a_test` (disposable). `evidence/phase2a/mysql84-verification.log` reports `EXIT_CODE: 0` for database creation, schema, seeds and verification; **21 individual PASS records, 0 FAIL, FINAL_RESULT: PASS**. The result is evidence from Asaad's execution, not an independent second run. See the preserved log for each test name and observed/expected error code.

The validation verifies database constraint behavior and fixture consistency only. It does not establish full application authorization, immutable-history grants, valid business transitions, encryption, MFA, or audit-log completeness.

## 3.1 Verification procedure

`verify_constraints.sql` prints a result table and a final summary. **Observed in the retained MySQL execution log:** `total_tests = 21`, `passed = 21`, `failed = 0`. Future reruns should preserve their own results and must not be assumed to pass.

The tests include:

- **Expected MySQL 1452:** policy/customer mismatch, nonexistent policy customer, assessment referencing another claim's assignment, assessment by an adjuster who does not match the recorded assignment.
- **Expected MySQL 1062:** duplicate user email, duplicate active user role, duplicate active claim assignment, duplicate `(claim_id, assessment_version)`, duplicate document storage key.
- **Expected MySQL 3819:** invalid role revoke timing and an unsupported assessment recommendation (`MORE_INFO`).
- **Allowed and rolled back:** additional *ended* user role and *ended* assignment; an additional valid assessment version.
- **Read-only checks:** actual seed ownership, unique active roles/adjusters, two retained assessment versions on claim `303`, last status-history row matching each claim, and exactly five expected terminal/nonterminal status definitions.

The verification procedure invokes `ROLLBACK` for all test writes; test result rows reside in a session temporary in-memory table. The temporary table and helper procedure are then removed. Running this against a non-disposable schema is explicitly blocked.

### Fixture counts and representative cases

| Object | Seed count | Fixtures of interest |
| --- | ---: | --- |
| `users` | 8 | 2 customers, 2 adjusters, manager, admin, disabled user, pending unroled user |
| `roles` | 4 | CUSTOMER, ADJUSTER, MANAGER, ADMIN |
| `user_roles` | 8 | Jordan user `21` has an ended CUSTOMER role followed by an active ADJUSTER role |
| `customers` | 3 | customer `101` (Alice), `102` (Bob), one offline customer |
| `policies` | 3 | `201` Alice active, `202` Bob active, `203` Alice expired |
| `claim_statuses` | 5 | only APPROVED/REJECTED are terminal |
| `claims` | 5 | `301` submitted; `302` under review; `303` recommended; `304` approved; `305` rejected |
| `claim_assignments` | 5 | `303` previously Jordan `502`, now Casey `503`; `302` active Jordan `501` |
| `claim_assessments` | 4 | claim `303` keeps version 1 on assignment `502` and version 2 on `503` |
| `claim_documents` | 2 | invented metadata only; no file bytes or real attachments |
| `claim_status_history` | 16 | transitions for all 5 seeded claims, including recommendation→review→recommendation |
| `permissions`/`role_permissions` | 0 | Optional catalogue is created but not populated; PHP's reviewed role policy remains authoritative |

**Fixture-only login password:** `ClaimShieldDemo_2026!` for every fictional user. Each user has an **independently salted PHP bcrypt hash**, cost 12. These accounts and this shared test password are intentionally insecure as public fixtures and must **never be deployed or imported into production**. Password hashes are compatible with PHP `password_verify()`; never compare them as strings or log the submitted password.

### Authorization scenarios for Ghizlane (must be tested in PHP)

| Scenario | Identity / resource | Required application result |
| --- | --- | --- |
| Own claim read | Alice user `11` accesses claim `302` (customer `101`) | Allow, subject to endpoint policy |
| Cross-customer claim read | Alice user `11` accesses claim `303` (Bob customer `102`) | **403/deny**; no claim details exposed |
| Assigned adjuster review | Jordan user `21` accesses claim `302` | Allow permitted assessment path only |
| Unassigned adjuster review | Casey user `22` accesses claim `302` | **403/deny**, no write |
| Stale assignment | Jordan user `21` tries assessment of claim `303` after reassignment to Casey | **403/deny**, even though historical version 1 exists |
| Administrator decision | Taylor user `41` tries final decision on claim `303` | **403/deny**, despite ADMIN role |
| Terminal decision | Morgan manager `31` tries to move claim `304` from APPROVED back to review | **Reject**; no status/history mutation |
| Disabled login | Robin user `51`, who still has historical/current role information | **Deny** due to `account_status='disabled'` |
| Unroled login | Avery user `61` | **Deny**; no active application role |
| Ineligible policy submission | Alice user `11` targets expired policy `203` | **Reject** based on service eligibility policy |
| Wrong customer-policy link | Alice or Bob inserts a claim against another customer's policy | MySQL **1452** via composite FK; PHP should also deny earlier |

These are **test scenarios, not evidence that Ghizlane's tests have run**. Aymane/Ghizlane should assert status code, DB non-mutation, and expected Heba security event for denied actions once implemented.

## 4. Database-enforced guarantees vs application responsibilities

**Database guarantees:** PKs, FKs, unique business IDs, ownership consistency via `claims(policy_id, customer_id)` referencing `policies(policy_id, customer_id)`, single active-role and single active-adjuster uniqueness via generated nullable keys, positive/valid amounts and dates, unique version numbers, and assessment ↔ assignment/claim/assessor consistency. `ON DELETE RESTRICT` avoids cascade deletion of evidence.

**PHP must guarantee:** the active account has **exactly** one current role (DB only enforces *at most one*); assignments use an actual active `ADJUSTER`, are created by authorized `MANAGER` users and cannot be backdated abusively; only the **currently** assigned adjuster can assess; customer ownership of the authenticated caller; policy eligibility and currency; document authorization, content validation and private storage; legal status transitions (especially terminal APPROVED/REJECTED); active assessment required for final decisions; and atomic history/event operations.

Use a single transaction for each business operation. For concurrent decisions/assignments, lock the claim with `SELECT ... FOR UPDATE` or use an optimistic `row_version` compare-and-swap. Example of the latter, after policy checks, for an expected current status of RECOMMENDED (`3`):

```sql
UPDATE claims
SET status_id = 4, row_version = row_version + 1
WHERE claim_id = :claim_id
  AND row_version = :expected_row_version
  AND status_id = 3;
-- If ROW_COUNT() is 0: conflict, forbidden transition, or missing claim => rollback.
-- Insert appropriate claim_status_history row in same transaction before COMMIT.
```

The SQL above is a **PDO illustrative query** (`:name` placeholders are not valid literal expressions in a standalone MySQL console). The backend must verify the manager role, latest assessment assigned to the current adjuster, and other rules *before* updating. The schema deliberately has no workflow triggers, because the reviewed design assigned transition validation to the PHP service; **the database alone cannot prevent all illegal terminal transitions**. Do not claim otherwise in a demo.

`claim_assessments` and `claim_status_history` are *append-oriented*. The PHP runtime account should not be granted UPDATE/DELETE on these tables; a migration owner/DBA may still modify them. Likewise, only authorized code may change status catalogue entries. Row-level authorization is not supplied by MySQL FKs.

## 5. Decisions, differences and deferred items

1. **v2.1 reconciliation documented.** Approved v2.1 coordination changes concern append-only assessment corrections, deferring the dynamic permissions catalogue in V1, and Heba-owned logging; the ERD diagrams themselves were unchanged. PHP must implement legal status transitions and correct assessment-version behavior. See the reconciliation record for the subsequently approved exception retaining empty optional permissions tables.
2. **Approved extra DB invariant (Aymane confirmed).** The source v2.0 design requires `(assignment_id, claim_id)` consistency and assigns assessor match to PHP. This implementation additionally introduces `UNIQUE(assignment_id, claim_id, adjuster_user_id)` on assignments and a composite FK in `claim_assessments` so a mismatching `assessor_user_id` is rejected at the DB layer. This **does not** replace the active-assignment and role checks in PHP. Aymane explicitly confirmed this strengthening should be kept.
3. **Approved optional permission catalogue (Aymane confirmed).** The `permissions` and `role_permissions` tables were included from the draft ERD, but their rows are left empty. Aymane confirmed they should remain for now while the PHP four-role policy is authoritative for V1. The PHP policy must still be documented and tested.
4. **No logging schema defined.** `audit_logs` and `security_events` are Heba's responsibility. The present design avoids assuming final logging column names or triggers. Log tables must not be created under this phase's script.
5. **No destructive migration or resets.** `schema.sql` does not DROP or CREATE a database, and seeds are one-shot. Verify in a newly created `claimshield_phase2a_test` only. Migration and production grants belong to Aymane's integration planning.
6. **Data minimization.** Optional customer personal fields exist as nullable columns to match the draft; seeds use only fictional names/places. No date of birth, real contacts, actual document bytes or secrets are included.
7. **MySQL 8.4 runtime verified by Asaad.** His November 18 execution log records MySQL 8.4.13, successful schema and seed execution, and 21 PASS / 0 FAIL. No SQL source changes or fixes after the run are documented in the supplied evidence. Final ERD and PR review remain pending.

## 6. Handoff to Heba: minimal stable keys and open questions

The core tables expose stable `users.user_id`, `claims.claim_id`, `claim_assignments.assignment_id`, `claim_assessments.assessment_id`, `claim_documents.document_id`, and `claim_status_history.status_history_id` (`BIGINT UNSIGNED`), suitable for **agreed** FK targets. Application actors may be **NULL** in logging events (unauthenticated login failure or system activity). Avoid assuming a polymorphic `target_id` can use a single FK to all targets.

Before Heba writes `database/audit/audit_schema.sql`, agree on:

- Which event codes the **PHP application** emits vs which changes database triggers observe, avoiding duplicates.
- Nullable/optional actor identity, correlation/request ID, outcome, severity, target IDs and safe field allowlists.
- Passwords, session cookies, tokens, document contents and full claim narratives **must not** enter logs.
- A failed transaction **cannot be relied upon** to persist an event in an audit table written inside that same rolled-back transaction. Login failures/denials need an independent, durable application logging path.
- Least-privilege runtime grants and audit history integrity (no unrestricted UPDATE/DELETE from the app login).
- Retention, UTC policy, event name vocabulary, and an authorization view for administrators that does **not** grant claim-decision permissions.

**Aymane integration touchpoint:** after v2.1 confirmation, adapt PHP repositories/services to the exact core table/column names, use transactional history writes and request-scoped audit context after Heba finalizes the event contract.

## 7. Completion checklist

- [x] `schema.sql` authored with PK/FK/UQ/CHECK/indexes and generated active-role/assignment controls.
- [x] `seeds.sql` authored with invented data and PHP bcrypt password hashes.
- [x] `verify_constraints.sql` authored for 21 guarded tests and a rolled-back test transaction.
- [x] Installation and integration notes documented.
- [x] Reconcile documented **v2.1** coordination changes and follow-up approvals against Phase 2A SQL (documentation-level; no MySQL claims).
- [x] Execute on actual **MySQL 8.4.13** (Asaad local lab, 2026-11-18); log contains 21 PASS / 0 FAIL and successful schema/seed exits.
- [x] Aymane confirms optional permission catalogue and additional assessor FK should be retained.
- [ ] Complete final four-tab v2.1 ERD/SQL review and PR sign-off.
- [ ] Agree core-key and event contract with Heba; Aymane/Ghizlane integrate and run PHP authorization tests.

## 8. Static review evidence and test-result provenance

Static checks performed in the authoring environment: **13** core InnoDB tables, **22** declared foreign keys, **15** named unique keys, **13** CHECK constraints, and **21** result inserts in the verification routine. The **8** synthetic login bcrypt hashes were checked with PHP `password_verify()` against the documented fixture-only password (8/8 verified). These are **historical static/cryptographic checks** from before the runtime execution. See `evidence/phase2a/static-review.txt`. The separate MySQL 8.4.13 results are in `evidence/phase2a/mysql84-verification.log`.

The original `evidence/phase2a/mysql84-verification.log` is retained unchanged with the server version, execution status, 21 individual PASS records, and final `21/21/0` summary. Execution: **2026-11-18 19:56:45 UTC**, MySQL **8.4.13**, no execution errors reported. No post-execution SQL fixes or reruns are documented in the supplied files. Outstanding: final four-tab v2.1 ERD comparison and PR review.
