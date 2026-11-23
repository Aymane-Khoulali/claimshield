# ClaimShield — Audit Schema Specification

**Phase:** 2B — Auditing & Security Monitoring Infrastructure
**Owner:** Heba (Issue #4, Option C)
**Branch:** `feat/audit-logging-foundation`
**Depends on:** `database/schema.sql` (Phase 2A, Asaad) — MySQL 8.4 / InnoDB
**Implementation:** `database/audit/` — see [`audit-implementation.md`](audit-implementation.md)
**Status:** Implemented and tested on Asaad's `schema.sql` + `seeds.sql` (67/67 checks, MySQL 8.4.6). Remaining points for Asaad in §9.

---

## 1. Requirements covered

| Requirement | How |
|---|---|
| FR-08 / SR-08 — record and audit security-relevant actions | `audit_logs` (every committed change on 10 business tables) + `security_events` |
| FR-09 — administrators review security events | `v_security_dashboard` view (metadata only) |
| SR-09 — failed authentication and denied access recorded | `LOGIN_FAILURE`, `ACCESS_DENIED`, `UNAUTHENTICATED_ACCESS`, `INVALID_WORKFLOW_ACTION` |
| SR-04 — least privilege | Application account has no privilege on the audit tables (§7) |
| Architecture — "audit records must not expose passwords or secrets" | Column classification and redaction (§6) |
| Approved authorization rules — denied attempts generate security events | Denial events + investigation queries Q05–Q07 |

## 2. Two-table architecture

The merged planning document used a single `audit_log` table. It is now split in two, because the two kinds of record differ in who writes them, how far they can be trusted, and how they are used.

| | `audit_logs` — business audit history | `security_events` — security events |
|---|---|---|
| Answers | *What data changed, when, and by whom?* | *What security decision or attempt happened?* |
| Written by | **Triggers only** (AFTER INSERT/UPDATE/DELETE) | PHP through `sp_record_security_event` (**APPLICATION**), and triggers for high-risk changes (**DATABASE**) |
| Contains | Committed changes: old/new values of non-sensitive columns | Logins, denials, sensitive reads, role/account changes, integrity alerts |
| Trust | Cannot be forged by the application: it has no way to write this table | DATABASE events cannot be forged either; APPLICATION events are reported by the app |
| Severity / outcome | Not needed: every row is a committed change | `severity` and `outcome` are decided by the database from the event type |
| Typical reader | Claim history, dispute resolution, incident reconstruction | Security dashboard, alerting, incident detection |
| Link | — | `related_audit_id` → `audit_logs.audit_id` for DATABASE events |

Both tables share `request_id`, so a full HTTP request can be reconstructed across them (query Q16).

## 3. `audit_logs`

| Column | Type | Notes |
|---|---|---|
| `audit_id` | BIGINT UNSIGNED PK | |
| `occurred_at` | DATETIME(6) | UTC, set by the database (`UTC_TIMESTAMP(6)`), never by the caller |
| `event_type` | VARCHAR(50) | Closed catalogue (§5.1), enforced by a CHECK constraint |
| `operation` | ENUM INSERT/UPDATE/DELETE | |
| `table_name` | VARCHAR(64) | Audited table |
| `record_id` | BIGINT UNSIGNED | Primary key of the changed row (`role_id` for `role_permissions`) |
| `claim_id` | BIGINT UNSIGNED | Set for `claims`, `claim_assignments`, `claim_assessments`, `claim_documents` |
| `actor_user_id` | BIGINT UNSIGNED, **FK → `users`** | Application-supplied user ID (only when `context_status = TRUSTED`; PHP is responsible for verifying the authenticated session) |
| `actor_role_code` | VARCHAR(40) | Active role **looked up in `user_roles`**, not supplied by PHP |
| `claimed_actor_user_id` | BIGINT UNSIGNED | User id presented in the session context, kept as evidence even when not trusted |
| `context_status` | ENUM | `TRUSTED`, `MISSING`, `INVALID`, `UNTRUSTED` (§4) |
| `db_account` | VARCHAR(288) | `USER()`: MySQL account that ran the statement |
| `connection_id` | BIGINT UNSIGNED | `CONNECTION_ID()`, to correlate with MySQL logs and binlog |
| `request_id` | VARCHAR(64) | PHP request correlation id |
| `source_ip` | VARCHAR(45) | Client IP from PHP (IPv4/IPv6) |
| `changed_fields` | JSON array | UPDATE only: every non-technical column that changed |
| `redacted_fields` | JSON array | Sensitive columns involved; their values are not stored |
| `old_values` / `new_values` | JSON object | Non-sensitive values only (UPDATE: changed columns only) |

Indexes: `occurred_at`; `(table_name, record_id, occurred_at)`; `(claim_id, occurred_at)`; `(actor_user_id, occurred_at)`; `(event_type, occurred_at)`; `(context_status, occurred_at)`; `request_id`.

## 4. Identity and application context

PHP connects with one shared MySQL account, so the database cannot tell which application user made a change. PHP therefore passes the user to the database at the start of each request:

```sql
CALL sp_audit_clear_context();                         -- start of every request (persistent connections)
CALL sp_audit_set_context(:user_id, :request_id, :ip); -- once the session user is known
```

Session variables can be set by any client, so the context is only trusted under conditions:

| `context_status` | Condition | Effect |
|---|---|---|
| `TRUSTED` | Statement runs under the application account **and** the user id exists | `actor_user_id` and `actor_role_code` filled in |
| `MISSING` | Application account, no context set | No actor; WARNING `DATA_CHANGE_WITHOUT_APP_CONTEXT` (PHP bug) |
| `INVALID` | Application account, unknown user id | No actor; WARNING event |
| `UNTRUSTED` | Any other account (DBA console, script…) | **Context ignored**, claimed id kept as evidence; HIGH event |

The database account (`USER()`) is always recorded, whatever the context. The role is always looked up in `user_roles`; PHP never supplies it. The list of trusted accounts is in `fn_audit_is_app_account()` (`'claimshield_app'`). `TRUSTED` does not mean MySQL independently authenticated the human user. PHP must derive the actor ID from a validated, fully authenticated session and never from request input.

## 5. `security_events`

| Column | Type | Notes |
|---|---|---|
| `event_id` | BIGINT UNSIGNED PK | |
| `occurred_at` | DATETIME(6) | UTC, set by the database |
| `source` | ENUM APPLICATION/DATABASE | Who produced the event |
| `event_type` | VARCHAR(50) | Closed catalogue (§5.2) |
| `category`, `severity`, `outcome` | ENUM | **Derived from `event_type` by the database**, so PHP cannot downgrade them |
| `user_id` | **FK → `users`** | Acting user (NULL if unknown, e.g. failed login on an unknown account) |
| `user_role_code` | VARCHAR(40) | Looked up in `user_roles` |
| `target_user_id` | **FK → `users`** | Account affected by an admin action |
| `attempted_identifier_hash` | CHAR(64) | SHA-256 of the lower-cased, trimmed login identifier |
| `resource_type`, `resource_id` | | `claim`, `policy`, `customer`, `document`, `assessment`, `assignment`, `user`, `role`, `role_permission`, `security_dashboard`, `page` |
| `reason_code` | VARCHAR(50) | e.g. `BAD_PASSWORD`, `UNKNOWN_ACCOUNT`, `NOT_OWNER`, `NOT_ASSIGNED`, `ROLE_NOT_PERMITTED`, `INVALID_TRANSITION` |
| `http_status`, `request_method`, `request_path` | | Path only: query string and fragment are removed |
| `source_ip`, `user_agent`, `request_id` | | |
| `db_account` | VARCHAR(288) | `USER()` |
| `related_audit_id` | **FK → `audit_logs`** | DATABASE events: the change that raised them |
| `details` | JSON object | Small (≤ 2 KB), non-sensitive context |

### 5.1 `audit_logs` event catalogue

| Table | INSERT | UPDATE (most significant change wins) | DELETE |
|---|---|---|---|
| `users` | `USER_CREATED` | `ACCOUNT_STATUS_CHANGED` › `PASSWORD_CHANGED` › `USER_UPDATED` | `USER_DELETED` |
| `user_roles` | `ROLE_ASSIGNED` | `ROLE_REVOKED` › `ROLE_ASSIGNMENT_UPDATED` | `ROLE_ASSIGNMENT_DELETED` |
| `roles` | `ROLE_CREATED` | `ROLE_UPDATED` | `ROLE_DELETED` |
| `role_permissions` | `ROLE_PERMISSION_GRANTED` | `ROLE_PERMISSION_UPDATED` | `ROLE_PERMISSION_REVOKED` |
| `customers` | `CUSTOMER_CREATED` | `CUSTOMER_UPDATED` | `CUSTOMER_DELETED` |
| `policies` | `POLICY_CREATED` | `POLICY_STATUS_CHANGED` › `POLICY_UPDATED` | `POLICY_DELETED` |
| `claims` | `CLAIM_CREATED` | `CLAIM_STATUS_CHANGED` › `CLAIM_AMOUNT_CHANGED` › `CLAIM_UPDATED` | `CLAIM_DELETED` |
| `claim_assignments` | `CLAIM_ASSIGNED` | `CLAIM_UNASSIGNED` › `CLAIM_ASSIGNMENT_UPDATED` | `CLAIM_ASSIGNMENT_DELETED` |
| `claim_assessments` | `ASSESSMENT_RECORDED` | `ASSESSMENT_MODIFIED` | `ASSESSMENT_DELETED` |
| `claim_documents` | `DOCUMENT_UPLOADED` | `DOCUMENT_DELETED` (soft delete) › `DOCUMENT_UPDATED` | `DOCUMENT_PURGED` |

`changed_fields` always lists every changed column, so a query never depends on which event name won (for example, Q12a uses `changed_fields` to find amount changes).

**Not audited:**
- `claim_status_history`: it is already an append-only history written by PHP, and the matching change on `claims.status_id` is audited.
- `claim_statuses` and `permissions`: static catalogues. `permissions` is empty and deferred in V1.

### 5.2 `security_events` catalogue

| Event | Source | Category | Severity | Outcome |
|---|---|---|---|---|
| `LOGIN_SUCCESS` | APP | AUTHENTICATION | INFO | SUCCESS |
| `LOGIN_FAILURE` | APP | AUTHENTICATION | WARNING | FAILURE |
| `LOGIN_BLOCKED` (locked/disabled account) | APP | AUTHENTICATION | WARNING | BLOCKED |
| `LOGOUT` | APP | AUTHENTICATION | INFO | SUCCESS |
| `ACCOUNT_LOCKED` (lockout threshold reached) | APP | AUTHENTICATION | HIGH | BLOCKED |
| `UNAUTHENTICATED_ACCESS` | APP | AUTHORIZATION | WARNING | DENIED |
| `ACCESS_DENIED` (HTTP 403) | APP | AUTHORIZATION | WARNING, **HIGH if an `ADMIN` targets business data** | DENIED |
| `INVALID_WORKFLOW_ACTION` | APP | AUTHORIZATION | WARNING | DENIED |
| `CSRF_VALIDATION_FAILED` | APP | AUTHORIZATION | HIGH | BLOCKED |
| `SENSITIVE_RECORD_VIEWED`, `DOCUMENT_DOWNLOADED`, `SECURITY_DASHBOARD_VIEWED` | APP | DATA_ACCESS | INFO | SUCCESS |
| `USER_CREATED` | DB | ACCOUNT_ADMIN | INFO | SUCCESS |
| `ROLE_ASSIGNED` | DB | ACCOUNT_ADMIN | HIGH, **CRITICAL for the `ADMIN` role or self-assignment** | SUCCESS |
| `ROLE_REVOKED`, `ACCOUNT_STATUS_CHANGED` | DB | ACCOUNT_ADMIN | HIGH | SUCCESS |
| `PASSWORD_CHANGED` | DB | ACCOUNT_ADMIN | WARNING | SUCCESS |
| `AUTHORIZATION_CATALOGUE_CHANGED` (`roles`, `role_permissions`) | DB | ACCOUNT_ADMIN | HIGH | SUCCESS |
| `DATA_CHANGE_WITHOUT_APP_CONTEXT` | DB | DATA_INTEGRITY | HIGH (`UNTRUSTED`), WARNING (`MISSING`/`INVALID`) | DETECTED |
| `ASSESSMENT_MODIFIED` (assessments are versioned, never edited) | DB | DATA_INTEGRITY | HIGH | DETECTED |
| `RECORD_HARD_DELETED` (any business table) | DB | DATA_INTEGRITY | HIGH | DETECTED |

DATABASE-source events are refused by `sp_record_security_event`, so the application cannot forge them.

**Severity scale:** INFO (normal activity), WARNING (failed or refused action, worth counting), HIGH (needs review), CRITICAL (immediate review).
**Outcome:** SUCCESS, FAILURE (bad credentials), DENIED (authorization refused), BLOCKED (a control stopped the action), DETECTED (database alert).

## 6. Sensitive-data redaction

| Class | Rule | Columns |
|---|---|---|
| **V** — value logged | Old/new values stored | ids, statuses, amounts, dates, policy fields, role codes, document MIME type, size and SHA-256 hash |
| **R** — redacted | Column name listed in `changed_fields` / `redacted_fields`; **value never stored** | `users.email`, `users.password_hash`; `customers.first_name`, `last_name`, `phone`, `email_contact`, `address_line_1/2`, `city`, `postal_code`, `date_of_birth`; `claims.description`; `claim_assessments.findings`; `claim_assignments.assignment_note`; `claim_documents.storage_key`, `original_filename` |
| **I** — ignored | Technical, never logged; an UPDATE touching only these produces no row | `created_at`, `updated_at`, `last_login_at` (covered by `LOGIN_SUCCESS`), `row_version`, generated columns `active_user_id`, `active_claim_id` |

Why these choices:
- **Free-text fields** (`description`, `findings`, `assignment_note`) can contain health or personal details.
- **`storage_key`** reveals where files are stored; **`original_filename`** often contains names.
- **`users.email`** is the login identifier. Its changes are still traceable: the field is listed, and the user id is in `record_id`.

Rules for `security_events`:
- **Login identifiers** are stored only as a SHA-256 hash, so failures can be correlated without storing the raw value. Users sometimes type their password into the e-mail field.
- **`request_path`**: the query string and fragment are removed, since tokens often travel there.
- **`details`**: replaced by `{"details_redacted": true}` if it is not a JSON object, is larger than 2 KB, or has a key matching `pass|pwd|secret|token|csrf|cookie|session|authorization|hash|iban|card`.
- **Passwords, password hashes, session ids and CSRF tokens** are never stored. Tests A12 and C03 check this.

## 7. Protection of the audit history

| Control | Mechanism | Test |
|---|---|---|
| No direct writes by the application | `claimshield_app` has **no** privilege on either table; it can only EXECUTE `sp_audit_set_context`, `sp_audit_clear_context`, `sp_record_security_event` ; it cannot SELECT `v_security_dashboard` | E01–E06, E09, E13 |
| Internal writers are not callable | `sp_audit_write`, `sp_security_event_insert` executable only by the definer | E07 |
| Definer cannot be used to log in | Triggers and routines run as `'claimshield_audit_owner'@'localhost'`, **ACCOUNT LOCK**, no UPDATE/DELETE privilege | — |
| Append-only, even for administrators | BEFORE UPDATE triggers always refuse; BEFORE DELETE triggers refuse rows younger than the retention period | E10–E12 |
| Schema cannot be altered by the app | No TRIGGER/ALTER/DROP privileges | E08 |
| No forged DATABASE events | `sp_record_security_event` rejects DB-only types | C07 |

**Known limits:**
- **An account with SUPER/DBA privileges can still drop the triggers or tables.** That is outside what SQL can prevent. It is mitigated by keeping DBA accounts few and personal, by the binary log, and by backups (next milestone).
- **Blocked tampering attempts are not logged by the database.** A refused UPDATE/DELETE is rolled back together with anything written during that statement, so the attempt cannot record itself. Evidence comes from the client error and, if enabled, the MySQL general or audit log.

## 8. Retention

| Table | Minimum retention (enforced) | Rationale |
|---|---|---|
| `audit_logs` | **5 years** | Claim disputes and insurance record-keeping outlive the claim itself |
| `security_events` | **1 year** | Enough for trend analysis and late incident discovery |

Rows younger than the minimum cannot be deleted by anyone (BEFORE DELETE trigger). Older rows can be purged only by an account that was explicitly granted DELETE, which no account has by default. This is a deliberate DBA operation, done after a verified backup. Long-term archiving will be covered with backup/restore in the next milestone.

## 9. Alignment with Asaad's Phase 2A data

**Confirmed from `database/seeds.sql`, and used in the code and tests:**

| Point | Value |
|---|---|
| Role codes | `CUSTOMER`, `ADJUSTER`, `MANAGER`, `ADMIN` |
| Claim status codes | `SUBMITTED`, `UNDER_REVIEW`, `RECOMMENDED`, `APPROVED`, `REJECTED`. Q12c treats `APPROVED`/`REJECTED` as manager-only decisions |
| Install order | `schema.sql` → `seeds.sql` → audit scripts. The seeds create no audit rows (test S01) |
| `claim_status_history` | Written by PHP together with the status change (seeds comment). Not audited again by triggers |

**Still to confirm with Asaad:**

| # | Point | Current choice |
|---|---|---|
| 1 | Sensitive-column classification (§6) | As listed. Is `customer_number` an internal reference (logged) or sensitive? |
| 2 | Users are never hard-deleted | Audit FKs to `users` use RESTRICT, so a user with audit history cannot be deleted. `account_status` (`disabled`/`locked`) is used instead |
| 3 | Application account name | `'claimshield_app'@'localhost'` (with Aymane / database privileges work) |
