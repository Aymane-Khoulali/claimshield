# ClaimShield — Database Design (Revised ERD Review Draft)

> **Historical phase record.** The implemented schema and final ERD are documented in [Final physical schema](final-physical-schema.md). November draft language and original approval/evidence records below are preserved for provenance and do not describe outstanding implementation work.

**Version:** 2.1 · 9 November 2026 (coordination edits to v2)  
**Status:** Core model accepted as implementation baseline; logging schema still pending Heba; NOT yet an executable/validated MySQL schema  
**Target:** MySQL 8.4 / InnoDB / `utf8mb4`, accessed through PHP PDO prepared statements  
**Source of truth:** provided `docs/system-requirements.md` and `docs/architecture.md`, especially the approved authorization rules.  
**Test data:** fictional records only.

## 1. What changed in this revision

| Review request | Design response | Status |
|---|---|---|
| Clearer relationships/cardinalities | Editable four-page crow's-foot ERD: insurance core, workflow, identity/RBAC, provisional logs; explicit FK/cardinality matrix below | Updated |
| One active application role per user | Keep historical `user_roles`, add `revoked_at` and nullable generated `active_user_id` with a UNIQUE index; no overlapping active rows | Proposed for approval |
| One active adjuster per claim | Keep `claim_assignments` history, add nullable generated `active_claim_id` with a UNIQUE index | Proposed for approval |
| Approved/rejected terminal | V1 status catalogue and transition rules prohibit reopening, withdrawal and later decision changes | Proposed for approval |
| Coordinate logging with Heba | `audit_logs` / `security_events` remain explicitly **provisional**; field list, taxonomy, retention and log ownership await joint review | Pending Heba |
| Separate essential from advanced | Each object/feature is marked **V1 essential**, **V1 optional**, or **pending alignment** | Updated |

## 2. Reading the ERD and scope

Open `claimshield-erd.drawio` in diagrams.net. Its four editable tabs correspond to four PNG previews:

1. **01 · Insurance core** → `claimshield-erd.png`.
2. **02 · Claim workflow** → `claimshield-erd-workflow.png`.
3. **03 · Roles & access** → `claimshield-erd-access.png`.
4. **04 · Security logging (draft)** → `claimshield-erd-logging-draft.png`.

Crow's-foot notation: `||` = exactly one; a circle and crow's foot = **zero or many** (`0..M`); a circle and bar = **zero or one** (`0..1`). An individual child row with a NOT NULL FK has **one** referenced parent; a parent may normally have **zero to many** child rows. The diagram shows *all primary business relationships* and summarizes repetitive `users` actor FKs in labels to reduce crossings. The full FK map is in §4.

**Essential V1:** Users, roles and one-active-role history; customers; policies; claims; fixed claim statuses; assignment/assessment history; private document metadata; status history; application-side authorization; security-event recording capability; backups/recovery.  
**Deferred beyond V1:** Dynamic `permissions`/`role_permissions` catalogue (shown in the ERD for future expansion only; the four approved roles use a reviewed, tested PHP authorization policy in V1). **Other optional enhancements:** extra customer fields, premium details, automated antivirus integration, dashboards, encryption of selected individual fields, external log forwarding.  
**Pending alignment:** Exact physical fields/relationships for `audit_logs` and `security_events`, jointly with Heba. Logging itself is not optional.

## 3. Tables and suggested MySQL column types

Notation: **PK** primary key, **FK** foreign key, **UQ** unique, **NN** not null, **?** nullable. All numeric IDs except status IDs are `BIGINT UNSIGNED`; `status_id` is `SMALLINT UNSIGNED`. Use UTC values for `DATETIME(6)` and refuse uncontrolled cascaded deletion of historical records.

### 3.1 Identity and role management

#### `users` — V1 essential

| Column | Suggested type | Constraints / meaning |
|---|---|---|
| `user_id` | `BIGINT UNSIGNED` | PK; auto-increment |
| `email` | `VARCHAR(254)` | NN, UQ; normalize consistently before storage |
| `password_hash` | `VARCHAR(255)` | NN; PHP `password_hash`, never plaintext |
| `account_status` | `VARCHAR(20)` | NN, CHECK: `pending`, `active`, `locked`, `disabled` |
| `email_verified_at` | `DATETIME(6)` | ?; optional email verification |
| `last_login_at` | `DATETIME(6)` | ? |
| `created_at`, `updated_at` | `DATETIME(6)` | NN |

An account is not granted access merely because it is active: the session must identify a **single active application role** and the request must pass resource checks.

#### `roles` — V1 essential

| Column | Suggested type | Constraints / meaning |
|---|---|---|
| `role_id` | `BIGINT UNSIGNED` | PK |
| `role_code` | `VARCHAR(40)` | NN, UQ; seed `CUSTOMER`, `ADJUSTER`, `MANAGER`, `ADMIN` |
| `role_name` | `VARCHAR(80)` | NN |
| `description` | `VARCHAR(255)` | ? |
| `is_system_role` | `BOOLEAN` | NN, default TRUE |

**Application roles are not MySQL user accounts or SQL roles.** MySQL runtime/migration/admin grants are a separate security boundary.

#### `user_roles` — V1 essential (historical role assignment)

| Column | Suggested type | Constraints / meaning |
|---|---|---|
| `user_role_id` | `BIGINT UNSIGNED` | PK, auto-increment (preserves multiple historical assignments of the same role) |
| `user_id` | `BIGINT UNSIGNED` | NN, FK → `users.user_id` |
| `role_id` | `BIGINT UNSIGNED` | NN, FK → `roles.role_id` |
| `assigned_by_user_id` | `BIGINT UNSIGNED` | ?, FK → `users.user_id` (NULL for bootstrap/system) |
| `assigned_at` | `DATETIME(6)` | NN |
| `revoked_at` | `DATETIME(6)` | ?; NULL means currently active; CHECK NULL or `revoked_at >= assigned_at` |
| `active_user_id` | `BIGINT UNSIGNED` | **Generated (stored or virtual)**: `CASE WHEN revoked_at IS NULL THEN user_id ELSE NULL END`; **UQ** |

**Cardinality:** `users` 1 → `user_roles` 0..M historical rows; `roles` 1 → `user_roles` 0..M. **Business invariant:** at most one historical row per user can have `revoked_at IS NULL`. MySQL allows multiple NULLs in a unique index, so the generated-column uniqueness strategy enforces that invariant without using a time-dependent `NOW()` expression. An active login account should have **exactly one** active role; the application/account-provisioning transaction must enforce this stricter condition (a DB UNIQUE constraint enforces *at most one*).

Role changes: in one transaction, revoke the previous row, insert the replacement, and write an event. Do not silently modify a previous role's `role_id` and lose history. No automatic expiration is assumed in V1; an `expires_at` policy would need a separate revocation mechanism and tests.

#### `permissions` and `role_permissions` — deferred beyond V1, retained in ERD for future reference

| Table | Column | Suggested type | Constraints |
|---|---|---|---|
| `permissions` | `permission_id` | `BIGINT UNSIGNED` | PK |
| `permissions` | `permission_code` | `VARCHAR(80)` | NN, UQ |
| `permissions` | `description` | `VARCHAR(255)` | NN |
| `role_permissions` | `role_id` | `BIGINT UNSIGNED` | PK part, FK → `roles.role_id` |
| `role_permissions` | `permission_id` | `BIGINT UNSIGNED` | PK part, FK → `permissions.permission_id` |

Composite PK: `role_permissions(role_id, permission_id)`. This preserves flexibility for future role-permission configuration; it will **not be created or populated in V1**. The approved four-role authorization matrix will be encoded and tested server-side in PHP. Even with the catalogue, ownership/current-assignment checks are mandatory.

### 3.2 Customer and policies

#### `customers` — V1 essential

| Column | Suggested type | Constraints / meaning |
|---|---|---|
| `customer_id` | `BIGINT UNSIGNED` | PK |
| `user_id` | `BIGINT UNSIGNED` | ?, FK → `users.user_id`, UQ (optional portal link) |
| `customer_number` | `VARCHAR(30)` | NN, UQ; business identifier, not an authentication secret |
| `first_name`, `last_name` | `VARCHAR(100)` | NN |
| `phone` | `VARCHAR(30)` | ?; optional/minimized |
| `email_contact` | `VARCHAR(254)` | ?; optional/minimized |
| `address_line_1`, `address_line_2` | `VARCHAR(150)` | ?; optional |
| `city` | `VARCHAR(100)` | ?; optional |
| `postal_code` | `VARCHAR(20)` | ?; optional |
| `country_code` | `CHAR(2)` | ?; optional ISO 3166-1 alpha-2 |
| `date_of_birth` | `DATE` | ?; do **not** collect without confirmed need |
| `created_at`, `updated_at` | `DATETIME(6)` | NN |

A portal user maps to **0..1** customer profile; a customer has **0..1** portal user. At most one user may own a customer account in V1. Authenticated customers must be linked to a profile before they can view policies or submit claims.

#### `policies` — V1 essential

| Column | Suggested type | Constraints / meaning |
|---|---|---|
| `policy_id` | `BIGINT UNSIGNED` | PK |
| `customer_id` | `BIGINT UNSIGNED` | NN, FK → `customers.customer_id` |
| `policy_number` | `VARCHAR(40)` | NN, UQ |
| `policy_type` | `VARCHAR(60)` | NN |
| `policy_status` | `VARCHAR(20)` | NN, CHECK: `draft`, `active`, `suspended`, `expired`, `cancelled` |
| `effective_date`, `expiry_date` | `DATE` | NN; CHECK `expiry_date >= effective_date` |
| `coverage_limit`, `deductible` | `DECIMAL(13,2)` | NN; CHECK >= 0 |
| `currency_code` | `CHAR(3)` | NN; ISO 4217 |
| `premium_amount` | `DECIMAL(13,2)` | ?; optional; CHECK NULL or >= 0 |
| `created_at`, `updated_at` | `DATETIME(6)` | NN |

Add `UNIQUE(policy_id, customer_id)` as the composite referenced key. Policy dates and statuses alone do not authorize a claim; the PHP service must check the business eligibility conditions on submission.

### 3.3 Claims and workflow

#### `claim_statuses` — V1 essential fixed catalogue

| Column | Suggested type | Constraints / meaning |
|---|---|---|
| `status_id` | `SMALLINT UNSIGNED` | PK |
| `status_code` | `VARCHAR(30)` | NN, UQ |
| `label` | `VARCHAR(60)` | NN |
| `is_terminal` | `BOOLEAN` | NN, default FALSE |
| `display_order` | `SMALLINT UNSIGNED` | NN |

V1 seed statuses: `SUBMITTED`, `UNDER_REVIEW`, `RECOMMENDED`, `APPROVED`, `REJECTED`. Only the last two are terminal. No V1 `CLOSED`, `CANCELLED`, `REOPENED`, `WITHDRAWN` or payment flow.

**Allowed transitions:**

| Current | Allowed next | Actor / requirement |
|---|---|---|
| New claim | `SUBMITTED` | Customer submits eligible claim against own policy |
| `SUBMITTED` | `UNDER_REVIEW` | Manager assigns active adjuster |
| `UNDER_REVIEW` | `RECOMMENDED` | Currently assigned adjuster records an assessment |
| `UNDER_REVIEW` | `UNDER_REVIEW` | Manager reassigns, old assignment closed in same transaction |
| `RECOMMENDED` | `RECOMMENDED` (status unchanged) | Currently assigned adjuster submits a corrected assessment as a new immutable version before final decision; prior version remains intact |
| `RECOMMENDED` | `APPROVED` or `REJECTED` | Manager reviews the latest valid assessment for the active assignment and finalizes decision |
| `RECOMMENDED` | `UNDER_REVIEW` | Manager deliberately reassigns before final decision; a fresh assessment is then required |
| `APPROVED`, `REJECTED` | **None** | Terminal; no re-open, status update, withdrawal or reassignment in V1 |

A role alone cannot bypass the workflow. The database FK verifies valid status IDs; the **PHP service**, under row lock or a successful `row_version` check, verifies allowed transitions, actor rights and the latest assessment. The terminal status catalogue rows should not be arbitrarily edited by the application.

#### `claims` — V1 essential

| Column | Suggested type | Constraints / meaning |
|---|---|---|
| `claim_id` | `BIGINT UNSIGNED` | PK |
| `claim_number` | `VARCHAR(40)` | NN, UQ |
| `policy_id` | `BIGINT UNSIGNED` | NN, part of composite FK below |
| `customer_id` | `BIGINT UNSIGNED` | NN, FK → `customers.customer_id` and part of composite FK |
| `status_id` | `SMALLINT UNSIGNED` | NN, FK → `claim_statuses.status_id` |
| `incident_date` | `DATE` | NN |
| `submitted_at` | `DATETIME(6)` | NN |
| `claim_type` | `VARCHAR(60)` | NN |
| `description` | `TEXT` | NN; validated length, protected free text |
| `claimed_amount` | `DECIMAL(13,2)` | NN, CHECK >= 0 |
| `currency_code` | `CHAR(3)` | NN; must match policy currency for V1, checked in service |
| `row_version` | `INT UNSIGNED` | NN, default 1; optimistic concurrency |
| `created_at`, `updated_at` | `DATETIME(6)` | NN |

Critical composite FK: `claims(policy_id, customer_id)` → `policies(policy_id, customer_id)`. Prevents submitting a claim with a policy/customer mismatch even if an application check is omitted. The customer submits **only against own policies**; server-side ownership and eligibility checks are indispensable.

#### `claim_assignments` — V1 essential; historical assignments

| Column | Suggested type | Constraints / meaning |
|---|---|---|
| `assignment_id` | `BIGINT UNSIGNED` | PK |
| `claim_id` | `BIGINT UNSIGNED` | NN, FK → `claims.claim_id` |
| `adjuster_user_id` | `BIGINT UNSIGNED` | NN, FK → `users.user_id` |
| `assigned_by_user_id` | `BIGINT UNSIGNED` | NN, FK → `users.user_id` |
| `assigned_at` | `DATETIME(6)` | NN |
| `unassigned_at` | `DATETIME(6)` | ?; NULL means active; CHECK NULL or `unassigned_at >= assigned_at` |
| `assignment_note` | `VARCHAR(500)` | ? |
| `active_claim_id` | `BIGINT UNSIGNED` | **Generated**: `CASE WHEN unassigned_at IS NULL THEN claim_id ELSE NULL END`; **UQ** |

`claims` 1 → `claim_assignments` 0..M historical assignments. **At most one active adjuster per claim** is protected by a UNIQUE index on generated `active_claim_id`. A newly submitted unassigned claim may have zero active adjusters. Verify the selected user currently has exactly one active role and that it is `ADJUSTER`. Only a manager can assign/reassign. Reassignment closes the old row and opens a new row **in one transaction**. No reassignment after a terminal decision.

#### `claim_assessments` — V1 essential; immutable versioned recommendations

| Column | Suggested type | Constraints / meaning |
|---|---|---|
| `assessment_id` | `BIGINT UNSIGNED` | PK |
| `claim_id` | `BIGINT UNSIGNED` | NN, FK → `claims.claim_id` |
| `assignment_id` | `BIGINT UNSIGNED` | NN, FK → `claim_assignments.assignment_id` (assessment tied to the actual assignment) |
| `assessor_user_id` | `BIGINT UNSIGNED` | NN, FK → `users.user_id` |
| `assessment_version` | `INT UNSIGNED` | NN; UQ (`claim_id`, `assessment_version`) |
| `findings` | `TEXT` | NN; potentially sensitive |
| `recommended_decision` | `VARCHAR(20)` | NN, CHECK `APPROVE`, `REJECT` (no V1 `MORE_INFO` workflow) |
| `recommended_amount` | `DECIMAL(13,2)` | ?; CHECK NULL or >= 0 |
| `created_at` | `DATETIME(6)` | NN |

On creation, PHP verifies the assignment is **currently active**, belongs to this claim, and names the authenticated adjuster. A composite FK `(assignment_id, claim_id)` → `claim_assignments(assignment_id, claim_id)` is recommended (with a corresponding indexed referenced key), to prevent an assessment from citing an assignment from another claim. The assessor/assignment identity match is additionally verified transactionally by the service. When reassigned after `RECOMMENDED`, the final decision requires a newer assessment attached to the new assignment. **Assessment corrections:** while a claim is `RECOMMENDED` and not terminal, its *currently assigned* adjuster may append `assessment_version = previous maximum + 1` for the same claim and active assignment; the claim remains `RECOMMENDED`. Previous rows are never updated or deleted, and the manager reviews only the latest valid assessment for the current assignment. Allocate the next version inside the same claim-locked transaction (or equivalent concurrency-safe approach), and audit each new assessment version. After `APPROVED` or `REJECTED`, further assessments and corrections are denied.

#### `claim_documents` — V1 essential (file metadata only)

| Column | Suggested type | Constraints / meaning |
|---|---|---|
| `document_id` | `BIGINT UNSIGNED` | PK |
| `claim_id` | `BIGINT UNSIGNED` | NN, FK → `claims.claim_id` |
| `uploaded_by_user_id` | `BIGINT UNSIGNED` | NN, FK → `users.user_id` |
| `storage_key` | `VARCHAR(255)` | NN, UQ; randomly generated opaque storage reference |
| `original_filename` | `VARCHAR(255)` | NN; display metadata, untrusted |
| `detected_mime_type` | `VARCHAR(100)` | NN; server-detected, not claimed by browser |
| `file_size_bytes` | `BIGINT UNSIGNED` | NN, CHECK > 0 |
| `sha256_hash` | `CHAR(64)` | NN; integrity/reference hash |
| `uploaded_at` | `DATETIME(6)` | NN |
| `deleted_at` | `DATETIME(6)` | ?; optional retention mechanism |
| `malware_scan_status` | `VARCHAR(20)` | **Optional extension**, if scanning is actually implemented; never claim `CLEAN` without scanning |

Store bytes in non-public protected storage (not inside `public/`); enforce size/type/content validation and authorize each upload/download. A customer may append supporting evidence only where workflow policy permits; cannot alter/withdraw a submitted claim or upload after the terminal decision. Full malware scanning is an optional enhancement if lab tools are available.

#### `claim_status_history` — V1 essential; append-oriented evidence

| Column | Suggested type | Constraints / meaning |
|---|---|---|
| `status_history_id` | `BIGINT UNSIGNED` | PK |
| `claim_id` | `BIGINT UNSIGNED` | NN, FK → `claims.claim_id` |
| `old_status_id` | `SMALLINT UNSIGNED` | ?, FK → `claim_statuses.status_id` |
| `new_status_id` | `SMALLINT UNSIGNED` | NN, FK → `claim_statuses.status_id` |
| `changed_by_user_id` | `BIGINT UNSIGNED` | ?, FK → `users.user_id`; NULL only for documented system actions |
| `changed_at` | `DATETIME(6)` | NN |
| `change_reason` | `VARCHAR(500)` | ?; sanitized, non-secret context |

Insert a status-history row in the **same transaction** as a claim status mutation. Restrict UPDATE/DELETE on history for the PHP runtime role; changes must not erase the decision evidence.

### 3.4 `audit_logs` and `security_events` — V1 logging essential, **physical design pending Heba**

Do **not** treat either table's columns as approved. They are shown in the fourth ERD tab strictly as placeholders. Proposal for alignment:

| Candidate table | Candidate minimum fields (NOT final) | Purpose |
|---|---|---|
| `audit_logs` | `audit_id`, nullable `actor_user_id`, `event_type`, optional `target_type`/`target_id`, `outcome`, `occurred_at`, `correlation_id`, sanitized detail | Business/admin accountability (claim submission, assignment, assessment, decision, role/account change, document access) |
| `security_events` | `security_event_id`, nullable `user_id`, `event_code`, `outcome`, `occurred_at`, `correlation_id`, minimally sufficient context | Login success/failure, access denied, session/security-control events and investigation evidence |

**Heba coordination required:** authoritative event vocabulary, event generation owner (application vs security module), shared correlation ID, unauthenticated events with no `user_id`, available IP/user-agent fields, allowlisted metadata and privacy, access to monitoring UI, retention, integrity protection, and negative authorization testing. Avoid duplicate events or inconsistent field names. Security events for failed logins **must work without a resolved user**. Logs must not contain passwords, session IDs, tokens, keys or full claim/document payloads.

## 4. Full relationship/cardinality/FK register

`1 — 0..M` means one parent row can have zero to many children; every child row must reference exactly one parent unless the listed FK is nullable.

| Parent | Child FK | Cardinality / special rule |
|---|---|---|
| `users` | `customers.user_id` | `0..1 — 0..1` portal association; child FK nullable + UQ |
| `users` | `user_roles.user_id` | `1 — 0..M` history; **max one active per user** |
| `roles` | `user_roles.role_id` | `1 — 0..M` |
| `users` | `user_roles.assigned_by_user_id` | `0..1 — 0..M` nullable actor FK |
| `roles` | `role_permissions.role_id` | `1 — 0..M`; optional catalogue |
| `permissions` | `role_permissions.permission_id` | `1 — 0..M`; optional catalogue |
| `customers` | `policies.customer_id` | `1 — 0..M` |
| `customers` | `claims.customer_id` | `1 — 0..M`; direct ownership FK |
| `policies` | `claims.(policy_id, customer_id)` | `1 — 0..M`; **composite FK matches ownership** |
| `claim_statuses` | `claims.status_id` | `1 — 0..M` |
| `claims` | `claim_assignments.claim_id` | `1 — 0..M`; **max one active per claim** |
| `users` | `claim_assignments.adjuster_user_id` | `1 — 0..M` |
| `users` | `claim_assignments.assigned_by_user_id` | `1 — 0..M` |
| `claims` | `claim_assessments.claim_id` | `1 — 0..M` |
| `claim_assignments` | `claim_assessments.(assignment_id, claim_id)` | `1 — 0..M`; tie an assessment to the correct assignment/claim |
| `users` | `claim_assessments.assessor_user_id` | `1 — 0..M`; service verifies current adjuster |
| `claims` | `claim_documents.claim_id` | `1 — 0..M` |
| `users` | `claim_documents.uploaded_by_user_id` | `1 — 0..M` |
| `claims` | `claim_status_history.claim_id` | `1 — 0..M` |
| `claim_statuses` | `claim_status_history.old_status_id` | `0..1 — 0..M` nullable for first event |
| `claim_statuses` | `claim_status_history.new_status_id` | `1 — 0..M` |
| `users` | `claim_status_history.changed_by_user_id` | `0..1 — 0..M` nullable system actor |
| `users` | `audit_logs.actor_user_id` | **Provisional** nullable FK; event may be anonymous/system |
| `users` | `security_events.user_id` | **Provisional** nullable FK; failed login may be anonymous |

**Scope note:** Some low-value/repetitive actor FK connector lines are summarized in the workflow diagram for visual clarity; the above register lists every planned FK. Two tables shown as *pending Heba* have illustrative rather than approved cardinalities.

## 5. Constraints, indexes and boundaries

### Mandatory V1 constraints / invariants

- PK on all essential entities; unique on `users.email`, `roles.role_code`, `customers.customer_number`, `policies.policy_number`, `claims.claim_number`, `claim_statuses.status_code`, `claim_documents.storage_key`, and `claim_assessments(claim_id, assessment_version)`.
- `user_roles.active_user_id`: nullable generated column, UQ; active is **`revoked_at IS NULL`**.
- `claim_assignments.active_claim_id`: nullable generated column, UQ; active is **`unassigned_at IS NULL`**.
- Composite `UNIQUE(policies.policy_id, policies.customer_id)` + composite FK from `claims(policy_id, customer_id)`.
- Composite `UNIQUE(claim_assignments.assignment_id, claim_assignments.claim_id)` + composite FK from `claim_assessments(assignment_id, claim_id)`.
- CHECK: nonnegative monetary values, positive file sizes, valid date ranges, valid account/policy status and recommendations; FKs on all actor, business and history references.
- Non-deleting normal workflow: prefer `RESTRICT` for dependent rows and account disablement or documented anonymization rather than cascading destruction.
- PHP transactions and resource checks enforce workflow-state transitions, role/claim permissions and claim-policy eligibility: relational constraints **cannot** do all of these alone.
- `row_version` check or `SELECT ... FOR UPDATE` for concurrent claim decisions and assignments; all failed/denied actions must leave business records unchanged.

### Index candidates (confirm with EXPLAIN during implementation)

`users(email)` UQ; `user_roles(user_id, revoked_at)`, `user_roles(role_id)`; `customers(user_id)` UQ; `policies(customer_id, policy_status)` and UQ `(policy_id, customer_id)`; `claims(customer_id, submitted_at)`, `claims(policy_id, customer_id)`, `claims(status_id, submitted_at)`; `claim_assignments(adjuster_user_id, unassigned_at)` and UQ generated `active_claim_id`; `claim_assessments(claim_id, assessment_version)` UQ, `(assignment_id, claim_id)` FK; `claim_documents(claim_id, uploaded_at)`; `claim_status_history(claim_id, changed_at)`. Logging indexes depend on the agreement with Heba.

### Security boundaries

- Use PDO prepared statements for **values**; dynamic SQL identifiers need allowlists.
- PHP verifies role AND resource ownership/current assignment AND valid workflow on every protected request. Query filtering alone is insufficient as an authorization control.
- Customer: own profile/policies/claims and permitted uploads only; **no edit/withdrawal** of submitted claims.
- Adjuster: assigned claims and permitted evidence; assessment/recommendation only; **no final approval/rejection**.
- Manager: all claims; assign/reassign; review; approve/reject. No user/role management.
- Administrator: user/role management and authorized security-monitoring view; **no implicit access to claim details or decisions**.
- Separate MySQL runtime, migration and administration identities. Runtime DB credentials must be restricted; never use MySQL `root` from the application.
- Store uploads outside `public/`; use synthetic data only; protect configuration and backup files.

## 6. Transaction boundaries / tests for next phase (NOT executed)

| Operation | Required atomic steps | Negative/edge tests after approval |
|---|---|---|
| New customer claim | Verify linked customer + eligible policy; create claim as SUBMITTED; append initial status history; record agreed audit event | Other customer's policy; mismatched composite FK; missing session |
| Role replacement | Lock/check account; revoke active `user_roles`; insert replacement; audit action | Two concurrent roles; unauthorized administrator request; old row retained |
| Assignment / reassignment | Manager checks state; close old active assignment; insert new; set UNDER_REVIEW when applicable; history + audit | Concurrent assignments; non-adjuster assignee; terminal claim |
| Assessment | Verify active assignment and linked assessor; insert version; set RECOMMENDED; history + audit | Unassigned adjuster; claim/assignment mismatch; duplicated version |
| Manager decision | Verify current assessment and state; lock/version-check claim; update to APPROVED/REJECTED; append status history + audit | Double approval; approval from SUBMITTED; attempted change from terminal |
| Document upload / read | Verify owner/assignment/permission; validate bytes; store protected file; persist metadata + audit | Cross-customer download; path traversal; disallowed type/oversized file |
| Database recovery | Isolated restore using protected backup; verify FK consistency, counts, hashes | Unauthorized restore access; corrupted/unreadable backup |

The exact audit-event writes will be adapted after Heba's logging schema is approved. If logging fails, define whether the sensitive business operation must fail closed or can be retried via a durable mechanism; do not silently lose critical decision or role-change evidence.

## 7. Approval checklist and deferred work

- [ ] Aymane approves entity layout, PK/FK list and cardinalities in the four ERD tabs.
- [ ] Aymane approves **one active role/user**, **one active adjuster/claim** (historical rows retained).
- [x] Coordination decision: five V1 claim statuses, terminal decisions and reassignment before final decision; corrections append assessment versions while `RECOMMENDED`.
- [ ] Confirm which optional customer/policy fields are actually collected.
- [x] Dynamic `permissions`/`role_permissions` catalogue **deferred beyond V1**; ERD retains it for future reference, while PHP enforces the approved fixed role policy.
- [ ] Confirm document formats, size limit and storage/scan approach.
- [ ] **Heba + team:** agree `audit_logs` and `security_events` schema, events, retention, event ownership and incident evidence.
- [ ] Decide backup cadence and acceptable recovery target in the lab.
- [ ] **Only after approval:** write, review and execute MySQL 8.4 schema/migration scripts, then run PHPUnit/PDO and DB-constraint tests in the authorized isolated lab.

**Review provenance:** Original v2 design by Asaad; v2.1 coordination edits by Aymane limited to assessment-correction rules, V1 permissions-catalogue scope, and issue tracking. Editable diagrams are unchanged.

**Implementation boundary:** These are design artifacts, **not executable SQL**. No schema was finalized, created or tested against MySQL in this revision.
