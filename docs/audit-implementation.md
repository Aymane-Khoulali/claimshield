# ClaimShield — Audit Logging Implementation Guide

**Phase:** 2B — Auditing & Security Monitoring Infrastructure
**Owner:** Heba (Issue #4)
**Design:** [`audit-schema-specification.md`](audit-schema-specification.md)
**Test evidence:** `evidence/phase2b/audit-test-run.log`: **67 passed, 0 failed** on MySQL 8.4.6, using Asaad's `schema.sql` and `seeds.sql`

---

## 1. Files

| File | Content |
|---|---|
| `database/audit/audit_schema.sql` | `audit_logs`, `security_events`, append-only triggers, context and writer procedures, `v_security_dashboard`, definer account and its grants |
| `database/audit/audit_triggers.sql` | 30 AFTER INSERT/UPDATE/DELETE triggers on the 10 audited business tables |
| `database/audit/audit_app_grants.sql` | The only audit privileges given to the application account |
| `database/audit/investigation_queries.sql` | Q01–Q16 monitoring and investigation queries (read-only) |
| `database/audit/tests/run_audit_tests.sh` | Automated test suite: builds a disposable database from `schema.sql` + `seeds.sql`, installs the audit layer, runs 67 checks |

## 2. Installation

**Prerequisites:** MySQL 8.4; the Phase 2A schema loaded; an administrative account. The installer needs `CREATE USER`, `GRANT OPTION` and `SET_ANY_DEFINER`, because the objects are created with `DEFINER = 'claimshield_audit_owner'@'localhost'`.

Order (from the repository root, on an **empty test database**, like Phase 2A):

```bash
DB=claimshield_phase2a_test
mysql --default-character-set=utf8mb4 -u root -p $DB < database/schema.sql
mysql --default-character-set=utf8mb4 -u root -p $DB < database/seeds.sql          # optional, BEFORE the audit layer
mysql --default-character-set=utf8mb4 -u root -p $DB < database/audit/audit_schema.sql
mysql --default-character-set=utf8mb4 -u root -p $DB < database/audit/audit_triggers.sql
mysql --default-character-set=utf8mb4 -u root -p $DB < database/audit/audit_app_grants.sql  # once claimshield_app exists
```

- Before installing the audit layer, provision `claimshield_audit_owner@localhost` as a dedicated MySQL account with a strong password satisfying the server's password policy. The account must be ACCOUNT LOCKED and must never be used by PHP.

- `audit_schema.sql` does not create or modify the audit-owner account. The test runner verifies that the account exists and is locked before recreating its disposable test database.

- To provision a new account, an administrator can execute `CREATE USER 'claimshield_audit_owner'@'localhost' IDENTIFIED BY '<strong-generated-secret>' ACCOUNT LOCK;` using a separately generated, policy-compliant secret. Never commit credentials or include them in terminal screenshots. For an existing account, verify its locked status instead of rotating its credentials.
- Load the seeds **before** the audit layer. Otherwise every seed row is logged as a change made outside the application (`UNTRUSTED`).
- The scripts create objects without `IF NOT EXISTS`, following `schema.sql`, so run them once per empty database.

## 3. Privileges

| Account | Privileges on the audit layer | Purpose |
|---|---|---|
| `claimshield_audit_owner@localhost` (**locked**) | SELECT, INSERT, TRIGGER on `audit_logs` and `security_events`; SELECT, TRIGGER on the 10 audited tables; SELECT on `claim_statuses`; EXECUTE on the audit routines | Definer of every audit trigger, routine and view. MySQL requires these privileges at execution time. **No UPDATE or DELETE anywhere.** |
| `claimshield_app@localhost` | EXECUTE `sp_audit_set_context`, `sp_audit_clear_context`, `sp_record_security_event`; NO SELECT on `v_security_dashboard` | **Nothing on the audit tables themselves** |
| Investigator / DBA (personal account) | SELECT on `audit_logs`, `security_events` | Runs `investigation_queries.sql` |

Check:
```sql
SHOW GRANTS FOR 'claimshield_app'@'localhost';
SHOW GRANTS FOR 'claimshield_audit_owner'@'localhost';
SELECT user, host, account_locked FROM mysql.user WHERE user LIKE 'claimshield%';
```

### Administrator dashboard isolation

The shared `claimshield_app` account has no SELECT privilege on
`v_security_dashboard`, `security_events`, or `audit_logs`.

The future administrator dashboard must use a separately provisioned,
read-only database identity. PHP must independently enforce the ADMIN
role before accessing that identity or displaying security events.

The dashboard account must never be exposed to the browser or used
for ordinary business requests.

## 4. PHP integration (for Aymane)

### 4.1 Request context
At the start of **every** request, on the business PDO connection:

```php
$pdo->exec('CALL sp_audit_clear_context()');           // persistent connections must not leak a previous user
if ($session->isAuthenticated()) {
    $stmt = $pdo->prepare('CALL sp_audit_set_context(?, ?, ?)');
    $stmt->execute([$session->userId(), $requestId, $_SERVER['REMOTE_ADDR']]);
}
```

Every audited INSERT/UPDATE/DELETE after context initialization is attributed to the user ID supplied by the application. The triggers record the resulting changes automatically.

**Important trust boundary:** `TRUSTED` means that the database recognized the approved application account and received an existing user ID. It does NOT mean that MySQL independently authenticated the human user.

PHP must obtain the actor ID exclusively from a validated, fully authenticated session (including MFA when required). Never accept the actor ID from request parameters, form fields, or other untrusted inputs.

Clear audit context when acquiring a database connection, including reused connections. Set it only after validating the user's session, and prevent unauthenticated requests from inheriting another user's context.

### 4.2 Security events, outside the business transaction
A security event written **inside** a transaction that is then rolled back is lost (test **D03**). That is exactly what happens for a refused action. Rule:

1. Roll back the business transaction first.
2. Then call `sp_record_security_event` **in autocommit mode**, on the same connection after the rollback, or on a dedicated audit connection.

```php
final class AuditService
{
    public function __construct(private PDO $auditPdo) {}   // autocommit connection

    public function securityEvent(string $type, ?int $userId, array $ctx = []): void
    {
        $stmt = $this->auditPdo->prepare(
            'CALL sp_record_security_event(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)');
        $stmt->execute([
            $type, $userId, $ctx['target_user_id'] ?? null,
            $ctx['identifier'] ?? null,                       // raw login e-mail: hashed by the database
            $ctx['resource_type'] ?? null, $ctx['resource_id'] ?? null,
            $ctx['reason'] ?? null, $ctx['http_status'] ?? null,
            $_SERVER['REQUEST_METHOD'] ?? null, $_SERVER['REQUEST_URI'] ?? null,
            $_SERVER['REMOTE_ADDR'] ?? null, $_SERVER['HTTP_USER_AGENT'] ?? null,
            $ctx['request_id'] ?? null,
            isset($ctx['details']) ? json_encode($ctx['details']) : null,
        ]);
    }
}

// Example: adjuster opens a claim that is not assigned to them
$pdo->rollBack();
$audit->securityEvent('ACCESS_DENIED', $user->id, [
    'resource_type' => 'claim', 'resource_id' => $claimId,
    'reason' => 'NOT_ASSIGNED', 'http_status' => 403, 'request_id' => $requestId,
]);
```

Events PHP should send: `LOGIN_SUCCESS` and `LOGIN_FAILURE` (pass the identifier in both cases, so Q03 can correlate them), `LOGIN_BLOCKED`, `ACCOUNT_LOCKED`, `LOGOUT`, `UNAUTHENTICATED_ACCESS`, `ACCESS_DENIED`, `INVALID_WORKFLOW_ACTION`, `CSRF_VALIDATION_FAILED`, `SENSITIVE_RECORD_VIEWED`, `DOCUMENT_DOWNLOADED`, `SECURITY_DASHBOARD_VIEWED`.

Never pass passwords, tokens or session ids. The database redacts suspicious `details` keys and strips query strings anyway.

### 4.3 Security dashboard
Read from `v_security_dashboard` using a separate read-only dashboard database account, never `claimshield_app`. Enforce the ADMIN role in PHP before opening that connection, and log `SECURITY_DASHBOARD_VIEWED`.

## 5. Verifying the logging

### 5.1 Automated test suite

```bash
cat > ~/.claimshield-admin.cnf <<'EOF'
[client]
user=root
password=<your local root password>
host=localhost
EOF
chmod 600 ~/.claimshield-admin.cnf

ADMIN_CNF=~/.claimshield-admin.cnf APP_CNF=~/.claimshield-app.cnf \
  bash database/audit/tests/run_audit_tests.sh | tee evidence/phase2b/audit-test-run.log
```

- The script **drops and recreates** `claimshield_audit_test`. It refuses any database name that does not end in `_test`.
- Provision `claimshield_app@localhost` separately before running the suite. `APP_CNF` must point to a private MySQL option file containing its credentials, with permissions restricted to the local user (`chmod 600`). The runner never creates the account or receives its password as a command-line argument.
- On Windows, run it from **Git Bash**. Add `MYSQL="/c/xampp/mysql/bin/mysql.exe"` (or your MySQL path) if `mysql` is not on the PATH.
- Exit code 0 means every check passed.

### 5.2 What the tests prove

**A. Authorized actions produce the expected business audit records**

| Test | Action (application account, context set) | Expected audit record |
|---|---|---|
| A01–A03 | Alice (CUSTOMER, user 11) submits a claim | `CLAIM_CREATED`, actor 11, role `CUSTOMER` (looked up), `TRUSTED`, request id and IP; `description` redacted; `LAST_INSERT_ID()` unaffected |
| A04 | Morgan (MANAGER) moves claim 301 to review | `CLAIM_STATUS_CHANGED`, `SUBMITTED` → `UNDER_REVIEW` |
| A05 | Update of `row_version` only | No audit row |
| A06 | Jordan (ADJUSTER) assesses assigned claim 302 | `ASSESSMENT_RECORDED`, `findings` redacted, recommended **and** claimed amount captured |
| A07–A08 | Adjuster edits the assessment | `ASSESSMENT_MODIFIED` + HIGH security event linked by `related_audit_id` |
| A09–A10 | Customer changes phone number | `CUSTOMER_UPDATED`, field listed, no value stored anywhere |
| A11–A13 | Password change | `PASSWORD_CHANGED`, no hash in either table, WARNING security event |
| A14 | Admin creates a user | `USER_CREATED`, e-mail and hash redacted |
| A15–A18 | Taylor (ADMIN) assigns/revokes roles | `ROLE_ASSIGNED` (HIGH; **CRITICAL** for the `ADMIN` role), `ROLE_REVOKED` |
| A19 | Taylor locks Casey's account | `ACCOUNT_STATUS_CHANGED` active → locked |
| A20–A22 | Document upload, soft delete, hard delete | `DOCUMENT_UPLOADED` (key and filename redacted), `DOCUMENT_DELETED`, `DOCUMENT_PURGED` + `RECORD_HARD_DELETED` |

**B. Context trust:**
- B01–B02: a console change with a forged context becomes `UNTRUSTED` with a HIGH event.
- B03: an unknown user becomes `INVALID`.
- B04: a missing context becomes `MISSING`.

**C. Security events:**
- C01–C03: login failures, with the identifier normalized and hashed, and the raw e-mail stored nowhere.
- C04: query string removed and secret-looking details redacted.
- C05: an `ADMIN` denied access to claim data is escalated to HIGH.
- C06: Jordan's denials on claim 303 (reassigned to Casey) are recorded.
- C07–C08: forged DB-only events and unknown event types are rejected.
- C09: an unknown user id does not break the foreign key.

**D. Aborted transactions:**
- D01: a rolled-back change leaves no audit row.
- D02: an event written after `ROLLBACK` is kept.
- D03: an event written inside the rolled-back transaction is lost, which is the reason for rule §4.2.

**E. Protection:**
- E01–E08, E13: the application account cannot insert, update, delete, truncate or read the audit tables, call the internal writers, or drop triggers.
- E09: it can read the dashboard view, which has no sensitive columns.
- E10–E12: even an administrator cannot update rows or delete recent rows.

**F. Investigation queries:** the file runs without errors, and each query (Q01–Q16) finds the scenario planted by the tests.

### 5.3 Manual spot check

```sql
CALL sp_audit_set_context(2, 'manual-check-1', '127.0.0.1');
UPDATE claims SET status_id = 2 WHERE claim_id = 1;           -- as claimshield_app
SELECT event_type, actor_user_id, actor_role_code, context_status, changed_fields, old_values, new_values
  FROM audit_logs ORDER BY audit_id DESC LIMIT 1;              -- as an investigator account
```

## 6. Investigation queries

`database/audit/investigation_queries.sql` is read-only. The thresholds are parameters at the top of the file.

| Group | Queries |
|---|---|
| Authentication | Q01 brute force · Q02 password spraying · Q03 success after failures · Q04 locked/blocked accounts |
| Authorization | Q05 repeated denials · Q06 administrators on business data · Q07 adjusters on unassigned claims · Q08 unauthenticated scanning |
| Account administration | Q09 role changes · Q10 privilege escalation · Q11 status and password changes |
| Claims and integrity | Q12a claimed amount changed · Q12b over-assessment · Q12c decisions not made by a manager · Q12d modified assessments and hard deletes · Q13 unusual volume · Q14 changes outside the app |
| Timing / timeline | Q15 high-severity events outside working hours · Q16 merged timeline of both tables for one user or IP |

## 7. Changes from the merged planning document

| Plan (`audit-recovery-plan.md`) | Implementation | Why |
|---|---|---|
| One `audit_log` table | `audit_logs` + `security_events` | Requested two-table architecture; separates trusted change history from reported events |
| PHP sets `@app_user_id`, `@app_role`, `@app_ip` | `sp_audit_set_context(user, request, ip)`; **role looked up by the database** | The role is not taken from PHP; the context is accepted for the app account, but PHP remains responsible for validating the authenticated actor |
| `AUDIT_TAMPER_ATTEMPT` logged | Tampering is **blocked** but cannot be logged by the database | A refused statement rolls back its own writes (spec §7) |
| `severity` in the single table | Severity and outcome only in `security_events`, derived by the database | Committed changes need no severity |

Backup/restore and the incident simulation stay in the next milestone, as agreed.
