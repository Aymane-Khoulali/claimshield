# ClaimShield — Audit, Recovery & Incident Investigation Plan

**Issue:** #5 — Option C: Auditing, Backup & Incident Investigation
**Branch:** `docs/audit-recovery-planning`
**Status:** Planning (implementation starts once the schema and PHP application are ready)
**Environment:** MySQL 8.4, PHP, local test environment with fictional data only

---

## Requirements covered

| Requirement | Where in this plan |
|---|---|
| FR-08 — Record important security activities | §1.2, §1.3 |
| FR-09 — Administrators review security events | §1.3 (read access), §1.4 |
| FR-10 — Tested backup and recovery | §2 |
| SR-08 — Security-relevant actions auditable | §1 |
| SR-09 — Failed authentication and denied access recorded | §1.2 (`LOGIN_FAILED`, `ACCESS_DENIED`), §1.6 |
| SR-10 — Backup and restoration verified | §2.5, §2.6, §2.7 |
| SR-11 — Hardening assessment | [`hardening-checklist.md`](hardening-checklist.md) |
| SR-13 — Simulated incident investigated with recorded evidence | §3 |
| Approved authorization rules (§11): denied attempts generate security events | §1.2, §1.4 (Q4, Q11, Q12), §1.6 |

---

## 0. Alignment with `docs/architecture.md` and `docs/system-requirements.md`

**Confirmed by the architecture document:**

| Point | Impact on this plan |
|---|---|
| Data stored: users, roles, customers, policies, claims, plus audit and security events | Audit triggers target these tables |
| Application roles: customer (own records), adjuster (assigned claims only), manager (all claims, decisions), administrator (accounts and security functions, **no automatic business-data access**) | Event list, detection queries, dashboard access |
| Approved rules: customers cannot edit or withdraw a submitted claim; adjusters cannot approve or reject; managers cannot manage accounts or roles; administrators cannot view claim details or documents, nor decide claims | Each rule has a denial test that must produce an audit event (§1.6) |
| One active application role per user | `audit_log.user_role` holds a single value; role changes are high-severity events |
| Workflow: submit → assign → assess → approve/reject → customer views status | Workflow events (§1.2) |
| Fictional test data only | All scenarios (§2.5, §3) |
| The application layer (`src/Services/`) records security-relevant events | Application-side logging lives in an audit service |
| PHP uses restricted MySQL credentials, never `root`; application roles and database roles are tested separately | Attribution design, hardening checklist |
| Authorization failures return HTTP 403, leave records unchanged and produce an audit event; unauthenticated access is handled separately | Separate `UNAUTHENTICATED_ACCESS` and `ACCESS_DENIED` events |
| Audit records must not expose passwords or secrets | Masking rules (§1.3) |
| SQL scripts in `database/`, backup and recovery utilities in `scripts/`, runtime data in `storage/` (not public), only `public/` is web-exposed | File locations in this plan |

**Still to confirm once the schema is written:**

| Assumption | Used in |
|---|---|
| Database name: `claimshield` | Backup scripts, queries |
| Exact table and column names (e.g. `claims.amount`, `claims.status`, `claims.assigned_adjuster_id`) | Triggers, queries Q7, Q12 |
| Exact role values stored (e.g. `customer`, `adjuster`, `manager`, `administrator`) | Queries |
| Name of the application MySQL account (e.g. `claimshield_app`) | Grants, hardening |
| `users.id` is the application user identifier | `audit_log.user_id` |

---

### Integration decision — ClaimShield V1

The approved database design uses two complementary tables:

- `audit_logs` records business-data modifications and historical actions.
- `security_events` records authentication failures, authorization
  denials, suspicious activity, and security-related incidents.

The PHP application and database triggers must use these structures
consistently with the finalized schema.

A restricted reporting view may combine metadata from both sources
for the administrator security dashboard.

The original `audit_log` table definition and queries below are
planning examples, not executable final-schema SQL. They must be
adapted to the two-table design before implementation.

Heba remains responsible for defining audit capture, monitoring,
backup/recovery evidence, and incident-investigation procedures.

## 1. Database Auditing & Monitoring

### 1.1 Why we need two logging layers

MySQL Community Edition does not include the Enterprise Audit plugin, and triggers cannot see read operations or login attempts. ClaimShield therefore logs events in two layers that write to the same `audit_log` table:

| Layer | What it captures | Mechanism |
|---|---|---|
| **Application layer (PHP)** | Logins (success/failure), logouts, unauthenticated access, access denied (HTTP 403), reads of sensitive records, claim workflow decisions, admin actions in the UI | An audit service in `src/Services/` (e.g. `AuditService`) calls the stored procedure `sp_log_event()` through a repository in `src/Repositories/` |
| **Database layer (triggers)** | Every `INSERT` / `UPDATE` / `DELETE` on sensitive tables, even if done outside the app | `AFTER` triggers on `claims`, `policies`, `customers`, `users` |

**Attribution problem:** PHP uses one shared database account, so `CURRENT_USER()` inside a trigger always returns `claimshield_app`. To know *which application user* made the change, PHP sets session variables right after login and on each request:

```sql
SET @app_user_id = 42, @app_role = 'adjuster', @app_ip = '192.168.1.15';
```

Triggers read these variables. If `@app_user_id` is `NULL`, the change happened outside the application, which is itself a suspicious event.

#### Audit attribution and connection lifecycle

MySQL user-defined variables are connection-scoped and must never
be assumed to represent the currently authenticated PHP user.

For each application request:

1. Initialize audit context on the active PDO connection before
   executing any claim-related or sensitive database operation.
2. Clear or overwrite `@app_user_id`, `@app_role`, and `@app_ip`
   before setting the current authenticated user's context.
3. For anonymous requests and failed logins, keep the application
   user ID unset and record the event through the approved
   application security-event logging mechanism.
4. Do not trust role IDs, user IDs, or IP addresses supplied
   directly by the browser. Derive identity and role from the
   authenticated server-side session and validate proxy
   configuration before using forwarded IP headers.
5. If the application reconnects, initialize the audit context
   again before performing sensitive operations.
6. Prefer non-persistent PDO connections in V1. If connection
   pooling is introduced later, require verified context reset
   on every checkout.

These context variables provide attribution for authorized
application operations, not a security boundary. A database
client with sufficient privileges may manipulate them.

Events must also include a trustworthy database-account identity
and should be correlated with the application's request context.

### 1.2 Events to log

| Category | Event (`action`) | Source | Severity |
|---|---|---|---|
| Authentication | `LOGIN_SUCCESS` | PHP | INFO |
| | `LOGIN_FAILED` (wrong password / unknown user) | PHP | WARNING |
| | `ACCOUNT_LOCKED` | PHP | HIGH |
| | `LOGOUT` | PHP | INFO |
| | `UNAUTHENTICATED_ACCESS` (protected page requested without a valid session) | PHP | WARNING |
| Authorization | `ACCESS_DENIED` (HTTP 403: missing permission, record not owned, claim not assigned, or administrator accessing business data) | PHP | WARNING |
| | `INVALID_WORKFLOW_ACTION` (operation not allowed in the claim's current state, e.g. approving a rejected claim) | PHP | WARNING |
| Sensitive reads | `VIEW_CUSTOMER`, `VIEW_CLAIM`, `VIEW_DOCUMENT` | PHP | INFO |
| Documents | `DOCUMENT_UPLOAD` | PHP | INFO |
| Claim workflow | `CLAIM_SUBMIT`, `CLAIM_ASSIGN`, `CLAIM_REASSIGN`, `ASSESSMENT_RECORD`, `CLAIM_APPROVE`, `CLAIM_REJECT` | PHP + Trigger | INFO |
| Claim changes | `CLAIM_UPDATE`, `CLAIM_STATUS_CHANGE`, `CLAIM_AMOUNT_CHANGE` | Trigger | INFO / WARNING |
| Deletions | `CLAIM_DELETE`, `POLICY_DELETE`, `CUSTOMER_DELETE` | Trigger | HIGH |
| Policy / customer changes | `POLICY_UPDATE`, `CUSTOMER_UPDATE` | Trigger | INFO |
| Administrative | `USER_CREATE`, `ROLE_CHANGE`, `USER_DISABLE`, `PASSWORD_RESET` | Trigger + PHP | HIGH |
| Out-of-band changes | Any trigger event with `@app_user_id IS NULL` | Trigger | CRITICAL |
| Audit tampering | Attempt to `UPDATE`/`DELETE` on `audit_log` | Trigger (blocks it) | CRITICAL |

### 1.3 Audit record structure

> **Historical design example — not the approved V1 schema.**
> The `CREATE TABLE audit_log` example below illustrates Heba's
> original event-field requirements. Do not execute it as the
> ClaimShield schema. Implementation must use Asaad's `audit_logs`
> and `security_events` structures, reconciled with these fields.
> Final logging routines and database grants require separate review.


Every record answers **who, what, on which resource, when, from where, and with what result**.

```sql
CREATE TABLE audit_log (
    id              BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    event_time      DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    user_id         INT          NULL,          -- application user (NULL = unknown / outside app)
    username        VARCHAR(100) NULL,          -- kept even if the user is deleted later
    user_role       VARCHAR(20)  NULL,
    db_account      VARCHAR(100) NOT NULL,      -- CURRENT_USER(), e.g. claimshield_app@localhost
    source_ip       VARCHAR(45)  NULL,          -- IPv4 or IPv6
    action          VARCHAR(50)  NOT NULL,      -- e.g. LOGIN_FAILED, CLAIM_UPDATE
    resource_type   VARCHAR(30)  NULL,          -- claim, policy, customer, user
    resource_id     VARCHAR(50)  NULL,
    outcome         ENUM('SUCCESS','FAILURE','DENIED') NOT NULL,
    severity        ENUM('INFO','WARNING','HIGH','CRITICAL') NOT NULL DEFAULT 'INFO',
    old_values      JSON NULL,                  -- changed fields only, sensitive fields masked
    new_values      JSON NULL,
    details         VARCHAR(255) NULL,
    INDEX idx_time (event_time),
    INDEX idx_user_time (user_id, event_time),
    INDEX idx_action_time (action, event_time),
    INDEX idx_ip_time (source_ip, event_time)
) ENGINE=InnoDB;
```

**Design rules:**
- **No sensitive values in clear text.** Passwords are never logged. For customer data (national ID, bank details, medical info), `old_values`/`new_values` record *that* the field changed, not its value (e.g. `{"iban": "***changed***"}`).
- **Append-only.** `BEFORE UPDATE` and `BEFORE DELETE` triggers on `audit_log` raise an error (`SIGNAL SQLSTATE '45000'`). This blocks tampering even by the application account.
- **Least privilege.** The application account gets no direct `INSERT` on `audit_log`. It only gets `EXECUTE` on `sp_log_event()` (`SQL SECURITY DEFINER`), so PHP cannot write arbitrary rows or columns.
- **Read access.** The security dashboard is an administrator security function, fed by a read-only view `v_security_events`. The view exposes event metadata only (no claim or customer content), so administrators still have no business-data access (FR-09, approved rules §11). Other roles have no access to the security events.
- **Retention.** Keep at least 1 year of logs in production. In the project, logs are kept for the whole test period.
- **Optional tamper-evidence:** a `row_hash` column = `SHA2(CONCAT(previous_hash, row_data), 256)` makes any modification detectable (to discuss with the team).

#### Audit-log integrity and tampering detection

Audit-log protection and tampering detection are separate controls.

**Prevention**

- Ordinary application accounts must not have direct UPDATE or
  DELETE privileges on `audit_logs` or `security_events`.
- Application logging should use a narrowly scoped, reviewed
  mechanism that accepts only permitted event data.
- Where appropriate, database constraints or triggers can
  reject prohibited changes to audit records.
- Privileged database administrators may still bypass
  application-level restrictions; database privileges and
  triggers alone do not make logs immutable.

**Detection**

- A rejected modification must not be assumed to create a
  durable audit row inside the rejected transaction.
- Attempted audit tampering should be detected through an
  independent channel, such as protected MySQL server logs,
  authorized application security events, or external monitoring.
- The security assessment must test both that the modification
  was denied and that a separate, durable evidence source
  captured the attempt.
- Investigation queries referencing `AUDIT_TAMPER_ATTEMPT`
  are applicable only after the corresponding event collection
  mechanism has been implemented and verified.

**Evidence requirements**

Record the database principal, attempted operation, MySQL
denial or error, unchanged protected records, and the
independent evidence source. Use fictional data only.

### 1.4 Suspicious-activity detection queries

> **Query specifications, not executable final queries.**
> Queries Q1–Q13 express the intended detections. Their existing
> `audit_log` references must be mapped to `audit_logs`,
> `security_events`, or an explicitly defined reporting view.
> Event names, fields, and expected results must be validated
> against the implemented schema before execution.


These queries power the security dashboard and the incident investigation. Thresholds are starting values and can be tuned.

**Q1 — Brute force: 5+ failed logins for the same username in 10 minutes**
```sql
SELECT username, source_ip, COUNT(*) AS failures,
       MIN(event_time) AS first_attempt, MAX(event_time) AS last_attempt
FROM audit_log
WHERE action = 'LOGIN_FAILED'
  AND event_time >= NOW() - INTERVAL 10 MINUTE
GROUP BY username, source_ip
HAVING failures >= 5;
```

**Q2 — Password spraying: one IP failing on many different accounts**
```sql
SELECT source_ip, COUNT(DISTINCT username) AS accounts_targeted, COUNT(*) AS attempts
FROM audit_log
WHERE action = 'LOGIN_FAILED'
  AND event_time >= NOW() - INTERVAL 1 HOUR
GROUP BY source_ip
HAVING accounts_targeted >= 3;
```

**Q3 — Successful login right after a series of failures (possible compromise)**
```sql
SELECT s.username, s.source_ip, s.event_time AS success_time,
       (SELECT COUNT(*) FROM audit_log f
         WHERE f.username = s.username AND f.action = 'LOGIN_FAILED'
           AND f.event_time BETWEEN s.event_time - INTERVAL 15 MINUTE AND s.event_time) AS prior_failures
FROM audit_log s
WHERE s.action = 'LOGIN_SUCCESS'
HAVING prior_failures >= 3;
```

**Q4 — Repeated access-denied events (privilege probing)**
```sql
SELECT user_id, username, user_role, COUNT(*) AS denied, GROUP_CONCAT(DISTINCT resource_type) AS targets
FROM audit_log
WHERE outcome = 'DENIED' AND event_time >= NOW() - INTERVAL 1 DAY
GROUP BY user_id, username, user_role
HAVING denied >= 3;
```

**Q5 — Administrative or destructive actions outside working hours (before 08:00, after 19:00, weekends)**
```sql
SELECT event_time, username, user_role, action, resource_type, resource_id
FROM audit_log
WHERE severity IN ('HIGH','CRITICAL')
  AND (HOUR(event_time) NOT BETWEEN 8 AND 18 OR DAYOFWEEK(event_time) IN (1,7))
ORDER BY event_time DESC;
```

**Q6 — Unusual volume of claim modifications by one user (vs. their daily average)**
```sql
WITH daily AS (
  SELECT user_id, username, DATE(event_time) AS d, COUNT(*) AS changes
  FROM audit_log
  WHERE action IN ('CLAIM_UPDATE','CLAIM_AMOUNT_CHANGE','CLAIM_STATUS_CHANGE')
  GROUP BY user_id, username, DATE(event_time)
)
SELECT t.username, t.changes AS today, ROUND(AVG(h.changes),1) AS usual_avg
FROM daily t JOIN daily h ON h.user_id = t.user_id AND h.d < t.d
WHERE t.d = CURDATE()
GROUP BY t.user_id, t.username, t.changes
HAVING today > 3 * usual_avg;
```

**Q7 — Large amount increases (more than 50%) on claims or assessments**
```sql
SELECT event_time, username, user_role, action, resource_id AS claim_id,
       JSON_EXTRACT(old_values, '$.amount') AS old_amount,
       JSON_EXTRACT(new_values, '$.amount') AS new_amount
FROM audit_log
WHERE action IN ('CLAIM_AMOUNT_CHANGE','ASSESSMENT_RECORD')
  AND JSON_EXTRACT(new_values, '$.amount') > 1.5 * JSON_EXTRACT(old_values, '$.amount');
```

**Q8 — Changes made outside the application (no app user attached)**
```sql
SELECT event_time, db_account, action, resource_type, resource_id
FROM audit_log
WHERE user_id IS NULL AND action NOT LIKE 'LOGIN%'
ORDER BY event_time DESC;
```

**Q9 — Privilege escalation: role changes**
```sql
SELECT event_time, username AS changed_by, resource_id AS target_user,
       JSON_EXTRACT(old_values, '$.role') AS old_role,
       JSON_EXTRACT(new_values, '$.role') AS new_role
FROM audit_log
WHERE action = 'ROLE_CHANGE'
ORDER BY event_time DESC;
```

**Q10 — Attempts to tamper with the audit log**
```sql
SELECT * FROM audit_log WHERE action = 'AUDIT_TAMPER_ATTEMPT' ORDER BY event_time DESC;
```

**Q11 — Administrators trying to reach business data (claims, policies, customers)**
```sql
SELECT event_time, username, action, resource_type, resource_id, outcome
FROM audit_log
WHERE user_role = 'administrator'
  AND resource_type IN ('claim','policy','customer','document')
ORDER BY event_time DESC;
```

**Q12 — Adjusters accessing claims they are not assigned to**
```sql
SELECT event_time, username, resource_id AS claim_id, details
FROM audit_log
WHERE user_role = 'adjuster'
  AND action = 'ACCESS_DENIED' AND resource_type = 'claim'
ORDER BY event_time DESC;
```

**Q13 — Repeated unauthenticated access to protected pages (scanning)**
```sql
SELECT source_ip, COUNT(*) AS attempts, COUNT(DISTINCT details) AS distinct_pages
FROM audit_log
WHERE action = 'UNAUTHENTICATED_ACCESS'
  AND event_time >= NOW() - INTERVAL 1 HOUR
GROUP BY source_ip
HAVING attempts >= 10;
```

### 1.5 Complementary MySQL-level logs

| Log | Use | Setting |
|---|---|---|
| Error log | Failed connections at the MySQL level, server errors | `log_error`, `log_error_verbosity = 3` |
| Binary log | Point-in-time recovery and forensic replay of every change | `log_bin` (on by default in 8.4), `binlog_expire_logs_seconds` |
| General query log | Short-term debugging only (very verbose, may contain sensitive data) | Off in normal operation |
| Account lockout | MySQL itself locks DB accounts after failed logins | `CREATE USER ... FAILED_LOGIN_ATTEMPTS 5 PASSWORD_LOCK_TIME 1` |

### 1.6 Tests planned once implemented

| Test | Expected result |
|---|---|
| Log in with a wrong password 6 times | 6 `LOGIN_FAILED` rows, Q1 returns the account, account locked |
| Customer opens another customer's claim URL | HTTP 403, `ACCESS_DENIED` row with `outcome = DENIED`, claim unchanged |
| Adjuster opens a claim not assigned to them | HTTP 403, `ACCESS_DENIED`, Q12 returns it |
| Administrator opens a claim | HTTP 403, `ACCESS_DENIED`, Q11 returns it |
| Protected page opened without logging in | `UNAUTHENTICATED_ACCESS` (distinct from `ACCESS_DENIED`) |
| Manager approves an already rejected claim | `INVALID_WORKFLOW_ACTION`, claim unchanged |
| Customer tries to edit or withdraw a submitted claim | HTTP 403, `ACCESS_DENIED`, claim unchanged |
| Adjuster tries to approve or reject a claim | HTTP 403, `ACCESS_DENIED`, claim unchanged |
| Manager tries to create a user or change a role | HTTP 403, `ACCESS_DENIED`, no account change |
| Administrator tries to open a claim document | HTTP 403, `ACCESS_DENIED`, Q11 returns it |
| Customer uploads a document to their own claim | `DOCUMENT_UPLOAD` row |
| Adjuster changes a claim amount | `CLAIM_AMOUNT_CHANGE` row with old and new amount |
| Admin changes a user's role | `ROLE_CHANGE` row, severity HIGH |
| `UPDATE claims` run directly in the MySQL client | Row logged with `user_id = NULL`, Q8 detects it |
| `DELETE FROM audit_log` as app account and as admin account | Error raised, nothing deleted |
| Change of a customer's bank details | Logged as changed, value masked |

The negative authorization scenarios above overlap with Ghizlane's security tests (Option B). Her tests check that access is denied; these checks confirm that each denial also produces the right audit event. We can run them together.

---

## 2. Backup & Recovery Plan

### 2.1 Strategy

| Element | Choice | Reason |
|---|---|---|
| Full backup | `mysqldump` (logical), daily | Simple, portable, included in MySQL 8.4 (`mysqlpump` was removed in 8.4) |
| Incremental | Binary logs, copied after each full backup | Allows point-in-time recovery between two full backups |
| Consistency | `--single-transaction` | Consistent InnoDB snapshot without locking the application |
| Scope | Data + schema + triggers + stored procedures + events | Restoring without triggers would silently disable auditing |
| Binlog position | `--source-data=2` (8.4 name; replaces `--master-data`) | Records the exact binlog position in the dump for replay |
| Integrity | SHA-256 checksum of every backup file | Detects corruption or tampering |
| Confidentiality | Encrypted with `openssl` (AES-256), key stored outside the backup folder | Backups contain sensitive customer data |
| Retention | 7 daily + 4 weekly backups | Enough history without unlimited storage |
| Location | `storage/backups/` (git-ignored) in the lab; a separate host or disk in a real deployment | `storage/` is never web-exposed (only `public/` is), and backups are never committed |
| Objectives | RPO ≤ 24 h (full only), close to 0 with binlogs; RTO ≤ 1 h | Realistic targets for the project |

### 2.1.1 Implementation safeguards and validation

The backup and restore commands below are planning examples.
They are not approved executable scripts until tested against
the finalized MySQL 8.4 schema and local environment.

**Backup reliability**

- Create protected backup and secrets directories before use.
- Use restrictive permissions for credentials, keys, and archives.
- Fail immediately if the database dump, compression,
  encryption, or checksum creation fails.
- Never report a failed or incomplete archive as successful.
- Protect the encryption key separately from the backup.
- Preserve the agreed daily and weekly recovery points.
  A seven-day deletion rule alone does not implement
  the proposed four-week retention policy.
- Use platform-appropriate checksum tools:
  `shasum -a 256` is available on macOS;
  `sha256sum` may require GNU coreutils.
- Validate required MySQL backup privileges rather than
  granting broad global privileges without justification.

**Point-in-time recovery**

- Confirm binary logging is enabled and retained long enough.
- Capture and verify the correct binary-log coordinates
  or GTID recovery metadata for each consistent backup.
- Test the exact binary-log replay boundaries before relying
  on them for incident recovery.
- Avoid replaying database changes into an incompatible
  schema or assuming that database renaming is an atomic
  recovery mechanism.
- Restore into an isolated test instance where practical,
  with a separately configured recovery environment.

**Controlled incident simulation**

- Use only fictional test data.
- Confirm that the proposed destructive operation is
  compatible with foreign-key constraints.
- Record baseline counts and expected post-backup changes.
- Verify both recovered data and restored database objects,
  including triggers, routines, and event definitions.
- Measure actual recovery time and data loss before claiming
  that RPO or RTO objectives were achieved.

**Security and evidence**

- Never commit backup archives, passwords, or encryption keys.
- Preserve sanitized command outputs and integrity checks.
- Record the exact MySQL version, schema revision, timestamp,
  operator, and recovery result.
- Execute destructive demonstrations only in an authorized
  disposable environment.

The final `scripts/backup.sh` and `scripts/restore.sh`
must implement these safeguards and pass an end-to-end
restore test before their procedures are marked complete.

### 2.2 Dedicated backup account

```sql
CREATE USER 'claimshield_backup'@'localhost' IDENTIFIED BY '<strong password>'
  FAILED_LOGIN_ATTEMPTS 5 PASSWORD_LOCK_TIME 1;
GRANT SELECT, SHOW VIEW, TRIGGER, LOCK TABLES, EVENT ON claimshield.* TO 'claimshield_backup'@'localhost';
GRANT RELOAD, REPLICATION CLIENT, PROCESS ON *.* TO 'claimshield_backup'@'localhost';
```
This account can read and dump but cannot modify data. Its password is stored in a protected option file (permissions `600`, git-ignored), never in the script or in the repository. The `.env.example` pattern already used by the project applies: only an example file is committed.

### 2.3 Backup script (outline: `scripts/backup.sh`)

```bash
#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DB="claimshield"
DIR="$ROOT/storage/backups"
CNF="$ROOT/storage/secrets/backup.cnf"   # git-ignored, chmod 600
KEY="$ROOT/storage/secrets/backup.key"   # git-ignored, chmod 600
TS=$(date +%Y-%m-%d_%H-%M-%S)
FILE="$DIR/${DB}_${TS}.sql.gz"

mysqldump --defaults-extra-file="$CNF" \
  --single-transaction --routines --triggers --events \
  --source-data=2 --set-gtid-purged=OFF "$DB" | gzip > "$FILE"

openssl enc -aes-256-cbc -pbkdf2 -salt -in "$FILE" -out "$FILE.enc" \
  -pass file:"$KEY" && rm "$FILE"
sha256sum "$FILE.enc" > "$FILE.enc.sha256"

find "$DIR" -name "*.enc*" -mtime +7 -delete   # retention
echo "$(date -Is) backup OK: $FILE.enc" >> "$DIR/backup.log"
```

### 2.4 Restore procedure (outline: `scripts/restore.sh`)

1. **Verify** the backup: `sha256sum -c file.sql.gz.enc.sha256`
2. **Decrypt and decompress** into a temporary file with restricted permissions.
3. **Restore into a separate database first** (`claimshield_restore`), never directly over production.
4. **Replay binary logs** up to the moment just before the incident (point-in-time recovery):
   ```bash
   mysqlbinlog --start-position=<pos from dump> --stop-position=<pos before bad statement> \
     binlog.000012 | mysql claimshield_restore
   ```
5. **Verify integrity** (section 2.6).
6. **Switch**: once validated, restore into `claimshield` (or rename the databases) and restart the application.
7. **Log the operation** in `audit_log` (`DB_RESTORE`, severity HIGH).

### 2.5 Controlled data-loss scenario (fictional data, test environment only)

**Scenario: "Accidental mass deletion of claims"**

| Step | Time (example) | Action |
|---|---|---|
| 1 | T0 | Load fictional dataset (e.g. 50 customers, 80 policies, 120 claims) |
| 2 | T0 | Record the **reference state**: row counts, `CHECKSUM TABLE`, 5 sample claims |
| 3 | T0 + 5 min | Run `backup.sh` → full backup |
| 4 | T0 + 10 min | Legitimate activity after the backup: 3 new claims, 2 status updates |
| 5 | T0 + 15 min | **Incident:** `DELETE FROM claims WHERE status = 'pending' OR 1=1;` deletes every claim |
| 6 | T0 + 16 min | Detection: app shows no claims, `audit_log` shows a burst of `CLAIM_DELETE` |
| 7 | T0 + 20 min | Locate the bad statement in the binlog (`mysqlbinlog --verbose` + `grep`) |
| 8 | T0 + 25 min | Restore full backup + replay binlog up to the position just before step 5 |
| 9 | T0 + 35 min | Verify: all 120 original claims **and** the 3 new claims and 2 updates are back |

This proves two things: a full backup alone would lose the step-4 changes, and point-in-time recovery brings back everything except the destructive statement.

A second, shorter scenario can test **table drop** (`DROP TABLE policies`) to show that foreign keys and triggers come back with the restore.

### 2.6 Integrity verification after restore

| Check | Method | Pass condition |
|---|---|---|
| Row counts | `SELECT COUNT(*)` on every table | Equal to reference (+ step-4 changes) |
| Table checksums | `CHECKSUM TABLE customers, policies, claims, users;` | Equal to reference for tables not changed after backup |
| Sample records | Compare 5 claims field by field | Identical |
| Referential integrity | `LEFT JOIN` queries for orphan claims/policies | 0 orphans |
| Database objects | `SHOW TRIGGERS; SHOW PROCEDURE STATUS WHERE Db='claimshield';` | All audit triggers and procedures present |
| Privileges | `SHOW GRANTS` for app and backup accounts | Unchanged |
| Application | Log in as each role, open a claim | Works normally |
| Audit still active | Modify a test claim | New row appears in `audit_log` |

### 2.7 Evidence to capture (screenshots and outputs)

1. Reference state: row counts and `CHECKSUM TABLE` output before the incident
2. `backup.sh` run, backup file list with sizes, and `sha256sum -c` → `OK`
3. Encrypted backup file (shows it is unreadable without the key)
4. The destructive `DELETE` statement and the resulting `COUNT(*) = 0`
5. Application dashboard showing no claims
6. `audit_log` burst of `CLAIM_DELETE` events
7. `mysqlbinlog` output locating the bad statement and its position
8. Restore commands running without errors
9. Row counts and checksums after restore, next to the reference values
10. Step-4 records present after point-in-time recovery
11. `SHOW TRIGGERS` after restore
12. Application working again for each role
13. A summary table: before / after incident / after restore

---

## 3. Simulated Security Incident & Investigation

The full hardening checklist and before/after assessment are in [`hardening-checklist.md`](hardening-checklist.md).

### 3.1 Scenario: compromised adjuster account and claim fraud

All accounts and data are fictional. The attack is run by the team against our own test environment.

| Time | Attacker action | Expected trace |
|---|---|---|
| 22:40 | 12 password attempts against `adjuster.karim` from IP `10.0.0.66` | 11 × `LOGIN_FAILED`, then … |
| 22:43 | Correct password found (weak password) | `LOGIN_SUCCESS` from new IP, outside working hours |
| 22:45 | Tries to open 25 claims not assigned to this adjuster | Burst of `ACCESS_DENIED` (Q12), a few `VIEW_CLAIM` on assigned claims |
| 22:50 | Records an assessment for claim #1047 with an assessed amount of 45 000 MAD (claimed: 8 000 MAD) and recommends approval | `ASSESSMENT_RECORD` with old/new values (allowed action, suspicious in context: Q5, Q7) |
| 22:52 | Tries to approve claim #1047 directly (adjusters cannot approve) | `ACCESS_DENIED`, claim status unchanged |
| 22:55 | Tries to open the admin user-management page | `ACCESS_DENIED` (resource: users) |
| 22:58 | Tries to delete his traces (`DELETE FROM audit_log`) via an injection attempt | Blocked, `AUDIT_TAMPER_ATTEMPT` CRITICAL |
| 23:00 | Logs out | `LOGOUT` |

### 3.2 Investigation method

1. **Detection:** the dashboard flags Q1 (brute force), Q3 (success after failures), Q12 (unassigned-claim attempts), Q7 (assessed amount far above the claimed amount), Q4 (repeated denials) and Q10 (tamper attempt). The after-hours timing of all these events supports the conclusion.
2. **Scope the incident:** all actions by the compromised account and by the attacker IP.
   ```sql
   SELECT event_time, action, resource_type, resource_id, outcome, severity, details
   FROM audit_log
   WHERE username = 'adjuster.karim' OR source_ip = '10.0.0.66'
   ORDER BY event_time;
   ```
3. **Build the timeline:** the query above gives the ordered event list. Cross-check with the MySQL error log and the binary log (`mysqlbinlog --start-datetime`) to confirm the data changes.
4. **Assess impact:** which claims and amounts were changed (Q7), which records were actually read (`VIEW_CLAIM`) versus only attempted (`ACCESS_DENIED`).
5. **Contain:** lock the account (`ALTER USER ... ACCOUNT LOCK` at DB level, disable in the app), block the IP, force a password reset.
6. **Recover:** flag the fraudulent assessment of claim #1047 so the manager does not approve it, restore the original values from `old_values` in the audit log, or use point-in-time recovery if many records changed.
7. **Report:** incident report with timeline, root cause (weak password, no MFA, no lockout), impact, actions taken and recommendations.

### 3.3 Incident report deliverable (structure)

1. Summary (what happened, when, impact in two lines)
2. Detection (which alert or query raised it)
3. Timeline (table: time, event, evidence reference)
4. Root cause analysis
5. Impact (records accessed, records modified, financial exposure)
6. Containment and recovery actions
7. Lessons learned and recommendations
8. Appendix: SQL queries used and screenshots

---

## 4. Deliverables & Next Steps

| Deliverable | Status |
|---|---|
| `docs/audit-recovery-plan.md` | This document — draft for review |
| `docs/hardening-checklist.md` | Draft for review |
| `database/audit/audit_log.sql` (table, triggers, `sp_log_event`) | After schema is final |
| `database/audit/investigation_queries.sql` | After schema is final |
| `database/security/hardening.sql` | After schema is final |
| `scripts/backup.sh`, `scripts/restore.sh`, `scripts/verify_restore.sql` | After database is ready |
| Recovery evidence and incident report (`docs/`) | Testing phase |

**Points to agree on with the core development:**
- Final `audit_log` structure (read by the security dashboard)
- The data-access layer sets `@app_user_id`, `@app_role`, `@app_ip` right after opening the PDO connection, and the audit service calls `sp_log_event()` for login, unauthenticated-access, access-denied and workflow events
- Name of the application and backup MySQL accounts
- Add `storage/backups/` and `storage/secrets/` to `.gitignore`
- With Ghizlane: run the negative authorization tests and the audit-event checks together
