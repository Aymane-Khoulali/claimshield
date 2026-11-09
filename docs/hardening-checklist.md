# ClaimShield — MySQL 8.4 Hardening Checklist

**Issue:** #5 — Option C: Auditing, Backup & Incident Investigation
**Branch:** `docs/audit-recovery-planning`
**Scope:** MySQL 8.4 server used by ClaimShield (local test environment)

---

## 1. How the assessment works

The checklist is run **twice**:

1. **Before**: on the default installation used for development, to record the initial state.
2. **After**: once the fixes are applied, to prove each control is in place.

For each control we keep the command output (or a screenshot) for both runs. Status values: **PASS**, **FAIL**, **N/A** (with justification).

| Severity | Meaning |
|---|---|
| Critical | Direct path to data theft or full compromise |
| High | Significantly increases attack surface or impact |
| Medium | Weakens defence in depth |
| Low | Good practice |

---

## 2. Checklist

### A. User accounts

| ID | Control | Check | Expected | Sev. | Before | After |
|---|---|---|---|---|---|---|
| A1 | No anonymous accounts | `SELECT user, host FROM mysql.user WHERE user = '';` | Empty set | Critical | | |
| A2 | `root` only usable locally | `SELECT user, host FROM mysql.user WHERE user = 'root';` | Only `localhost` | Critical | | |
| A3 | No account without a password | `SELECT user, host FROM mysql.user WHERE authentication_string = '' AND plugin NOT LIKE '%socket%';` | Empty set | Critical | | |
| A4 | No wildcard hosts for app accounts | `SELECT user, host FROM mysql.user WHERE host = '%';` | Empty set | High | | |
| A5 | One account per purpose (app, backup, admin), no shared `root` | `SELECT user, host, account_locked FROM mysql.user;` | `claimshield_app`, `claimshield_backup`, named admin; no unused accounts | High | | |
| A6 | Unused or test accounts locked or removed | Same query; review each account | Only needed accounts unlocked | Medium | | |
| A7 | Database-account lockout policy | `SHOW CREATE USER 'claimshield_app'@'localhost';` | Assess lockout individually for interactive database accounts. Do not automatically apply short lockout thresholds to the shared PHP service account; application-user login protection is enforced separately in PHP. | High | | |

### B. Authentication & password policy

| ID | Control | Check | Expected | Sev. | Before | After |
|---|---|---|---|---|---|---|
| B1 | Strong authentication plugin | `SELECT user, host, plugin FROM mysql.user;` | `caching_sha2_password` (8.4 default; `mysql_native_password` disabled) | High | | |
| B2 | Password validation component installed | `SELECT * FROM mysql.component;` | `component_validate_password` present | High | | |
| B3 | Strong policy | `SHOW VARIABLES LIKE 'validate_password%';` | `policy = MEDIUM` or `STRONG`, `length >= 12` | High | | |
| B4 | Password reuse prevented | `SHOW VARIABLES LIKE 'password_history';` | `>= 5` | Medium | | |
| B5 | Password expiry for human admin accounts | `SHOW VARIABLES LIKE 'default_password_lifetime';` / `SHOW CREATE USER` | Admin accounts expire (e.g. 90 days) | Low | | |

### C. Privileges (least privilege)

| ID | Control | Check | Expected | Sev. | Before | After |
|---|---|---|---|---|---|---|
| C1 | App account limited to its database | `SHOW GRANTS FOR 'claimshield_app'@'localhost';` | Only explicitly required table-level privileges and approved routine EXECUTE grants; avoid unnecessary DELETE privileges and direct audit-table modification | Critical | | |
| C2 | No global privileges for app account | Same | No `ON *.*` except `USAGE` | Critical | | |
| C3 | No `ALL PRIVILEGES` or `GRANT OPTION` outside admin | `SELECT grantee, privilege_type FROM information_schema.user_privileges WHERE privilege_type IN ('SUPER','GRANT OPTION','FILE','PROCESS','SHUTDOWN','CREATE USER');` | Admin accounts only | Critical | | |
| C4 | `FILE` privilege not granted to app | Same | Not present for app | High | | |
| C5 | App cannot change schema | `SHOW GRANTS` | No `CREATE`, `DROP`, `ALTER`, `INDEX`, `TRIGGER` | High | | |
| C6 | Audit log is append-only | `SHOW GRANTS` + test `DELETE FROM audit_log` | App has no direct UPDATE/DELETE on `audit_logs` or `security_events`; denial and independent tamper evidence must be verified | Critical | | |
| C7 | Backup account is read-only | `SHOW GRANTS FOR 'claimshield_backup'@'localhost';` | No data-modifying privileges; any additional backup metadata privileges must be explicitly justified | High | | |
| C8 | Database privileges separate from application RBAC | `SELECT * FROM mysql.role_edges;` | MySQL grants enforce database least privilege independently of Customer, Adjuster, Manager, and Administrator application roles | Medium | | |
| C9 | No access to `mysql` system schema for app | `SHOW GRANTS` | No privilege on `mysql.*` | High | | |

### D. Network exposure

| ID | Control | Check | Expected | Sev. | Before | After |
|---|---|---|---|---|---|---|
| D1 | Listens only where needed | `SHOW VARIABLES LIKE 'bind_address';` | `127.0.0.1` (app and DB on same host) | Critical | | |
| D2 | X Protocol port closed if unused | `SHOW VARIABLES LIKE 'mysqlx%';` | `mysqlx = OFF` or bound to localhost | Medium | | |
| D3 | Port not exposed by firewall | `netstat -tlnp` / `ss -tlnp` (or Windows `netstat -ano`) | 3306 / 33060 not reachable from outside | High | | |
| D4 | Encrypted connections required for remote access | `SHOW VARIABLES LIKE 'require_secure_transport';` | `ON` if any non-local connection | Medium | | |
| D5 | Up-to-date TLS only | `SHOW VARIABLES LIKE 'tls_version';` | `TLSv1.2,TLSv1.3` | Medium | | |
| D6 | No DNS dependency for host matching | `SHOW VARIABLES LIKE 'skip_name_resolve';` | `ON` | Low | | |
| D7 | Connection limits | `SHOW VARIABLES LIKE 'max_connections';` / `SHOW CREATE USER` | Reasonable value; `MAX_USER_CONNECTIONS` set for app | Low | | |

### E. Logging & monitoring

| ID | Control | Check | Expected | Sev. | Before | After |
|---|---|---|---|---|---|---|
| E1 | Error log enabled and detailed | `SHOW VARIABLES LIKE 'log_error%';` | File path set, `log_error_verbosity = 3` (logs failed connections) | High | | |
| E2 | Binary log enabled | `SHOW VARIABLES LIKE 'log_bin';` | `ON` | High | | |
| E3 | Binlog retention defined | `SHOW VARIABLES LIKE 'binlog_expire_logs_seconds';` | Covers at least the backup interval (e.g. 7 days) | Medium | | |
| E4 | General log off in normal use | `SHOW VARIABLES LIKE 'general_log';` | `OFF` (verbose, may contain sensitive data) | Medium | | |
| E5 | Application audit logging active | Perform a fictional claim operation, then verify the appropriate `audit_logs` or `security_events` entry | Event recorded | Critical | | |
| E6 | Audit triggers present | `SHOW TRIGGERS FROM claimshield;` | All planned triggers present | High | | |
| E7 | Log files protected | `ls -l` on the log directory | Readable only by `mysql` user / admins | Medium | | |

### F. Server configuration

| ID | Control | Check | Expected | Sev. | Before | After |
|---|---|---|---|---|---|---|
| F1 | `LOAD DATA LOCAL` disabled | `SHOW VARIABLES LIKE 'local_infile';` | `OFF` | High | | |
| F2 | File import/export restricted | `SHOW VARIABLES LIKE 'secure_file_priv';` | A dedicated directory or `NULL`, never empty | High | | |
| F3 | Strict SQL mode | `SELECT @@sql_mode;` | Contains `STRICT_TRANS_TABLES` | Medium | | |
| F4 | Symbolic links disabled | `SHOW VARIABLES LIKE 'have_symlink';` | `DISABLED` | Low | | |
| F5 | Test database removed | `SHOW DATABASES;` | No `test` database | Medium | | |
| F6 | Supported, patched version | `SELECT VERSION();` | 8.4 LTS, latest patch release | High | | |
| F7 | Data-at-rest encryption for sensitive tables (optional) | `SELECT TABLE_NAME, CREATE_OPTIONS FROM information_schema.TABLES WHERE TABLE_SCHEMA='claimshield';` | `ENCRYPTION='Y'` on sensitive tables if keyring is configured | Medium | | |
| F8 | Server not running as root (OS) | `ps -o user= -p $(pgrep mysqld)` | `mysql` user | High | | |
| F9 | Data directory permissions | `ls -ld /var/lib/mysql` | Owned by `mysql`, mode `750` or stricter | High | | |

### G. Backup protection

| ID | Control | Check | Expected | Sev. | Before | After |
|---|---|---|---|---|---|---|
| G1 | Backups run with dedicated read-only account | `SHOW GRANTS FOR 'claimshield_backup'@'localhost';` | See C7 | High | | |
| G2 | No password in scripts or command line | Review `backup.sh`, `ps` during backup | Password in protected option file only | High | | |
| G3 | Backups encrypted | `file` / `head` on backup file | Unreadable without key | High | | |
| G4 | Backup integrity checked | `sha256sum -c` | `OK` | Medium | | |
| G5 | Backups stored outside web root and Git | Check path and `.gitignore` | In `storage/backups/` (never under `public/`), ignored by Git | Critical | | |
| G6 | Backup folder permissions | `ls -ld` on backup folder | `700`, owned by backup operator | High | | |
| G7 | Retention applied | List backup folder | No files older than retention period | Low | | |
| G8 | Restore tested | Restore into `claimshield_restore` | Successful, integrity checks pass (see recovery plan §2.6) | Critical | | |

### H. Application ↔ database

| ID | Control | Check | Expected | Sev. | Before | After |
|---|---|---|---|---|---|---|
| H1 | App does not connect as `root` | PHP config / `SELECT USER()` from app | `claimshield_app` | Critical | | |
| H2 | DB credentials not in Git | `git log -p` search, `.gitignore` | `.env` / config ignored; only `.env.example` committed | Critical | | |
| H3 | Prepared statements everywhere | Code review (with Option B) | No query built by string concatenation | Critical | | |
| H4 | DB errors not shown to users | Trigger an error in the app | Generic message; details only in server log | Medium | | |
| H5 | Only `public/` is the web document root | Web server config; request `/src/`, `/storage/`, `/.env` | All return 404/403 | Critical | | |
| H6 | Database roles tested separately from application roles | Connect with each MySQL account and try forbidden statements | Denied by MySQL even if the app check is bypassed | High | | |

---

### Environment-specific assessment notes

ClaimShield development currently uses MySQL 8.4 through
Homebrew on macOS. Linux paths and service commands in
this checklist are illustrative, not universal.

- Discover the actual MySQL data directory with
  `SHOW VARIABLES LIKE 'datadir';`.
- Discover executable locations using `command -v mysql`
  and `brew --prefix mysql@8.4` where applicable.
- Verify file ownership using the actual service account
  rather than assuming a Linux `mysql` user.
- Check listening ports using platform-appropriate commands
  such as `lsof -nP -iTCP -sTCP:LISTEN` on macOS.
- Treat unavailable or obsolete server variables as N/A
  with documented justification, rather than falsely
  reporting a failed hardening control.
- Run the baseline assessment before changing server
  settings and preserve both before/after evidence.

Database connection lockout controls must not be confused
with PHP application's customer-login throttling.

The two-table audit architecture (`audit_logs` and
`security_events`) is the V1 implementation baseline.
The final privileges and logging checks will be validated
against the actual schema.

## 3. Before / after summary

To be filled after both assessments.

| Category | Controls | PASS before | PASS after |
|---|---|---|---|
| A. User accounts | 7 | | |
| B. Authentication | 5 | | |
| C. Privileges | 9 | | |
| D. Network | 7 | | |
| E. Logging | 7 | | |
| F. Configuration | 9 | | |
| G. Backup protection | 8 | | |
| H. App ↔ DB | 6 | | |
| **Total** | **58** | | |

## 4. Example remediation commands

> **Review-only examples.** Do not execute these commands blindly.
> Account definitions, grants, MySQL variables, filesystem paths,
> and service settings must be verified against the actual
> environment. Capture baseline evidence before making changes.
> The shared PHP database account must not be exposed to
> availability-threatening automatic lockout behavior.


```sql
-- A1 / F5: remove anonymous accounts and test database
DROP USER IF EXISTS ''@'localhost', ''@'%';
DROP DATABASE IF EXISTS test;

-- A7 / C1: application service account (review-only example)
-- Create only after validating credentials and the final schema.
-- PHP customer-login throttling is configured separately.
CREATE USER 'claimshield_app'@'localhost'
  IDENTIFIED BY '<strong password>';

-- Illustrative least-privilege grant; finalize per table and operation.
GRANT SELECT, INSERT, UPDATE ON claimshield.claims
  TO 'claimshield_app'@'localhost';
GRANT SELECT, INSERT, UPDATE         ON claimshield.customers TO 'claimshield_app'@'localhost';
GRANT EXECUTE ON PROCEDURE claimshield.sp_log_event           TO 'claimshield_app'@'localhost';

-- B2 / B3: password validation
INSTALL COMPONENT 'file://component_validate_password';
SET PERSIST validate_password.policy = 'STRONG';
SET PERSIST validate_password.length = 12;
SET PERSIST password_history = 5;

-- E1 / F1: logging and file access
SET PERSIST log_error_verbosity = 3;
SET PERSIST local_infile = OFF;
```

```ini
# my.cnf / my.ini — settings that need a restart
[mysqld]
bind_address      = 127.0.0.1
mysqlx            = OFF
skip_name_resolve = ON
secure_file_priv  = /var/lib/mysql-files
binlog_expire_logs_seconds = 604800
```

> Exact grants per table will follow the final schema and the RBAC design.
