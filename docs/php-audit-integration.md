# ClaimShield — PHP Audit Integration & Security Monitoring (Phase 3)

**Owner:** Heba · **Branch:** `feat/php-audit-integration` (based on `feat/phase3-application-integration`, PR #22)
**Approved design:** Phase 3 proposal reviewed by Aymane on 2026-11-29 (decisions 1–8 below)
**Database layer:** unchanged (Phase 2B `audit_schema.sql` / `audit_triggers.sql`); one additive grants file
**Evidence:** `evidence/phase3/` — PHPUnit 153 tests (0 failures), HTTP smoke 15/15, SQL regression 67/67

---

## 1. Approved decisions

| # | Decision | Where it is implemented |
|---|---|---|
| 1 | One memoized business PDO per HTTP request, shared by authentication, audit context, recorder and claim repositories | `Audit\AuditRequestScope::pdo()`, `public/index.php` |
| 2 | `RoleCheckerInterface` implemented by `RoleMiddleware` (unchanged behaviour) and `AuditedRoleMiddleware` | `Middleware\RoleCheckerInterface`, `Audit\AuditedRoleMiddleware` |
| 3 | Heba implements I1–I7 on the PR #22 controllers | `LoginController`, `LogoutController`, `DashboardController`, `index.php` |
| 4 | `LOGIN_FAILURE` with generic `AUTH_FAILED`; boolean `login()` kept; no `LOGIN_BLOCKED` / `ACCOUNT_LOCKED` | `SecurityEvent::loginFailure()`, `SecurityEventType` (lockout types absent) |
| 5 | Fail closed for the dashboard and critical writes; controlled fail-open for login/logout telemetry | §5 |
| 6 | `claimshield_monitor`, `MONITOR_DB_USER`, `MONITOR_DB_PASSWORD` | `Config\MonitoringDatabase`, `database/audit/audit_monitor_grants.sql`, `.env.example` |
| 7 | Only validated `REMOTE_ADDR`; no forwarded headers | `Audit\RequestContext` |
| 8 | Namespaces `ClaimShield\Audit`, `ClaimShield\Monitoring`; route `GET /admin/security-events`, ADMIN only | `src/Audit`, `src/Monitoring`, `Controllers\SecurityEventsController` |

## 2. Service interfaces

### 2.1 `Audit\RequestContext`
Immutable, sanitized request data: `requestId()` (32 random hex chars), `sourceIp()` (validated `REMOTE_ADDR`), `method()`, `path()` (query string and fragment removed, max 255 chars), `userAgent()` (max 255 chars, no control characters).
Build it with `RequestContext::fromGlobals($_SERVER)`, or with `forCli()` in scripts and tests.

### 2.2 `Audit\AuditContextInterface` → `MySqlAuditContext`

| Method | Contract |
|---|---|
| `beginRequest(RequestContext)` | Calls `sp_audit_clear_context()` first, always. Throws `AuditContextException` if it fails. |
| `bindAuthenticatedUser(array $currentUser)` | Accepts only the array returned by `AuthenticationService::currentUser()` (int id > 0). Refused before `beginRequest()`. Calls `sp_audit_set_context(id, request id, ip)`. |
| `requireAttribution(): int` | **Guard for critical writes.** Checks on the connection that `@cs_audit_user_id` equals the bound user. Throws `AuditContextException` otherwise. |
| `clear()` | Clears the context. Idempotent, never throws. |

`NullAuditContext` is the default in controllers built without audit dependencies (existing tests). Its `requireAttribution()` still **fails closed**.

### 2.3 Security events

- **`SecurityEventType`**: the APPLICATION events only. Database-only events and the lockout events are deliberately absent.
- **`SecurityEvent`**: named constructors `loginSuccess`, `loginFailure`, `logout`, `unauthenticatedAccess`, `accessDenied`, `invalidWorkflowAction`, `csrfFailure`, `sensitiveRecordViewed`, `documentDownloaded`, `dashboardViewed`, plus `withDetails()`:
  - resource types and reason codes are validated against the database allow-lists;
  - details are limited to ≤ 10 snake_case keys with scalar values;
  - keys that look like secrets or personal identifiers are refused (`pass`, `token`, `csrf`, `session`, `email`, `identifier`…).

| Recorder | Behaviour |
|---|---|
| `MySqlSecurityEventRecorder` (strict) | Calls `sp_record_security_event` on the business PDO. **Throws `LogicException` if a transaction is open.** Throws `SecurityEventRecordingException` on failure; the message holds only the event type and SQLSTATE. |
| `FailOpenSecurityEventRecorder` | Wraps the strict recorder. On storage failure it writes one sanitized `error_log` line (event type, request id, SQLSTATE) and continues. Programming errors (`LogicException`) are re-thrown. |
| `NullSecurityEventRecorder` | Records nothing (default for existing controller tests). |

The raw login identifier only travels to the stored procedure, which stores its SHA-256 hash. PHP never logs it.

### 2.4 Authorization hook
`AuditedRoleMiddleware implements RoleCheckerInterface` wraps any role checker and returns **the same status**. It also records 401 as `UNAUTHENTICATED_ACCESS` and 403 as `ACCESS_DENIED` (`ROLE_NOT_PERMITTED`), with a resource type (`page`, `security_dashboard`…).

### 2.5 Request wiring: `Audit\AuditRequestScope`

| Method | Purpose |
|---|---|
| `pdo()` | The single business connection. **Atomic initialization:** connect, `beginRequest()`, and only then cache and return the connection. If `beginRequest()` fails, the connection is discarded, the scope is marked failed and the exception propagates; every later accessor call in the request throws `AuditContextException` (no retry, no reconnection), so an uncleared connection can never be obtained. On success, `close()` is registered at shutdown |
| `authentication()` | `AuthenticationService` on that PDO; binds the user if `currentUser()` validates the session |
| `events()` / `strictEvents()` | Fail-open / strict recorders on that PDO |
| `roleChecker($resourceType)` | `AuditedRoleMiddleware` around `RoleMiddleware` |
| `securityMonitoring()` | Monitoring service; the monitor connection is created lazily (§2.6) |
| `close()` | Clears the context. Called in `index.php`'s `finally` and at shutdown |

### 2.6 Monitoring: `GET /admin/security-events`

| Component | Role |
|---|---|
| `Monitoring\SecurityEventFilter::fromQuery($_GET)` | `from`/`to` (YYYY-MM-DD, ≤ 90 days, default 7), `severity`, `category`, `event_type` (allow-lists), `page`, `limit` (≤ 100). Anything else → 400 |
| `Monitoring\SecurityMonitoringService` | 1) ADMIN check (audited). 2) Only then open the monitor connection. 3) Read the view. 4) Record `SECURITY_DASHBOARD_VIEWED` with the **strict** recorder. Any failure → 503, no data |
| `Monitoring\SecurityMonitoringRepository` | Parameterized `SELECT` on `v_security_dashboard`: events (newest first), total, severity summary |
| `Config\MonitoringDatabase` | `MONITOR_DB_USER` / `MONITOR_DB_PASSWORD`, session `READ ONLY` |
| `Controllers\SecurityEventsController` | JSON response (`events`, `total`, `summary`, `filter`), `Cache-Control: no-store`. Invalid filters return 401/403 to non-admins (role check first), 400 to admins |

The JSON never contains identifier hashes, user agents, details, `db_account` or audit values: the view does not expose them.

## 3. Integration points

| # | Where | What happens | Failure policy |
|---|---|---|---|
| I1 | `index.php` → `AuditRequestScope::pdo()` | One PDO; stale context cleared before any query | **Fail closed** (500): no request runs on a connection whose context could not be cleared |
| I2 | `AuditRequestScope::authentication()` | User bound right after `currentUser()` validated the session | **Fail closed** (`AuditContextException` → 500) |
| I3 | `LoginController::submit()`, invalid CSRF | `CSRF_VALIDATION_FAILED` (user null) | Fail-open telemetry |
| I4 | `LoginController::submit()`, invalid input or wrong credentials | `LOGIN_FAILURE`, reason `AUTH_FAILED`; user-facing message unchanged | Fail-open telemetry |
| I5 | `LoginController::submit()`, success | `LOGIN_SUCCESS`, then the actor is bound | Event: fail-open. Binding: fail closed |
| I6 | `LogoutController::submit()` | `CSRF_VALIDATION_FAILED` / `UNAUTHENTICATED_ACCESS` / `LOGOUT`, then `clear()` **before** the session is destroyed | Fail-open telemetry; clearing never throws |
| I7 | `DashboardController` (type-hints `RoleCheckerInterface`) | 401 / 403 events through `AuditedRoleMiddleware` | Fail-open: an outage never turns a 403 into a 500, and the decision is unchanged |
| I8 | Claim workflow services (Asaad / Aymane, not yet merged) | `requireAttribution()` before each mutation; denials recorded **after** `rollBack()` | **Fail closed**: no unaudited successful change (§4) |
| I9 | Claim / customer / document read endpoints (future) | `sensitiveRecordViewed` / `documentDownloaded` | To decide per endpoint; fail-open by default |
| I10 | `GET /admin/security-events` | §2.6 | **Fail closed** (503, no data) |

Cleanup paths are tested:
- normal end of request: `finally` in `index.php`;
- exception: `finally`;
- fatal error or `exit`: shutdown function;
- logout: `LogoutController`.

## 4. Critical business writes: no silent continuation

An audit-context initialization failure **must stop critical writes**. Three layers guarantee it:

1. **Initialization:** if `beginRequest()` cannot clear the context, `AuditRequestScope::pdo()` throws and the connection is never cached. The scope stays failed for the rest of the request: even if another component catches the exception and calls `pdo()`, `auditContext()` or `authentication()` again, it gets the same `AuditContextException`, never the connection (regression tests in `AuditRequestScopeInitializationTest` and `AuditContextIsolationTest`).
2. **Binding:** if `bindAuthenticatedUser()` fails, `AuditContextException` propagates, so the request never continues anonymously.
3. **Per write:** claim services call `$auditContext->requireAttribution()` immediately before each mutation, inside the service, before `beginTransaction()`. It re-reads `@cs_audit_user_id` on the connection. If the user is missing, or different from the bound one (for example, cleared by another component), it throws and the write does not start.

Even if PHP failed, the triggers would still record the change with `context_status = MISSING`, plus a `DATA_CHANGE_WITHOUT_APP_CONTEXT` event (Phase 2B, investigation query Q14). That is the detection net. `requireAttribution()` is the prevention.

Pattern for the claim services (I8):

```php
$actorId = $auditContext->requireAttribution();          // throws => no write
try {
    $transactions->run(function () use (...) { /* ownership, assignment, workflow checks + writes */ });
} catch (AccessDeniedException $denied) {                // repositories/transaction manager re-throw after rollBack()
    $events->record(SecurityEvent::accessDenied($actorId, 'claim', $claimId, 'NOT_ASSIGNED'), $request);
    throw $denied;                                       // controller answers 403
}
```

`MySqlSecurityEventRecorder` refuses to run while `$pdo->inTransaction()` is true, so an event can never be lost in a rolled-back transaction (integration test `SecurityEventPersistenceTest`).

## 5. Failure policies

| Path | Policy | Behaviour if the audit layer fails | Test |
|---|---|---|---|
| Context initialization / binding (I1, I2, I5 binding) | Fail closed (atomic, no retry within the request) | 500, no business code runs, connection never published | `AuditRequestScopeInitializationTest`, `AuditContextTest`, `AuditAttributionTest`, `AuditContextIsolationTest` |
| Critical claim mutations (I8) | Fail closed | `requireAttribution()` throws, so there is no write | `AuditContextTest::testCriticalWritesAreRefused*`, `AuditAttributionTest::testCriticalWriteGuard*` |
| Login / logout / CSRF / 401 / 403 telemetry (I3–I7) | Controlled fail-open | Request continues; one sanitized `error_log` line | `RecordersTest::testFailOpen*`, `SecurityEventPersistenceTest::testStrictRecorderFails…` |
| Admin dashboard (I10) | Fail closed | 503, no events returned | `MonitoringAccessTest::testDashboardFailsClosed*` |
| Recording inside a transaction | Programming error | `LogicException`, never swallowed | `RecordersTest`, `SecurityEventPersistenceTest` |

Operational log lines never contain passwords, session ids, CSRF tokens, login identifiers or event details. The tests assert this.

## 6. Database requirements

| Account | Needs | Provided by |
|---|---|---|
| `claimshield_app` | EXECUTE `sp_audit_set_context`, `sp_audit_clear_context`, `sp_record_security_event` (already in `audit_app_grants.sql`); **no** privilege on `v_security_dashboard`, `security_events` or `audit_logs` | Phase 2B (unchanged) |
| `claimshield_monitor` | **SELECT on `v_security_dashboard` only** | New: `database/audit/audit_monitor_grants.sql` (additive; no `CREATE USER`, no credentials) |
| `claimshield_audit_owner` | Unchanged, ACCOUNT LOCK | Phase 2B |

**Install order:** `schema.sql` → `seeds.sql` → `audit_schema.sql` → `audit_triggers.sql` → `audit_app_grants.sql` → **`audit_monitor_grants.sql`**.

**Configuration:**
- `.env.example` gains `MONITOR_DB_USER=claimshield_monitor` and `MONITOR_DB_PASSWORD=replace_with_local_secret`.
- Real values stay in the git-ignored `.env`.
- The monitor account is provisioned separately, with a generated secret.

## 7. Integration instructions

- **New routes and controllers:** get every service from `$scope` in `public/index.php`. Never call `Database::connect()` directly, or the audit context is lost.
- **Protected pages:** type-hint `RoleCheckerInterface` and pass `$scope->roleChecker('<resource type>')`.
- **Claim services (Asaad):**
  - repositories receive `$scope->pdo()` in their constructor;
  - `TransactionManager::run()` rolls back and **re-throws**;
  - services call `requireAttribution()` before mutations and record denials after the rollback (§4);
  - repositories do no audit logging: the triggers attribute their writes.
- **Sensitive reads:** after a successful authorization, call `$scope->events()->record(SecurityEvent::sensitiveRecordViewed($user['id'], 'claim', $claimId), $scope->request())`.
- **Dashboard UI:** consume `GET /admin/security-events` (JSON). Add HTML escaping when rendering `request_path`.

## 8. Running the tests

**Unit and security tests** need no database, as in CI:

```bash
composer install
vendor/bin/phpunit      # MySQL integration tests are skipped without credentials
```

**MySQL integration tests** (disposable database only):

```bash
# 1. Provision the accounts once (generated secrets, never committed):
#    claimshield_audit_owner (ACCOUNT LOCK), claimshield_app, claimshield_monitor, claimshield_investigator
# 2. Build the disposable database
ADMIN_CNF=~/.claimshield-admin.cnf bash scripts/setup-audit-integration-db.sh
# 3. Run PHPUnit with credentials taken from the environment
export CLAIMSHIELD_IT_APP_PASSWORD=... CLAIMSHIELD_IT_MONITOR_PASSWORD=... CLAIMSHIELD_IT_INVESTIGATOR_PASSWORD=...
export CLAIMSHIELD_IT_DB_HOST=127.0.0.1 CLAIMSHIELD_IT_DB_PORT=3306   # optional
vendor/bin/phpunit --testdox
```

**HTTP smoke test** against the real front controller:
- Point `.env` to the disposable database.
- Set test-only passwords for one ADMIN and one CUSTOMER fixture **in that database only**.
- Then run:

```bash
php -S 127.0.0.1:8099 -t public &
ADMIN_EMAIL=... ADMIN_PASSWORD=... CUSTOMER_EMAIL=... CUSTOMER_PASSWORD=... \
INVESTIGATOR_CNF=~/.claimshield-investigator.cnf bash scripts/http-audit-smoke.sh
```

**SQL regression** (Phase 2B, unchanged):

```bash
ADMIN_CNF=~/.claimshield-admin.cnf APP_CNF=~/.claimshield-app.cnf bash database/audit/tests/run_audit_tests.sh
```

### Test inventory (79 new tests)

| Suite | File | Covers |
|---|---|---|
| Unit | `Audit/RequestContextTest` | Query string stripped, only validated `REMOTE_ADDR`, method allow-list, UA sanitization, unique ids |
| Unit | `Audit/SecurityEventTest` | Mappings, generic `AUTH_FAILED`, no DB-only or lockout types, resource/reason validation, refused secret/PII detail keys |
| Unit | `Audit/RecordersTest` | Refusal inside a transaction, sanitized failures, fail-open log line, programming errors not swallowed |
| Unit | `Audit/AuditContextTest` | Clear-first, bind rules, `requireAttribution()` fail closed, one PDO per scope, cleanup after exception |
| Unit | `Audit/AuditRequestScopeInitializationTest` | Review regression: first initialization fails and propagates; connection not returned; later calls cannot bypass `beginRequest()` even after a transient outage (no reconnection); no stale actor reachable through any accessor; success path still publishes a cleared connection |
| Unit | `Audit/SecurityEventFilterTest` | Defaults, allow-lists, SQL-looking input rejected, date/period/paging limits |
| Security | `Audit/ControllerAuditEventsTest` | Events produced by I3–I7, actor bound only after a valid login, context cleared on logout, decisions unchanged |
| Security | `Audit/MonitoringAccessTest` | CUSTOMER/ADJUSTER/MANAGER/anonymous denied, **monitor connection never opened**, admin read audited and redacted, fail closed (audit or DB outage), sanitized logs |
| Integration | `Audit/AuditAttributionTest` | Bound user = `TRUSTED` actor with role, request id and IP; guard refuses unbound or cleared context |
| Integration | `Audit/AuditContextIsolationTest` | Same connection: user A → anonymous B (`MISSING`, never A) → user C; scope cleanup after an exception; **real MySQL failure** (stale actor on a connection where `sp_audit_clear_context` cannot run) is never published, even on retry |
| Integration | `Audit/SecurityEventPersistenceTest` | Denied workflow: recording refused in the transaction, persisted after rollback, data unchanged; strict vs fail-open on a real outage |
| Integration | `Audit/MonitoringPrivilegeTest` | `claimshield_app` cannot read view or tables (1142); monitor limited to the view (1142/1370); repository output has no sensitive columns |
| Integration | `Audit/RedactionTest` | Only the SHA-256 of the normalized e-mail stored; path without query string; safe details kept; no password hash anywhere |

These tests do not duplicate Ghizlane's suite: they assert **audit events and context handling**. Authentication, session and CSRF behaviour stay covered by the existing tests.

## 9. Evidence (`evidence/phase3/`)

| File | Result |
|---|---|
| `phpunit-audit-integration.log` | 153 tests, 413 assertions, 0 failures: the 69 existing tests, 79 new audit tests, and the 5 tests of `MySqlAuthenticationTest`. The new Integration suite now picks these 5 up; they are skipped because they need their own fixture credentials |
| `http-audit-smoke.log` | 15/15 HTTP checks + the 12 security events produced, listed from the investigator view |
| `audit-sql-regression.log` | Phase 2B SQL suite: 67 passed, 0 failed |

Environment: PHP 8.4.28, PHPUnit 13.4.6, MySQL 8.4.6, disposable database `claimshield_phase3_test`, fictional seed data. In CI mode (no credentials): 153 tests, 0 failures, 18 skipped. No credentials or password hashes appear in the evidence.

## 10. Not in this PR

- Claim workflow services and their routes (Asaad / Aymane). This PR only provides `requireAttribution()`, the recorder and the documented pattern for them.
- Lockout policy, so no `LOGIN_BLOCKED` / `ACCOUNT_LOCKED` events (decision 4).
- Dashboard HTML UI (the JSON backend is ready).
- Backup/restore and incident simulation (next milestone).
