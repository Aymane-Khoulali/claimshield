
# ClaimShield — Phase 3 Security Integration Test Matrix

## 1. Purpose

This matrix tracks Phase 3 authentication, authorization,
HTTP security, audit integration, and database security testing.

Each scenario is classified as:

- VERIFIED: Test implemented and successfully executed.
- COVERED: Existing automated test covers the scenario.
- READY: Implementation can begin using available components.
- BLOCKED: Required functionality or test infrastructure is unavailable.

A passing unit test does not establish that the equivalent
HTTP or MySQL integration behavior is secure.

## 2. Authentication and Session Security

| ID | Scenario | Status | Evidence / Dependency |
|---|---|---|---|
| P3-A01 | Role revoked after login invalidates session | VERIFIED | AuthenticationSecurityTest |
| P3-A02 | Successful login regenerates session ID | VERIFIED | AuthenticationSecurityTest |
| P3-A03 | Incorrect password rejected | COVERED | AuthenticationServiceTest |
| P3-A04 | Unknown account rejected | COVERED | AuthenticationServiceTest |
| P3-A05 | Disabled account rejected | COVERED | AuthenticationServiceTest |
| P3-A06 | Account disabled after login invalidates session | COVERED | AuthenticationServiceTest |
| P3-A07 | Role changed after login invalidates session | COVERED | AuthenticationServiceTest |
| P3-A08 | Deleted account invalidates session | COVERED | AuthenticationServiceTest |
| P3-A09 | Session role spoofing rejected | COVERED | AuthenticationSecurityTest |
| P3-A10 | Logout invalidates authenticated session | COVERED | AuthenticationSecurityTest |
| P3-A11 | Anonymous middleware access denied | COVERED | RoleMiddlewareTest |
| P3-A12 | Locked account rejected | VERIFIED | AuthenticationServiceTest — locked account rejected |
| P3-A13 | Real MySQL role revocation during active session | VERIFIED | evidence/final/http-workflow.txt — prior session denied after role replacement |
| P3-A14 | Secure session cookie configuration | COVERED | SessionManagerTest — unit level |

## 3. Claim-Level Authorization

| ID | Scenario | Status | Dependency |
|---|---|---|---|
| P3-C01 | Customer accesses own claim | VERIFIED | HTTP owner claim detail |
| P3-C02 | Customer denied another customer's claim | VERIFIED | HTTP cross-customer claim denied |
| P3-C03 | Adjuster accesses assigned claim | VERIFIED | HTTP assigned adjuster claim |
| P3-C04 | Adjuster denied unassigned claim | VERIFIED | HTTP unassigned adjuster denied |
| P3-C05 | Former adjuster denied after reassignment | VERIFIED | HTTP former adjuster claim and document denied |
| P3-C06 | Newly assigned adjuster gains access | VERIFIED | HTTP replacement adjuster records assessment |
| P3-C07 | Manager approves eligible claim | VERIFIED | HTTP manager decision and customer final status |
| P3-C08 | Non-manager denied approval/rejection | VERIFIED | Incident drill — adjuster approval denied |
| P3-C09 | Administrator denied claim details | VERIFIED | HTTP administrator claim denied |
| P3-C10 | Unauthorized write leaves data unchanged | VERIFIED | ClaimWorkflowPersistenceTest — rejected assignment leaves version and history unchanged |

## 4. HTTP and CSRF Security

| ID | Scenario | Status | Dependency |
|---|---|---|---|
| P3-H01 | Anonymous user denied protected HTTP page | VERIFIED | HTTP workflow and audit smoke |
| P3-H02 | Direct unauthorized HTTP request denied | VERIFIED | HTTP workflow and incident drill |
| P3-H03 | Missing CSRF token rejected | VERIFIED | LoginControllerTest |
| P3-H04 | Invalid CSRF token rejected | VERIFIED | HTTP audit smoke H03 |
| P3-H05 | Sensitive output correctly escaped | VERIFIED | HTTP workflow — submitted markup escaped in claim detail |
| P3-H06 | Session cookie security in HTTP response | COVERED | SessionManagerTest verifies cookie settings; local browser is loopback HTTP |

## 5. Audit Integration

| ID | Scenario | Status | Dependency |
|---|---|---|---|
| P3-U01 | Correct actor attributed to security event | VERIFIED | AuditAttributionTest and incident timeline |
| P3-U02 | Authorization denial produces audit event | VERIFIED | HTTP audit smoke and incident timeline |
| P3-U03 | Transaction rollback preserves audit requirements | VERIFIED | SecurityEventPersistenceTest — rollback and denial outside transaction |
| P3-U04 | Audit context isolated between requests | VERIFIED | AuditContextIsolationTest |
| P3-U05 | Passwords and secrets redacted | VERIFIED | RedactionTest and HTTP audit smoke H12/H15 |
| P3-U06 | Administrator monitoring access restricted | VERIFIED | MonitoringPrivilegeTest and HTTP audit smoke |

## 6. Database and Regression Security

| ID | Scenario | Status | Dependency |
|---|---|---|---|
| P3-D01 | SQL injection input cannot bypass user lookup | VERIFIED | Controlled MySQL SQL injection experiment and MySqlUserRepositoryTest |
| P3-D02 | Multiple active roles fail closed | COVERED | MySqlUserRepositoryTest — SQLite |
| P3-D03 | Revoked database role fails lookup | COVERED | MySqlUserRepositoryTest — SQLite |
| P3-D04 | MySQL authentication integration | VERIFIED | MySqlAuthenticationTest, live suite |
| P3-D05 | Restricted database account denied claims SELECT | VERIFIED | Native-role restricted authentication account, live suite |
| P3-D06 | Assignment transaction rollback | VERIFIED | ClaimWorkflowPersistenceTest — invalid reassignment rollback |
| P3-D07 | Audit trigger regression | VERIFIED | evidence/phase3/audit-sql-regression.log and live audit tests |

## 7. Execution Evidence

### Historical local PHPUnit baseline (November checkpoint)

- PHP: 8.5.12
- PHPUnit: 13.4.6
- Tests: 42 passed
- Assertions: 114
- Failures: 0

Command:

`composer test`

The registered suite includes unit and security tests.
MySQL integration and standalone audit scripts are not
included in this result.

### Final live verification (19 December 2026)

The completed MySQL/PHP suite includes the application workflow, native role privileges, login throttling and encryption tests. The current execution evidence is recorded in evidence/final/. The historical baseline above is retained for traceability.

## 8. Team Coordination (historical checkpoint)

### Aymane — Application Integration

Confirm claim service interfaces, protected routes,
approval/rejection methods, CSRF behavior, and role checks.

### Heba — Audit Integration

Confirm actor attribution, denial logging, audit context,
redaction, rollback behavior, and monitoring authorization.

### Asaad — Database Integration

Confirm a disposable MySQL testing environment, account
privileges, schema fixtures, transaction boundaries, and
safe audit-regression execution.

## 9. Testing Rules

- Never modify production or shared test data.
- Never modify application business logic to force tests to pass.
- Do not report unavailable functionality as passing.
- Report failed security controls to their implementation owner.
- Capture reproducible evidence for every executed test.
- Keep existing PHPUnit and audit regression tests passing.
