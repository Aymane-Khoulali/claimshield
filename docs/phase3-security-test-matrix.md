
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
| P3-A12 | Locked account rejected | BLOCKED | Lockout policy and account status implementation |
| P3-A13 | Real MySQL role revocation during active session | BLOCKED | Disposable MySQL database and approved fixture |
| P3-A14 | Secure session cookie configuration | COVERED | SessionManagerTest — unit level |

## 3. Claim-Level Authorization

| ID | Scenario | Status | Dependency |
|---|---|---|---|
| P3-C01 | Customer accesses own claim | BLOCKED | Claim service |
| P3-C02 | Customer denied another customer's claim | BLOCKED | Claim ownership authorization |
| P3-C03 | Adjuster accesses assigned claim | BLOCKED | Claim assignment service |
| P3-C04 | Adjuster denied unassigned claim | BLOCKED | Claim assignment authorization |
| P3-C05 | Former adjuster denied after reassignment | BLOCKED | Reassignment workflow |
| P3-C06 | Newly assigned adjuster gains access | BLOCKED | Reassignment workflow |
| P3-C07 | Manager approves eligible claim | BLOCKED | Claim decision service |
| P3-C08 | Non-manager denied approval/rejection | BLOCKED | Claim decision service |
| P3-C09 | Administrator denied claim details | BLOCKED | Claim access authorization |
| P3-C10 | Unauthorized write leaves data unchanged | BLOCKED | Claim service and disposable database |

## 4. HTTP and CSRF Security

| ID | Scenario | Status | Dependency |
|---|---|---|---|
| P3-H01 | Anonymous user denied protected HTTP page | BLOCKED | Protected HTTP routes |
| P3-H02 | Direct unauthorized HTTP request denied | BLOCKED | Protected HTTP routes |
| P3-H03 | Missing CSRF token rejected | BLOCKED | CSRF implementation |
| P3-H04 | Invalid CSRF token rejected | BLOCKED | CSRF implementation |
| P3-H05 | Sensitive output correctly escaped | BLOCKED | Rendered application views |
| P3-H06 | Session cookie security in HTTP response | BLOCKED | Running application and HTTP test setup |

## 5. Audit Integration

| ID | Scenario | Status | Dependency |
|---|---|---|---|
| P3-U01 | Correct actor attributed to security event | BLOCKED | Audit integration and isolated database |
| P3-U02 | Authorization denial produces audit event | BLOCKED | Authorization-to-audit integration |
| P3-U03 | Transaction rollback preserves audit requirements | BLOCKED | Agreed transaction/audit behavior |
| P3-U04 | Audit context isolated between requests | BLOCKED | Request context integration |
| P3-U05 | Passwords and secrets redacted | BLOCKED | Audit application integration |
| P3-U06 | Administrator monitoring access restricted | BLOCKED | Monitoring routes and authorization |

## 6. Database and Regression Security

| ID | Scenario | Status | Dependency |
|---|---|---|---|
| P3-D01 | SQL injection input cannot bypass user lookup | COVERED | MySqlUserRepositoryTest — SQLite |
| P3-D02 | Multiple active roles fail closed | COVERED | MySqlUserRepositoryTest — SQLite |
| P3-D03 | Revoked database role fails lookup | COVERED | MySqlUserRepositoryTest — SQLite |
| P3-D04 | MySQL authentication integration | BLOCKED | Disposable MySQL test environment |
| P3-D05 | Restricted database account denied claims SELECT | BLOCKED | Dedicated MySQL test account |
| P3-D06 | Assignment transaction rollback | BLOCKED | Claim assignment service |
| P3-D07 | Audit trigger regression | BLOCKED | Isolated MySQL audit test environment |

## 7. Execution Evidence

### Verified local PHPUnit baseline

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

## 8. Team Coordination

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
