
# ClaimShield — Security Test Implementation

## 1. Overview

This document describes Phase 2C: Authentication &
Authorization Security Test Foundation.

The objective is to verify implemented security controls
using PHPUnit while documenting tests that depend on
unfinished application components.

## 2. Test Infrastructure

- PHP 8.3+
- PHPUnit 13
- Composer
- Synthetic test data
- Isolated PHP processes for session-based tests

Security tests are located in:

- `tests/Security/AuthenticationSecurityTest.php`
- `tests/Security/AuthorizationSecurityTest.php`

Reusable fixtures:

- `tests/Fixtures/SecurityUserFactory.php`
- `tests/Fixtures/SecurityClaimFactory.php`

The security test suite is registered in `phpunit.xml`.

## 3. Implemented Authentication Tests

| Test | Reference | Status |
|---|---|---|
| Secure password hashing | AUTH-05 | Implemented — PHP functions only |
| Different hashes for identical passwords | AUTH-05 | Implemented — PHP functions only |
| Logout invalidates authentication | AUTH-07 | Implemented |
| Forged session role rejected | AUTH-09 | Implemented |

Existing unit tests additionally cover successful and
failed login, disabled accounts, invalid roles, session
regeneration, and session configuration.

The PHP hashing tests do not verify database password
storage. That portion of AUTH-05 remains pending.

## 4. Implemented Authorization Tests

| Test | Reference | Status |
|---|---|---|
| Customer denied manager-only access | AC-18 | Partial — middleware only |
| Administrator denied manager-only access | AC-33 | Partial — middleware only |
| Adjuster denied manager-only access | AC-14 | Partial — middleware only |

These tests verify `RoleMiddleware` behavior.

They do not exercise actual claim approval or rejection
endpoints, which are not yet available.

## 5. Pending Security Tests

The following scenarios depend on claim repositories,
authorization services, HTTP routes, or database fixtures.

| Reference | Scenario | Dependency |
|---|---|---|
| AC-01 / AUTH-08 | Anonymous protected-route access | Protected HTTP routes |
| AC-05 | Customer A accesses Customer B's claim | Claim ownership checks |
| AC-11 | Adjuster accesses unassigned claim | Claim assignment checks |
| AC-16 | Manager approves/rejects claim | Claim decision service |
| AC-27 | Customer edits submitted claim | Claim update endpoint |
| AC-28 | Customer withdraws submitted claim | Withdrawal handling |
| AC-29 | Manager accesses company-wide claims | Claim access service |
| AC-30 | Manager reassigns adjuster | Assignment service |
| AC-31 | Former adjuster accesses reassigned claim | Current assignment checks |
| AC-32 | Administrator accesses claim details | Claim access service |

No pending scenario is counted as passed.

## 6. Synthetic Test Fixtures

`SecurityUserFactory` provides fictional identities
for customers, adjusters, managers, and administrators.

`SecurityClaimFactory` provides fictional claims with
ownership and adjuster-assignment relationships.

All identifiers are synthetic. They are not assumed to
exist in MySQL.

Fixtures do not contain real personal information.

## 7. Test Execution

Install dependencies:

```bash
composer install
```

Run all registered tests:

```bash
composer test
```

Run authentication security tests:

```bash
./vendor/bin/phpunit tests/Security/AuthenticationSecurityTest.php
```

Run authorization security tests:

```bash
./vendor/bin/phpunit tests/Security/AuthorizationSecurityTest.php
```

## 8. Current Test Evidence

Local PHPUnit execution:

- Environment: PHP 8.5.12
- Total: 24 tests
- Assertions: 66
- Failures: 0

Result:

`OK (24 tests, 66 assertions)`

This result covers the registered unit and security
tests, not the pending HTTP and database integration tests.

## 9. Dependencies and Coordination

Before implementing claim-level authorization tests,
the team must agree on:

- Protected endpoint names and HTTP methods.
- User identity and application role conventions.
- Claim and assignment schema.
- Resource ownership rules.
- Test database setup and reset strategy.
- Expected HTTP response codes.
- Audit evidence for denied operations.

These decisions must be coordinated with the technical
lead before implementing integration tests.

## 10. Limitations

Passing PHP unit tests does not establish that the
complete application is secure.

The present suite does not yet verify:

- HTTP request authorization.
- Database-backed claim ownership.
- Real claim approval or rejection.
- CSRF protection.
- Session expiration policies.
- Security audit events.
- Database privilege enforcement.

These controls require further implementation and testing.

## 11. Next Phase

Once the required application components exist:

1. Implement claim-level security integration tests.
2. Run authorized and unauthorized access scenarios.
3. Verify denied operations leave database records unchanged.
4. Verify required security audit events.
5. Capture reproducible test evidence.
6. Update the matrix traceability and test results.
```
