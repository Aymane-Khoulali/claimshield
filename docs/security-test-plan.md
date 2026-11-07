# ClaimShield — Security Testing Plan

**Project:** Insurance Claims Management System  
**Owner:** Ghizlane Chahid — Security Testing & Access Control (Issue #3)  
**Status:** Planning only; tests are not implemented or executed  
**Proposed branch:** `test/security-planning`  
**References:** `docs/system-requirements.md`, `docs/architecture.md`, `docs/access-control-test-matrix.md`; professor's Database Security project brief

## 1. Purpose and scope

This plan describes reproducible security tests for ClaimShield's PHP/MySQL authentication, sessions, application authorization, SQL injection remediation, and database least privilege. It also defines evidence needed for the professor's before-and-after security assessment. Application authorization rules were confirmed by Aymane Khoulali on 7 November 2026. Testing will use only synthetic accounts/data in the team's authorized isolated lab. The intentionally vulnerable component must not be published, exposed to outside users, or deployed to production.

The PHP application and database schema are still under development. Accordingly, routes, PHPUnit classes, database objects, MySQL account names, fixtures, and exact status codes in this document are planned placeholders to be finalized with Aymane and Asaad. **No test results or security guarantees are asserted here.**

## 2. Test strategy and prerequisites

1. Use the confirmed application permission matrix and align test assertions with implemented routes and workflow states.
2. Obtain a reproducible isolated environment: approved PHP version, MySQL 8.4, Composer/PHPUnit, test configuration, and a dedicated test schema populated with fictional records.
3. Set up a repeatable fixture/seeding process with distinct users (two customers, two adjusters, one manager, one administrator) and a separate low-privilege application DB account. Never run tests against production or real customer data.
4. Record the baseline build/commit and environment configuration (redacting secrets). Reset test data between independent cases.
5. Execute positive and negative scenarios at three boundaries: PHP request/session, service/business authorization, and MySQL privilege enforcement.
6. Verify outcomes with both response assertions and independent database state checks; inspect audit events for security-relevant actions.
7. Preserve sanitized, timestamped evidence and summarize findings with severity, root cause, fix, and retest status.

**Pass criteria:** authorized operations succeed within their scope; unauthorized operations reveal no protected data, make no persistent changes, and generate an appropriate audit event. Error handling does not expose SQL details, passwords, session IDs, or connection strings.

## 3. Authentication and session test cases

| ID | Scenario | Procedure once implemented | Expected result | Evidence |
| --- | --- | --- | --- | --- |
| AUTH-01 | Valid login | Log in with a known fictional account and correct password | Authenticated session created; correct role/dashboard | PHPUnit result + redacted UI |
| AUTH-02 | Wrong password | Try valid account with incorrect password | Login denied; no authenticated session; failure audit event | Test output + audit row |
| AUTH-03 | Unknown user | Try nonexistent account | Login denied without revealing whether a username exists | Response + audit output |
| AUTH-04 | Missing/empty credentials | Submit empty username/password | Login denied safely; input handled without crash | PHPUnit output |
| AUTH-05 | Password storage | Inspect synthetic user's stored password representation in controlled DB test | No plaintext password; secure password hash; password verification functions correctly | Redacted schema/verification output |
| AUTH-06 | Session on login | Compare session identifier before and after successful login where PHP session architecture permits | Session ID regenerated on authentication to mitigate fixation | Automated assertion, never disclose identifier |
| AUTH-07 | Logout | Login, log out, replay protected request | Session invalidated; protected request denied | PHPUnit + UI |
| AUTH-08 | Direct unauthenticated access | Request a protected URL without login | Denied or redirected consistently; no protected data | HTTP output |
| AUTH-09 | Role spoofing | Change role-like client input or manually request a restricted route | Server uses trusted session identity and denies unauthorized action | Test output + DB unchanged |
| AUTH-10 | Session expiry | Use expired session if expiry rules are configured | Reauthentication required; stale session rejected | Automated test |
| AUTH-11 | Failed-login behavior | Perform a small, controlled series of incorrect attempts | Failure events captured; any agreed throttling/lockout policy enforced | Redacted audit trail |
| AUTH-12 | CSRF on state-changing action | Send a request without/with invalid CSRF protection token if browser forms require it | State-changing request denied; no DB change | Test + DB assertion |

The project's requirements explicitly require secure password storage, session management, logout, and failed-authentication handling. CSRF and lockout/throttling details are additional security checks to agree with the team, not requirements already confirmed as implemented.

## 4. Application access-control testing

Execute the cases in `docs/access-control-test-matrix.md` using the confirmed role policy. Explicitly prioritize: Customer A requesting Customer B's claim (AC-05); adjuster requesting an unassigned or formerly assigned claim (AC-11, AC-31); administrator requesting claim details or documents (AC-32); customer editing or withdrawing a submitted claim (AC-27, AC-28); and adjuster attempting to approve a claim (AC-14). Also verify that managers can access company-wide claims (AC-29) and reassign adjusters (AC-30). Make requests directly to server endpoints, not only through the UI. For each denied write, verify the relevant row and related records remain unchanged; for each sensitive read, verify protected information is absent. Capture a corresponding authorization denial audit entry where required.

## 5. Controlled SQL injection investigation and remediation

### 5.1 Safety and environment

- Aymane will identify a deliberately vulnerable **lab-only** search/filter or lookup component, isolated from the secure application routes and populated solely with fictional records.
- Restrict access to the authorized local lab. Disable public deployment and third-party targets. Create a database snapshot/seed before each demonstration.
- Use a DB account with minimal privileges, never the administrator/root account. Do not use destructive SQL or attempt to extract external data.
- Record only the exact payloads used in the approved internal experiment. Keep any vulnerable code segregated from deployable application paths and remove/disable it after demonstration.

### 5.2 Planned before-and-after scenarios

| ID | Input category | Vulnerable baseline check | Expected result after remediation |
| --- | --- | --- | --- |
| SQLI-01 | Ordinary exact-match input | Correct fictional record returned | Same legitimate behavior |
| SQLI-02 | Input containing an apostrophe | Observe whether string concatenation changes query behavior or produces raw SQL error | Treated as literal data; no SQL error leakage |
| SQLI-03 | Boolean-condition manipulation, lab-approved non-destructive payload | Demonstrate unauthorized expansion of search results only if vulnerable | No unauthorized expansion; parameter remains data |
| SQLI-04 | SQL comment / syntax manipulation, lab-approved | Determine whether injected syntax affects query logic | Injection syntax has no SQL execution effect |
| SQLI-05 | Invalid type or oversized input | Assess validation and error handling | Controlled validation/error response; no SQL details exposed |
| SQLI-06 | Re-run identical approved test after fix | Record original vulnerable outcome | Same input no longer exploitable; ordinary search still passes |

**Remediation:** replace concatenated input in data values with PDO prepared statements and bound parameters; validate expected types, ranges, and lengths on the server; handle exceptions without exposing SQL internals; ensure the application account cannot access unrelated tables. SQL identifiers such as table/column names require strict server-controlled allowlists rather than binding as values.

**Evidence chain:** baseline code excerpt (vulnerable path), version/commit, chosen synthetic dataset, exact approved test input, before response and DB query/result count, root-cause explanation, patched PDO code excerpt, identical retest, passing PHPUnit assertion, and evidence that unauthorized data is no longer returned. Explain both why the original query structure was altered and why bound parameters stop data being interpreted as SQL syntax.

## 6. MySQL roles and least-privilege tests

Application roles (Customer, Adjuster, Manager, Administrator) are **not automatically identical** to MySQL database roles. The PHP application may use one or more restricted DB service accounts while enforcing individual record ownership at the application layer. Confirm the actual DB account design with Asaad before writing executable SQL.

| ID | Scenario | Planned verification | Expected result |
| --- | --- | --- | --- |
| DB-01 | Inspect effective privileges | Run `SHOW GRANTS FOR 'account'@'host'` on each dedicated test account; inspect assigned and active roles | Privileges match documented job/function; no unnecessary global grants |
| DB-02 | Demonstrate `CREATE ROLE` and `GRANT` | On disposable lab accounts, create a restricted role and grant only an agreed table operation | Permitted operation succeeds and appears in grants |
| DB-03 | Denied sensitive read | Attempt `SELECT` on a table explicitly outside account scope | MySQL denies with permission error |
| DB-04 | Denied modification | Attempt `INSERT`, `UPDATE`, or `DELETE` without that privilege in a rolled-back/disposable fixture | MySQL denies; table unchanged |
| DB-05 | `REVOKE` regression | Revoke a granted privilege from a disposable role/account, then repeat the operation | Previously allowed operation now denied; effective grants updated |
| DB-06 | Restrict DDL and administration | Try a harmless prohibited DDL operation using a disposable test schema/account | Account cannot create/alter/drop protected schema objects |
| DB-07 | Role activation/effective access | Verify assigned versus active MySQL roles for the actual connection configuration | Effective access equals approved policy, including role activation |
| DB-08 | App connection least privilege | Inspect the service account and attempt prohibited operations | No broad administrative privileges, user/role management, or unrestricted audit-table modification |
| DB-09 | Audit integrity | Attempt direct audit-row alteration with ordinary app DB account | Denied unless a narrowly scoped approved logging mechanism requires insertion |

Illustrative **review-only** SQL (replace placeholders with team-approved names; execute only on disposable accounts in an isolated test database):

```sql
CREATE ROLE 'claimshield_readonly_test';
GRANT SELECT ON claimshield_test.claims TO 'claimshield_readonly_test';
SHOW GRANTS FOR 'claimshield_readonly_test';
REVOKE SELECT ON claimshield_test.claims FROM 'claimshield_readonly_test';
SHOW GRANTS FOR 'claimshield_readonly_test';
```

Record the database principal in each test, expected and actual result, granted/active role state, and MySQL error (redacted). Do not infer that a revoked privilege is ineffective without checking whether another direct or inherited grant still permits the operation. Never test `REVOKE` against production accounts.

## 7. Evidence and reporting structure

Proposed repository locations (finalize with Aymane):

```text
tests/Security/              # PHPUnit source tests
docs/evidence/security/      # Sanitized screenshots and selected outputs
docs/security-test-results.md # Execution log when implementation exists
```

Evidence filenames should pair each test ID with the type and run/build identifier, e.g. `AUTH-07-logout-denied.png`, `SQLI-03-before.txt`, `SQLI-03-after.txt`, `DB-05-show-grants.txt`. Never invent screenshots or mark tests as passed before execution.

For every executed test, log: date/time, tester, commit SHA, environment, test ID, fixture reference, exact authorized procedure, expected outcome, actual outcome, PASS/FAIL/BLOCKED, audit verification, evidence reference, defect link, remediation commit, and retest result. Redact credentials, cookies, real names, secrets, and unnecessary personal fields. Screenshots complement—not replace—technical explanations and DB assertions.

## 8. Suggested execution order and dependencies

1. **Now:** Review planning documents in a PR. Aymane has confirmed manager-wide claims access, restricted administrator scope, no customer edit/withdraw after submission, and adjuster-only assigned access.
2. **After authentication exists:** Implement AUTH-01–AUTH-09 first, then optional agreed session/CSRF/failed-login policy checks.
3. **After claim workflow and schema exist:** Implement and run the application access-control matrix with seeded fictional data.
4. **After Asaad's MySQL accounts/roles exist:** Run DB-01–DB-09 in the isolated test schema and capture `SHOW GRANTS` evidence.
5. **After lab component approved:** Capture controlled SQLi baseline, remediate using PDO prepared statements, rerun the identical tests, and record before/after proof.
6. **Before assessment:** Review failed cases, complete remediation retests, preserve evidence, and summarize contributions for the report and individual oral defense.

## 9. Open decisions

- Confirm technical handling of users with multiple explicitly assigned application roles, including business roles assigned separately to administrators.
- Confirm the intentionally vulnerable lab-only component and exact authorized inputs.
- Confirm MySQL schema, accounts, host patterns, roles, audit tables, and fixture/cleanup strategy with Asaad.
- Confirm whether login rate limiting, CSRF protection, and session expiry rules are in implementation scope.
- Confirm evidence paths and CI policy with Aymane; do not commit secrets or sensitive runtime files.

**Deliverable boundary:** This file is the security test **plan**, not evidence of executing tests. Implementation, assessment outputs, and screenshots will be added as the application becomes testable.
