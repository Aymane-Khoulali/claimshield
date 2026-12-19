# ClaimShield — Application integration

## Claim processing

| Endpoint | Authorized roles | Operation |
|---|---|---|
| GET /policies | CUSTOMER | Own policy list |
| GET /claims | CUSTOMER, ADJUSTER, MANAGER | Own, currently assigned, or all claims |
| GET /claims/detail?id=… | CUSTOMER, ADJUSTER, MANAGER | Authorized claim and status history |
| POST /claims | CUSTOMER | Submit a claim against an eligible policy |
| POST /claims/action | ADJUSTER, MANAGER | Assignment, assessment, final decision |
| POST /claims/document | CUSTOMER | Append evidence to a non-terminal own claim |
| GET /claims/document | CUSTOMER, ADJUSTER, MANAGER | Download authorized document |
| GET /admin/users | ADMIN | Paginated account management |
| POST /admin/users | ADMIN | Role and status update |
| POST /admin/users/create | ADMIN | Staff account creation |
| GET /admin/security-events | ADMIN | Restricted security-event query |

The controller validates the authenticated role and CSRF token on mutations. The claim service checks ownership or the current assignment and locks the claim before checking its row version. Assignment, assessment and status-history changes share a transaction and the request's audited PDO connection. Reassignment returns a claim to UNDER_REVIEW and requires a fresh assessment. Correction creates a new assessment version. Finalization closes the active assignment and disallows further workflow mutations.

The administrator can manage staff accounts and existing customer accounts. Role replacement revokes the old role row and appends the new one in the same transaction. Self-modification and removal of an adjuster with open assignments are denied. Staff passwords are hashed, and passwords are excluded from list results. Existing sessions are revalidated against the current role and account status on protected requests.

Supporting documents are stored under storage/documents using random opaque names, a 5 MiB limit, server-detected MIME types and SHA-256 integrity verification. New uploads use authenticated AES-256-GCM encryption with a private key; see the [final security assessment](final-security-assessment.md). Downloads are attachments, never inline execution. Seeded document records contain metadata only. Document upload and database metadata are coordinated by the service. A process crash can leave a private orphan file, which requires storage reconciliation. Malware scanning is outside the implemented scope.

The policy's active status, ownership and incident coverage dates are verified by submission. The policy carries coverage limits and deductibles, but the current workflow does not calculate insurance payouts. A recommendation amount cannot exceed the claimed amount.

## Database setup

The existing Phase 2A schema and Phase 2B audit schema remain the foundation. The workflow grants are defined in database/audit/workflow_app_grants.sql. The test setup creates a new database ending in _test and fails if that database already exists. It applies fictional fixtures, audit infrastructure and workflow privileges. Additional test-only update privileges support the pre-existing audit regression tests.

The application, monitoring and investigator identities remain distinct. The application has no direct audit-log read or delete privilege in the new grant script. A deployment with existing broader grants requires a separate review of effective privileges.

The development configuration is represented by .env.example. Private database credentials are local configuration. The web front controller is public/index.php. The jury demonstration uses a freshly provisioned scoped database and private configuration; see the [reproduction guide](reproduce-security-demo.md). The lower-level local server command below is only appropriate when the intended isolated environment is already loaded:

```bash
php -d variables_order=EGPCS -S 127.0.0.1:8099 -t public public/index.php
```

## Demo sequence

| Step | Account | Operation and expected result |
|---|---|---|
| 1 | Alice (customer 11) | Open own policies and submit a new claim using policy 201. Status SUBMITTED. |
| 2 | Morgan (manager 31) | Open the new claim and assign Jordan (21). Status UNDER_REVIEW. |
| 3 | Jordan (adjuster 21) | Open assigned claim, submit findings and recommendation. Status RECOMMENDED. |
| 4 | Morgan | Reassign to Casey (22). Status UNDER_REVIEW. |
| 5 | Jordan | Earlier claim disappears from assigned list; direct access is denied. |
| 6 | Casey | Record fresh assessment. Version increments and status becomes RECOMMENDED. |
| 7 | Morgan | Finalize approval or rejection. Assignment closes and status becomes terminal. |
| 8 | Alice | Open the final claim status and history. Another customer's claim is denied. |
| 9 | Taylor (admin 41) | Review users, modify a test account and inspect security events. Direct claim access is denied. |

The demo uses fictional seed identities. The login fixtures require locally configured test-only credentials.

## Recovery

scripts/recovery-drill.sh creates an encrypted logical dump of an isolated test database, verifies its ciphertext checksum, imports into a new isolated database and compares row counts, table checksums and trigger/routine inventories. Audit JSON is compared as logical values using exact decimal arithmetic. The restored database receives the documented application, monitoring and audit-definer grants. The source database must be quiescent for the comparison. The encryption key and administrative client options are supplied from private files. The recovery drill simulates loss in a fresh restore target and optionally encrypts and restores registered uploaded document files. The executed incident exercise is documented in the final security assessment. Point-in-time binary-log replay remains an optional extended recovery exercise.

## Verification scope

Unit and security tests cover claim ownership, scoped lists, assignment, correction, finalization, stale form versions, terminal state, admin role checks and active assignment protection. The MySQL workflow integration test exercises the real repositories and audit attribution from submission through reassignment, assessment and final decision.

Live verification results are recorded in evidence/phase3/workflow-verification.md. The authentication integration suite accepts CLAIMSHIELD_TEST_DB_NAME and CLAIMSHIELD_TEST_DB_USER for an isolated restricted account.
