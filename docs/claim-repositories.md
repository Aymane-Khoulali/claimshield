# Phase 3 persistence handoff

This additive implementation follows the uploaded Phase 2 schema. No controller,
service, authentication, role, audit or SQL schema changes are included.

## POST /claims integration

Use the **same** PDO connection as the existing audit context; the request
composition root should call `Database::connect()` once. Inject that PDO into all
repositories and the transaction manager. The service validates all fields,
chooses a unique claim number and supplies the authenticated user's ID.

```php
$policies = new MySqlPolicyRepository($pdo);
$claims = new MySqlClaimRepository($pdo);
$tx = new MySqlTransactionManager($pdo);

// Illustrative service logic: $userId, $policyId and $validated are supplied by caller.
$tx->begin();
try {
    $policy = $policies->findByIdForCustomer($policyId, $userId, true);
    if ($policy === null) {
        throw new DomainException('Policy not found');
    }
    // Service must validate eligibility, dates, amount and currency here.
    $id = $claims->create([
        'claim_number' => $validated['claim_number'],
        'policy_id' => $policy['policy_id'],
        'customer_id' => $policy['customer_id'],
        'incident_date' => $validated['incident_date'],
        'claim_type' => $validated['claim_type'],
        'description' => $validated['description'],
        'claimed_amount' => $validated['claimed_amount'],
        'currency_code' => $policy['currency_code'],
    ]);
    $claims->appendStatusHistory($id, null, 'SUBMITTED', $userId);
    $tx->commit();
} catch (Throwable $e) {
    $tx->rollback();
    throw $e;
}
```

The application must set/clear audit context on this connection according to
Heba's existing contract. Repositories do not catch or suppress PDO errors.
Decimal values are strings (no float conversions), writes use database UTC
timestamps, and no numeric status IDs are hard-coded. Configure the PDO session
in UTC as well for other database-generated timestamps.

## Remaining workflow

For assignments, assessments and status transitions, begin a transaction and
call `findById($id, true)` before checking current state, ownership or assignment.
All concurrent workflow writers must follow this lock order. Use `findActiveAssignment`
and `findLatestAssessment` for current data; these use locking reads inside a
transaction. Calculate the next assessment version from the latest version for
that claim, not the assignment. For a transition, call `updateStatus` with both
expected status and row version; if false, roll back the entire operation and
return the service-level concurrency conflict. Append history after a successful
transition and commit only after all related writes succeed. Assignment closure
uses the exact assignment ID to avoid accidentally closing its replacement.

`listClaims` supports AND-combined filters `customer_user_id`, `adjuster_user_id`,
`status`. Empty filters are unrestricted: only the service may select this mode
for an authorized role. `id`, `status`, and `assigned_adjuster_id` match the
uploaded project's SecurityClaimFactory naming; `customer_user_id` is distinct
from `customer_id`. Limit is 1–100, offset nonnegative. All write methods require
an existing transaction. No historical rows are overwritten except closing an
active assignment as specified by the schema.

## Verification

Run `php -l` for each new PHP file, then run the new smoke test against a disposable
MySQL 8.4 database initialized with `database/schema.sql` and `database/seeds.sql`.
Use a restricted test account with the required table privileges. For audit-enabled
integration, install the audit schema/triggers and use the application's existing
request audit context before writes. The smoke test is for core schema only.

```bash
CLAIMSHIELD_REPO_TEST_DSN='mysql:host=127.0.0.1;dbname=claimshield_phase3_test;charset=utf8mb4' \
CLAIMSHIELD_REPO_TEST_USER='claimshield_test' \
CLAIMSHIELD_REPO_TEST_PASSWORD='your-test-password' \
php scripts/test-claim-repositories.php
```

The smoke test intentionally rolls back all writes. It assumes untouched fictional
seed rows and is not a substitute for the Phase 3 service/audit or concurrency tests.
