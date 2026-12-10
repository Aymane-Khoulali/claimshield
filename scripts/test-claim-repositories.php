<?php

declare(strict_types=1);

use ClaimShield\Repositories\MySqlClaimRepository;
use ClaimShield\Repositories\MySqlPolicyRepository;
use ClaimShield\Repositories\MySqlTransactionManager;

// Standalone test: no Composer or application configuration needed.
spl_autoload_register(static function (string $class): void {
    $prefix = 'ClaimShield\\';
    if (str_starts_with($class, $prefix)) {
        require dirname(__DIR__) . '/src/' . str_replace('\\', '/', substr($class, strlen($prefix))) . '.php';
    }
});
$dsn = getenv('CLAIMSHIELD_REPO_TEST_DSN');
$user = getenv('CLAIMSHIELD_REPO_TEST_USER');
$pass = getenv('CLAIMSHIELD_REPO_TEST_PASSWORD');
if (!$dsn || !$user || $pass === false) {
    fwrite(STDERR, "Set disposable MySQL test credentials first.\n");
    exit(2);
}
$pdo = new PDO($dsn, $user, $pass, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
    PDO::ATTR_EMULATE_PREPARES => false, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
$pdo->exec("SET time_zone = '+00:00'");
$p = new MySqlPolicyRepository($pdo);
$c = new MySqlClaimRepository($pdo);
$t = new MySqlTransactionManager($pdo);
function check(bool $condition, string $message): void {
    if (!$condition) { throw new RuntimeException('FAIL: ' . $message); }
    echo 'PASS: ' . $message . PHP_EOL;
}
$id = null;
try {
    $t->begin();
    $policy = $p->findByIdForCustomer(201, 11, true);
    check($policy !== null && $policy['customer_id'] === 101 && $policy['coverage_limit'] === '100000.00', 'Owned policy and exact decimal');
    check($p->findByIdForCustomer(202, 11) === null, 'Cross-customer policy lookup');
    check(count($p->listForCustomer(11, 1)) === 1, 'Policy pagination');
    $id = $c->create(['claim_number' => 'TEST-' . bin2hex(random_bytes(12)), 'policy_id' => 201,
        'customer_id' => 101, 'incident_date' => '2026-11-02', 'claim_type' => 'Test',
        'description' => "Test quote ' and SQL-like text", 'claimed_amount' => '12.34', 'currency_code' => 'USD']);
    $c->appendStatusHistory($id, null, 'SUBMITTED', 11);
    $row = $c->findById($id, true);
    check($row['status'] === 'SUBMITTED' && $row['row_version'] === 1 && $row['claimed_amount'] === '12.34', 'New SUBMITTED claim');
    check($row['customer_user_id'] === 11 && $row['assigned_adjuster_id'] === null, 'Owner and empty assignment');
    check($c->listStatusHistory($id)[0]['old_status'] === null, 'Initial history');
    $assignment = $c->createAssignment(['claim_id' => $id, 'adjuster_user_id' => 21, 'assigned_by_user_id' => 31]);
    check($c->findActiveAssignment($id)['assignment_id'] === $assignment, 'Active assignment');
    check(count($c->listClaims(['customer_user_id' => 11, 'adjuster_user_id' => 21], 1)) === 1, 'Combined filters and pagination');
    check($c->updateStatus($id, 'SUBMITTED', 'UNDER_REVIEW', 1), 'Optimistic status update');
    check(!$c->updateStatus($id, 'UNDER_REVIEW', 'RECOMMENDED', 1), 'Stale row version rejected');
    $c->appendStatusHistory($id, 'SUBMITTED', 'UNDER_REVIEW', 31);
    $c->insertAssessment(['claim_id' => $id, 'assignment_id' => $assignment, 'assessor_user_id' => 21,
        'assessment_version' => 1, 'findings' => 'Test assessment', 'recommended_decision' => 'APPROVE', 'recommended_amount' => '10.00']);
    check($c->findLatestAssessment($id)['assessment_version'] === 1, 'Latest assessment');
    check($c->closeAssignment($id, $assignment), 'Close active assignment');
    check(!$c->closeAssignment($id, $assignment) && $c->findActiveAssignment($id) === null, 'Already closed assignment');
    check(count($c->listAssignments($id)) === 1, 'Historical assignment retained');
    check(count($c->listStatusHistory($id)) === 2, 'Append-only history retained');
    check($c->findById($id)['row_version'] === 2, 'Version incremented once');
    $t->rollback();
    check(!$t->inTransaction() && $c->findById($id) === null && $c->listStatusHistory($id) === [], 'Atomic rollback');
    $t->begin();
    $t->commit();
    check(!$t->inTransaction(), 'Commit closes transaction');
} finally {
    $t->rollback();
}
