<?php

declare(strict_types=1);

namespace ClaimShield\Tests\Integration\Audit;

use ClaimShield\Audit\MySqlAuditContext;
use ClaimShield\Audit\RequestContext;
use ClaimShield\Repositories\MySqlClaimRepository;
use ClaimShield\Repositories\MySqlPolicyRepository;
use ClaimShield\Repositories\TransactionManagerInterface;
use ClaimShield\Services\ClaimService;
use ClaimShield\Services\ClaimSubmissionPreparer;
use ClaimShield\Validation\ClaimInputValidator;
use PDO;

final class ClaimSubmissionPersistenceTest extends AuditIntegrationTestCase
{
    public function testCustomerSubmissionCreatesClaimAndHistoryAtomically(): void
    {
        $audit = new MySqlAuditContext($this->app);
        $audit->beginRequest(RequestContext::forCli());
        $audit->bindAuthenticatedUser([
            'id' => 11,
            'role' => 'CUSTOMER',
        ]);

        $claims = new MySqlClaimRepository($this->app);
        $policies = new MySqlPolicyRepository($this->app);

        // Keep the real MySQL transaction open so test data can be rolled back.
        $transactions = new class($this->app) implements TransactionManagerInterface {
            public bool $commitRequested = false;

            public function __construct(private PDO $pdo) {}

            public function begin(): void
            {
                $this->pdo->beginTransaction();
            }

            public function commit(): void
            {
                $this->commitRequested = true;
            }

            public function rollback(): void
            {
                if ($this->pdo->inTransaction()) {
                    $this->pdo->rollBack();
                }
            }

            public function inTransaction(): bool
            {
                return $this->pdo->inTransaction();
            }
        };

        $service = new ClaimService(
            new ClaimSubmissionPreparer(new ClaimInputValidator()),
            $claims,
            $policies,
            $transactions,
            $audit
        );

        $claimId = null;

        try {
            $claimId = $service->submit(
                ['id' => 11, 'role' => 'CUSTOMER'],
                [
                    'policy_id' => '201',
                    'incident_date' => '2026-11-02',
                    'claim_type' => 'Water damage',
                    'description' => 'Integration test for household water damage.',
                    'claimed_amount' => '125.50',
                ]
            );

            self::assertGreaterThan(0, $claimId);
            self::assertTrue($transactions->commitRequested);
            self::assertTrue($transactions->inTransaction());

            $claim = $claims->findById($claimId);

            self::assertNotNull($claim);
            self::assertSame('SUBMITTED', $claim['status']);
            self::assertSame(11, $claim['customer_user_id']);
            self::assertSame('125.50', $claim['claimed_amount']);

            $history = $claims->listStatusHistory($claimId);

            self::assertCount(1, $history);
            self::assertNull($history[0]['old_status']);
            self::assertSame('SUBMITTED', $history[0]['new_status']);
            self::assertSame(11, $history[0]['changed_by_user_id']);
            self::assertSame(11, $audit->requireAttribution());
        } finally {
            $transactions->rollback();
            $audit->clear();
        }

        self::assertNotNull($claimId);
        self::assertNull($claims->findById($claimId));
        self::assertSame([], $claims->listStatusHistory($claimId));
    }
}
