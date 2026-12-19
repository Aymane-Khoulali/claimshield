<?php

declare(strict_types=1);

namespace ClaimShield\Tests\Integration\Audit;

use ClaimShield\Audit\AuditRequestScope;
use ClaimShield\Audit\MySqlAuditContext;
use ClaimShield\Audit\RequestContext;

/** Context isolation: consecutive requests on ONE reused connection never inherit a previous user. */
final class AuditContextIsolationTest extends AuditIntegrationTestCase
{
    public function testConsecutiveRequestsOnTheSameConnectionAreIsolated(): void
    {
        $context = new MySqlAuditContext($this->app);   // same PDO, as with a reused connection

        // Request A: Alice (11) updates her own phone.
        $requestA = RequestContext::forCli();
        $context->beginRequest($requestA);
        $context->bindAuthenticatedUser(['id' => 11, 'role' => 'CUSTOMER']);
        $this->app->exec("UPDATE customers SET phone = '+15550100111' WHERE customer_id = 101");
        self::assertSame([11, 'TRUSTED'], $this->actor('customers', 101));
        // No clear(): simulates a request that ended abnormally.

        // Request B: anonymous. Must NOT be attributed to Alice.
        $requestB = RequestContext::forCli();
        $context->beginRequest($requestB);
        $this->app->exec("UPDATE claims SET claim_type = 'Water damage (B)' WHERE claim_id = 301");
        $row = $this->latestAudit('claims', 301);
        self::assertSame(['MISSING', null, null], [$row['context_status'], $row['actor_user_id'], $row['claimed_actor_user_id']]);

        // Request C: Morgan (31).
        $requestC = RequestContext::forCli();
        $context->beginRequest($requestC);
        $context->bindAuthenticatedUser(['id' => 31, 'role' => 'MANAGER']);
        $this->app->exec("UPDATE claims SET claim_type = 'Water damage (C)' WHERE claim_id = 301");
        $row = $this->latestAudit('claims', 301);
        self::assertSame([31, 'TRUSTED', $requestC->requestId()], [(int) $row['actor_user_id'], $row['context_status'], $row['request_id']]);
        $context->clear();
    }

    public function testRequestScopeClearsTheConnectionAfterAnException(): void
    {
        $scope = new AuditRequestScope(RequestContext::forCli(), fn () => $this->app);
        $scope->auditContext()->bindAuthenticatedUser(['id' => 41, 'role' => 'ADMIN']);
        self::assertSame(41, (int) $this->app->query('SELECT @cs_audit_user_id')->fetchColumn());

        try {
            throw new \RuntimeException('controller crashed');
        } catch (\RuntimeException) {
        } finally {
            $scope->close();
        }

        self::assertNull($this->app->query('SELECT @cs_audit_user_id')->fetchColumn());
    }

    /**
     * Regression (PR #24 review) on a real MySQL failure: the connection carries a stale actor
     * and sp_audit_clear_context cannot run on it (no EXECUTE). The scope must never hand it out.
     */
    public function testConnectionWithUnclearableStaleContextIsNeverPublished(): void
    {
        $stale = self::connect('claimshield_monitor', 'CLAIMSHIELD_IT_MONITOR_PASSWORD');
        $stale->exec('SET @cs_audit_user_id = 11');
        $connects = 0;
        $scope = new AuditRequestScope(RequestContext::forCli(), static function () use ($stale, &$connects): \PDO {
            $connects++;

            return $stale;
        });

        foreach (['first call', 'retry after the exception was caught'] as $attempt) {
            try {
                $scope->pdo();
                self::fail("pdo() returned a connection on the {$attempt}.");
            } catch (\ClaimShield\Audit\AuditContextException $exception) {
                self::assertNotNull($exception->getPrevious(), 'The original failure is propagated.');
            }
        }

        self::assertSame(1, $connects, 'No silent reconnection within the request.');
        self::assertSame(11, (int) $stale->query('SELECT @cs_audit_user_id')->fetchColumn(),
            'The stale actor is still on that connection, which is exactly why it must stay unreachable.');

        $this->expectException(\ClaimShield\Audit\AuditContextException::class);
        $scope->auditContext()->bindAuthenticatedUser(['id' => 31, 'role' => 'MANAGER']);
    }

    /** @return array{0: int|null, 1: string} */
    private function actor(string $table, int $recordId): array
    {
        $row = $this->latestAudit($table, $recordId);

        return [$row['actor_user_id'] === null ? null : (int) $row['actor_user_id'], $row['context_status']];
    }
}
