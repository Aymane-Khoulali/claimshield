<?php

declare(strict_types=1);

namespace ClaimShield\Tests\Unit\Audit;

use ClaimShield\Audit\AuditContextException;
use ClaimShield\Audit\AuditRequestScope;
use ClaimShield\Audit\RequestContext;
use ClaimShield\Tests\Fixtures\Audit\RecordingPdo;
use PDO;
use PHPUnit\Framework\TestCase;

/**
 * Regression (PR #24 review): AuditRequestScope::pdo() must be atomic.
 * A connection whose audit context could not be cleared is never cached or returned,
 * and a later call in the same request cannot bypass beginRequest().
 */
final class AuditRequestScopeInitializationTest extends TestCase
{
    private RecordingPdo $connection;
    private int $connects = 0;

    protected function setUp(): void
    {
        $this->connection = new RecordingPdo();
        $this->connection->contextValue = 11;      // stale actor left by a previous request
        $this->connection->failClearCalls = 1;     // the first sp_audit_clear_context fails
    }

    private function scope(): AuditRequestScope
    {
        return new AuditRequestScope(RequestContext::forCli(), function (): PDO {
            $this->connects++;

            return $this->connection;
        });
    }

    public function testFirstInitializationFailurePropagates(): void
    {
        $this->expectException(AuditContextException::class);
        $this->scope()->pdo();
    }

    public function testConnectionIsNotReturnedAsInitializedAfterAFailure(): void
    {
        $scope = $this->scope();
        $returned = null;

        try {
            $returned = $scope->pdo();
        } catch (AuditContextException) {
        }

        self::assertNull($returned, 'No connection may be handed out when beginRequest() failed.');
        self::assertSame(11, $this->connection->contextValue, 'The stale context was never cleared...');
        // ...and that connection is exactly the one that must stay unreachable:
        $this->assertEveryAccessFails($scope);
    }

    public function testSubsequentCallsCannotBypassBeginRequestEvenIfTheOutageIsTransient(): void
    {
        $scope = $this->scope();

        try {
            $scope->pdo();
            self::fail('First initialization should fail.');
        } catch (AuditContextException) {
        }

        // The simulated outage is over (failClearCalls is back to 0), and another component
        // caught the exception and tries again: the scope still refuses, without reconnecting.
        self::assertSame(0, $this->connection->failClearCalls);

        try {
            $scope->pdo();
            self::fail('A later pdo() call must not return a connection after a failed initialization.');
        } catch (AuditContextException $exception) {
            self::assertStringContainsString('failed earlier in this request', $exception->getMessage());
            self::assertInstanceOf(AuditContextException::class, $exception->getPrevious());
        }

        self::assertSame(1, $this->connects, 'No silent reconnection inside the same request.');
    }

    public function testNoStaleActorContextCanBeReused(): void
    {
        $scope = $this->scope();

        try {
            $scope->pdo();
        } catch (AuditContextException) {
        }

        $this->assertEveryAccessFails($scope);

        // Nothing was bound or verified through the failed scope, and closing it is safe.
        $scope->close();
        self::assertSame([], array_values(array_filter(
            $this->connection->statements,
            static fn (string $sql): bool => str_contains($sql, 'sp_audit_set_context') || str_contains($sql, '@cs_audit_user_id')
        )));
    }

    public function testSuccessfulInitializationStillPublishesTheClearedConnection(): void
    {
        $this->connection->failClearCalls = 0;
        $scope = $this->scope();

        self::assertSame($this->connection, $scope->pdo());
        self::assertNull($this->connection->contextValue, 'Stale actor cleared before the connection is returned.');
        self::assertSame($scope->pdo(), $scope->pdo());
        self::assertSame(1, $this->connects);
    }

    private function assertEveryAccessFails(AuditRequestScope $scope): void
    {
        $accessors = [
            'pdo' => static fn () => $scope->pdo(),
            'auditContext' => static fn () => $scope->auditContext(),
            'authentication' => static fn () => $scope->authentication(),
            'events' => static fn () => $scope->events(),
            'strictEvents' => static fn () => $scope->strictEvents(),
            'roleChecker' => static fn () => $scope->roleChecker(),
            'securityMonitoring' => static fn () => $scope->securityMonitoring(),
        ];

        foreach ($accessors as $name => $access) {
            try {
                $access();
                self::fail("{$name}() returned after a failed audit initialization.");
            } catch (AuditContextException) {
                self::assertTrue(true);
            }
        }
    }
}
