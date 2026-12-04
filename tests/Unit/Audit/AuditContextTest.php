<?php

declare(strict_types=1);

namespace ClaimShield\Tests\Unit\Audit;

use ClaimShield\Audit\AuditContextException;
use ClaimShield\Audit\AuditRequestScope;
use ClaimShield\Audit\MySqlAuditContext;
use ClaimShield\Audit\NullAuditContext;
use ClaimShield\Audit\RequestContext;
use ClaimShield\Tests\Fixtures\Audit\RecordingPdo;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class AuditContextTest extends TestCase
{
    public function testBeginRequestAlwaysClearsStaleContextFirst(): void
    {
        $pdo = new RecordingPdo();
        $pdo->contextValue = 11;                       // left over by a previous request

        (new MySqlAuditContext($pdo))->beginRequest(RequestContext::forCli());

        self::assertSame('CALL sp_audit_clear_context()', $pdo->statements[0]);
        self::assertNull($pdo->contextValue);
    }

    public function testBindingBeforeBeginRequestIsRefused(): void
    {
        $this->expectException(AuditContextException::class);
        (new MySqlAuditContext(new RecordingPdo()))->bindAuthenticatedUser(['id' => 31, 'role' => 'MANAGER']);
    }

    /** @return iterable<string, array{array<string, mixed>}> */
    public static function invalidUsers(): iterable
    {
        yield 'string id from request input' => [['id' => '31', 'role' => 'MANAGER']];
        yield 'zero' => [['id' => 0, 'role' => 'MANAGER']];
        yield 'negative' => [['id' => -5, 'role' => 'MANAGER']];
        yield 'missing id' => [['role' => 'MANAGER']];
    }

    #[DataProvider('invalidUsers')]
    public function testOnlyAValidatedIntegerUserCanBeBound(array $user): void
    {
        $context = new MySqlAuditContext(new RecordingPdo());
        $context->beginRequest(RequestContext::forCli());

        $this->expectException(AuditContextException::class);
        $context->bindAuthenticatedUser($user);
    }

    public function testCriticalWritesAreRefusedWithoutAttribution(): void
    {
        $context = new MySqlAuditContext(new RecordingPdo());
        $context->beginRequest(RequestContext::forCli());

        $this->expectException(AuditContextException::class);
        $context->requireAttribution();
    }

    public function testCriticalWritesAreRefusedWhenTheConnectionLostTheContext(): void
    {
        $pdo = new RecordingPdo();
        $context = new MySqlAuditContext($pdo);
        $context->beginRequest(RequestContext::forCli());
        $context->bindAuthenticatedUser(['id' => 31, 'role' => 'MANAGER']);

        $pdo->contextValue = 31;
        self::assertSame(31, $context->requireAttribution());

        $pdo->contextValue = null;                     // e.g. cleared by another component
        $this->expectException(AuditContextException::class);
        $context->requireAttribution();
    }

    public function testNullContextFailsClosedForCriticalWrites(): void
    {
        $this->expectException(AuditContextException::class);
        (new NullAuditContext())->requireAttribution();
    }

    public function testRequestScopeOpensOneConnectionAndClearsOnClose(): void
    {
        $connections = 0;
        $pdo = new RecordingPdo();
        $scope = new AuditRequestScope(RequestContext::forCli(), static function () use (&$connections, $pdo): RecordingPdo {
            $connections++;
            return $pdo;
        });

        self::assertSame($scope->pdo(), $scope->pdo());
        $scope->auditContext();
        self::assertSame(1, $connections);
        self::assertSame('CALL sp_audit_clear_context()', $pdo->statements[0]);

        $scope->auditContext()->bindAuthenticatedUser(['id' => 11, 'role' => 'CUSTOMER']);
        $pdo->contextValue = 11;

        try {
            throw new \RuntimeException('controller failure');
        } catch (\RuntimeException) {
        } finally {
            $scope->close();
        }

        self::assertNull($pdo->contextValue);
        self::assertNull($scope->auditContext()->boundUserId());

        $scope->close();                               // idempotent
        self::assertSame(2, substr_count(implode("\n", $pdo->statements), 'sp_audit_clear_context'));
    }
}
