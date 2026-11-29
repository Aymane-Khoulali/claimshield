<?php

declare(strict_types=1);

namespace ClaimShield\Tests\Integration\Audit;

use ClaimShield\Audit\AuditContextException;
use ClaimShield\Audit\MySqlAuditContext;
use ClaimShield\Audit\RequestContext;

/** Attribution: the user bound from the session is the actor of audited changes. */
final class AuditAttributionTest extends AuditIntegrationTestCase
{
    public function testBoundSessionUserIsTheTrustedActorOfABusinessChange(): void
    {
        $request = RequestContext::fromGlobals(['REMOTE_ADDR' => '10.10.0.31', 'REQUEST_URI' => '/claims/301']);
        $context = new MySqlAuditContext($this->app);
        $context->beginRequest($request);
        $context->bindAuthenticatedUser(['id' => 31, 'role' => 'MANAGER']);

        self::assertSame(31, $context->requireAttribution());
        $this->app->exec("UPDATE claims SET claim_type = 'Water damage (reviewed)' WHERE claim_id = 301");

        $row = $this->latestAudit('claims', 301);
        self::assertSame(
            ['CLAIM_UPDATED', 31, 'MANAGER', 'TRUSTED', $request->requestId(), '10.10.0.31', 'claimshield_app@localhost'],
            [$row['event_type'], (int) $row['actor_user_id'], $row['actor_role_code'], $row['context_status'],
             $row['request_id'], $row['source_ip'], $row['db_account']]
        );
        $context->clear();
    }

    public function testCriticalWriteGuardRefusesWhenNoUserIsBound(): void
    {
        $context = new MySqlAuditContext($this->app);
        $context->beginRequest(RequestContext::forCli());

        $this->expectException(AuditContextException::class);
        $context->requireAttribution();
    }

    public function testCriticalWriteGuardDetectsAContextClearedBehindItsBack(): void
    {
        $context = new MySqlAuditContext($this->app);
        $context->beginRequest(RequestContext::forCli());
        $context->bindAuthenticatedUser(['id' => 31, 'role' => 'MANAGER']);
        $this->app->exec('CALL sp_audit_clear_context()');

        $this->expectException(AuditContextException::class);
        $context->requireAttribution();
    }
}
