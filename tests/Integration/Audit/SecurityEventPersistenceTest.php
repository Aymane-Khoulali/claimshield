<?php

declare(strict_types=1);

namespace ClaimShield\Tests\Integration\Audit;

use ClaimShield\Audit\FailOpenSecurityEventRecorder;
use ClaimShield\Audit\MySqlAuditContext;
use ClaimShield\Audit\MySqlSecurityEventRecorder;
use ClaimShield\Audit\RequestContext;
use ClaimShield\Audit\SecurityEvent;
use ClaimShield\Audit\SecurityEventRecordingException;
use LogicException;

/** A denied action is recorded AFTER the business transaction is rolled back, and survives. */
final class SecurityEventPersistenceTest extends AuditIntegrationTestCase
{
    public function testDeniedActionIsPersistedAfterRollbackAndDataIsUnchanged(): void
    {
        $request = RequestContext::fromGlobals(['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/claims/301/approve', 'REMOTE_ADDR' => '10.10.0.21']);
        $context = new MySqlAuditContext($this->app);
        $context->beginRequest($request);
        $context->bindAuthenticatedUser(['id' => 21, 'role' => 'ADJUSTER']);
        $recorder = new MySqlSecurityEventRecorder($this->app);
        $statusBefore = $this->claimStatus(301);
        $auditBefore = $this->auditCount();

        $this->app->beginTransaction();
        $this->app->exec('UPDATE claims SET status_id = 4 WHERE claim_id = 301');   // the workflow then detects the denial

        try {
            $recorder->record(SecurityEvent::invalidWorkflowAction(21, 301, 'ROLE_CANNOT_DECIDE'), $request);
            self::fail('Recording inside the transaction must be refused.');
        } catch (LogicException) {
        }

        $this->app->rollBack();
        $recorder->record(SecurityEvent::invalidWorkflowAction(21, 301, 'ROLE_CANNOT_DECIDE'), $request);

        $events = $this->eventsForRequest($request->requestId());
        self::assertCount(1, $events);
        self::assertSame(
            ['INVALID_WORKFLOW_ACTION', 21, 'ADJUSTER', 'claim', 301, 'ROLE_CANNOT_DECIDE', '/claims/301/approve', 'DENIED'],
            [$events[0]['event_type'], (int) $events[0]['user_id'], $events[0]['user_role_code'], $events[0]['resource_type'],
             (int) $events[0]['resource_id'], $events[0]['reason_code'], $events[0]['request_path'], $events[0]['outcome']]
        );
        self::assertSame($statusBefore, $this->claimStatus(301), 'The denied change must not persist.');
        self::assertSame($auditBefore, $this->auditCount(), 'A rolled-back change leaves no audit row.');
        $context->clear();
    }

    public function testStrictRecorderFailsAndFailOpenRecorderContinuesWhenTheProcedureIsUnavailable(): void
    {
        // The monitor account has no EXECUTE on sp_record_security_event: a realistic outage.
        $monitor = self::connect('claimshield_monitor', 'CLAIMSHIELD_IT_MONITOR_PASSWORD');
        $event = SecurityEvent::loginFailure('alice.customer@example.invalid');

        try {
            (new MySqlSecurityEventRecorder($monitor))->record($event, RequestContext::forCli());
            self::fail('The strict recorder must report the failure.');
        } catch (SecurityEventRecordingException $exception) {
            self::assertStringNotContainsString('alice', $exception->getMessage());
        }

        $lines = [];
        (new FailOpenSecurityEventRecorder(new MySqlSecurityEventRecorder($monitor), static function (string $line) use (&$lines): void {
            $lines[] = $line;
        }))->record($event, RequestContext::forCli());

        self::assertCount(1, $lines);
        self::assertStringContainsString('LOGIN_FAILURE', $lines[0]);
        self::assertStringNotContainsString('alice', $lines[0]);
    }

    private function claimStatus(int $claimId): int
    {
        return (int) $this->investigator->query('SELECT status_id FROM claims WHERE claim_id = ' . $claimId)->fetchColumn();
    }

    private function auditCount(): int
    {
        return (int) $this->investigator->query('SELECT COUNT(*) FROM audit_logs')->fetchColumn();
    }
}
