<?php

declare(strict_types=1);

namespace ClaimShield\Tests\Integration\Audit;

use ClaimShield\Audit\MySqlSecurityEventRecorder;
use ClaimShield\Audit\RequestContext;
use ClaimShield\Audit\SecurityEvent;

/** What PHP sends ends up redacted in security_events: no raw identifier, no query string, no secrets. */
final class RedactionTest extends AuditIntegrationTestCase
{
    public function testLoginFailureStoresOnlyAHashAndACleanPath(): void
    {
        $request = RequestContext::fromGlobals([
            'REQUEST_METHOD' => 'POST',
            'REQUEST_URI' => '/login?email=alice.customer@example.invalid&password=hunter2&csrf_token=abc#frag',
            'REMOTE_ADDR' => '10.66.0.66',
            'HTTP_USER_AGENT' => 'phpunit-redaction',
        ]);

        (new MySqlSecurityEventRecorder($this->app))->record(
            SecurityEvent::loginFailure('  Alice.Customer@Example.INVALID '),
            $request
        );

        [$row] = $this->eventsForRequest($request->requestId());
        self::assertSame(hash('sha256', 'alice.customer@example.invalid'), $row['attempted_identifier_hash']);
        self::assertSame('/login', $row['request_path']);
        self::assertSame('AUTH_FAILED', $row['reason_code']);
        self::assertNull($row['user_id']);

        $stored = implode(' ', array_map('strval', array_filter($row, static fn ($value): bool => $value !== null)));
        foreach (['alice', 'example.invalid', 'hunter2', 'csrf', 'password'] as $secret) {
            self::assertStringNotContainsStringIgnoringCase($secret, $stored);
        }
    }

    public function testSafeDetailsArriveAndNoPasswordHashLeaksIntoTheAuditTrail(): void
    {
        $request = RequestContext::forCli();
        (new MySqlSecurityEventRecorder($this->app))->record(
            SecurityEvent::invalidWorkflowAction(21, 301, 'ROLE_CANNOT_DECIDE')->withDetails(['attempted_action' => 'approve']),
            $request
        );

        [$row] = $this->eventsForRequest($request->requestId());
        self::assertSame(['attempted_action' => 'approve'], json_decode((string) $row['details'], true));

        $leaks = (int) $this->investigator->query(
            "SELECT (SELECT COUNT(*) FROM security_events WHERE CONCAT_WS(' ', details, request_path, user_agent) LIKE '%\$2y\$%')
                  + (SELECT COUNT(*) FROM audit_logs WHERE CONCAT_WS(' ', old_values, new_values) LIKE '%\$2y\$%')"
        )->fetchColumn();
        self::assertSame(0, $leaks);
    }
}
