<?php

declare(strict_types=1);

namespace ClaimShield\Tests\Integration\Audit;

use ClaimShield\Audit\MySqlSecurityEventRecorder;
use ClaimShield\Audit\RequestContext;
use ClaimShield\Audit\SecurityEvent;
use ClaimShield\Monitoring\SecurityEventFilter;
use ClaimShield\Monitoring\SecurityMonitoringRepository;
use PDO;

/** Database identities: dashboard access only through claimshield_monitor, which is read-only. */
final class MonitoringPrivilegeTest extends AuditIntegrationTestCase
{
    private PDO $monitor;

    protected function setUp(): void
    {
        parent::setUp();
        $this->monitor = self::connect('claimshield_monitor', 'CLAIMSHIELD_IT_MONITOR_PASSWORD');
        $this->monitor->exec('SET SESSION TRANSACTION READ ONLY');
    }

    public function testSharedApplicationAccountCannotReadTheDashboardOrTheAuditTables(): void
    {
        self::assertMySqlError(1142, fn () => $this->app->query('SELECT COUNT(*) FROM v_security_dashboard'), 'claimshield_app read the dashboard view');
        self::assertMySqlError(1142, fn () => $this->app->query('SELECT COUNT(*) FROM security_events'), 'claimshield_app read security_events');
        self::assertMySqlError(1142, fn () => $this->app->query('SELECT COUNT(*) FROM audit_logs'), 'claimshield_app read audit_logs');
    }

    public function testMonitorAccountIsLimitedToTheDashboardView(): void
    {
        self::assertMySqlError(1142, fn () => $this->monitor->query('SELECT COUNT(*) FROM security_events'), 'monitor read security_events');
        self::assertMySqlError(1142, fn () => $this->monitor->query('SELECT COUNT(*) FROM audit_logs'), 'monitor read audit_logs');
        self::assertMySqlError(1142, fn () => $this->monitor->query('SELECT COUNT(*) FROM claims'), 'monitor read business data');
        self::assertMySqlError(1142, fn () => $this->monitor->exec(
            "INSERT INTO security_events (occurred_at, source, event_type, category, severity, outcome, db_account)
             VALUES (NOW(), 'APPLICATION', 'LOGOUT', 'AUTHENTICATION', 'INFO', 'SUCCESS', 'x')"
        ), 'monitor wrote security_events');
        self::assertMySqlError(1370, fn () => $this->monitor->exec(
            "CALL sp_record_security_event('LOGOUT', 11, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL)"
        ), 'monitor executed an audit procedure');
    }

    public function testMonitorRepositoryReadsRecentEventsWithoutSensitiveColumns(): void
    {
        $request = RequestContext::fromGlobals(['REQUEST_URI' => '/claims/303', 'REMOTE_ADDR' => '10.10.0.21']);
        (new MySqlSecurityEventRecorder($this->app))->record(SecurityEvent::accessDenied(21, 'claim', 303, 'NOT_ASSIGNED'), $request);

        $repository = new SecurityMonitoringRepository($this->monitor);
        $filter = SecurityEventFilter::fromQuery(['event_type' => 'ACCESS_DENIED', 'limit' => '100']);
        $events = $repository->listEvents($filter);
        $mine = array_values(array_filter($events, static fn (array $row): bool => $row['request_id'] === $request->requestId()));

        self::assertCount(1, $mine);
        self::assertSame(['ADJUSTER', 'NOT_ASSIGNED', 303], [$mine[0]['user_role_code'], $mine[0]['reason_code'], $mine[0]['resource_id']]);
        foreach (['attempted_identifier_hash', 'user_agent', 'details', 'db_account', 'related_audit_id'] as $hidden) {
            self::assertArrayNotHasKey($hidden, $mine[0]);
        }
        self::assertGreaterThanOrEqual(1, $repository->countEvents($filter));
        self::assertGreaterThanOrEqual(1, $repository->severitySummary($filter)['WARNING']);
    }
}
