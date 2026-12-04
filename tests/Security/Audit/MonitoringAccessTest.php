<?php

declare(strict_types=1);

namespace ClaimShield\Tests\Security\Audit;

use ClaimShield\Audit\AuditedRoleMiddleware;
use ClaimShield\Audit\RequestContext;
use ClaimShield\Audit\SecurityEventRecordingException;
use ClaimShield\Controllers\SecurityEventsController;
use ClaimShield\Middleware\RoleMiddleware;
use ClaimShield\Monitoring\SecurityEventFilter;
use ClaimShield\Monitoring\SecurityMonitoringRepository;
use ClaimShield\Monitoring\SecurityMonitoringService;
use ClaimShield\Services\AuthenticationService;
use ClaimShield\Services\SessionManager;
use ClaimShield\Tests\Fixtures\Audit\InMemoryUserRepository;
use ClaimShield\Tests\Fixtures\Audit\SpySecurityEventRecorder;
use PDO;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\PreserveGlobalState;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use PHPUnit\Framework\TestCase;
use RuntimeException;

/** GET /admin/security-events: ADMIN only, monitor connection never opened on denial, fail closed. */
#[RunTestsInSeparateProcesses]
#[PreserveGlobalState(false)]
final class MonitoringAccessTest extends TestCase
{
    private AuthenticationService $auth;
    private SpySecurityEventRecorder $telemetry;
    private int $monitorConnections = 0;
    private string $errorLog;

    protected function setUp(): void
    {
        $this->errorLog = (string) tempnam(sys_get_temp_dir(), 'cs-audit-log');
        ini_set('error_log', $this->errorLog);

        $this->auth = new AuthenticationService(new InMemoryUserRepository());
        $this->telemetry = new SpySecurityEventRecorder();
        SessionManager::start();
    }

    private function service(SpySecurityEventRecorder $strict, ?PDO $monitorPdo = null): SecurityMonitoringService
    {
        $request = RequestContext::forCli();

        return new SecurityMonitoringService(
            new AuditedRoleMiddleware(new RoleMiddleware($this->auth), $this->auth, $this->telemetry, $request, 'security_dashboard'),
            $this->auth,
            function () use ($monitorPdo): SecurityMonitoringRepository {
                $this->monitorConnections++;

                return new SecurityMonitoringRepository($monitorPdo ?? throw new RuntimeException('monitor unavailable'));
            },
            $strict,
            $request
        );
    }

    /** @return iterable<string, array{string}> */
    public static function nonAdministrators(): iterable
    {
        yield 'customer' => ['alice.customer@example.invalid'];
        yield 'adjuster' => ['jordan.adjuster@example.invalid'];
        yield 'manager' => ['morgan.manager@example.invalid'];
    }

    #[DataProvider('nonAdministrators')]
    public function testNonAdministratorsAreDeniedAndTheMonitorConnectionIsNeverOpened(string $email): void
    {
        self::assertTrue($this->auth->login($email, InMemoryUserRepository::PASSWORD));
        $strict = new SpySecurityEventRecorder();

        $result = $this->service($strict)->listEvents(SecurityEventFilter::fromQuery([]));

        self::assertSame(['status' => 403], $result);
        self::assertSame(0, $this->monitorConnections);
        self::assertSame(['ACCESS_DENIED'], $this->telemetry->types());
        self::assertSame('security_dashboard', $this->telemetry->events[0]->resourceType());
        self::assertSame([], $strict->events, 'No dashboard view is recorded for a denied request.');
    }

    public function testAnonymousRequestIsDeniedWithoutOpeningTheMonitorConnection(): void
    {
        $result = $this->service(new SpySecurityEventRecorder())->listEvents(SecurityEventFilter::fromQuery([]));

        self::assertSame(['status' => 401], $result);
        self::assertSame(0, $this->monitorConnections);
        self::assertSame(['UNAUTHENTICATED_ACCESS'], $this->telemetry->types());
    }

    public function testAdministratorReadIsAuditedAndRedacted(): void
    {
        self::assertTrue($this->auth->login('taylor.admin@example.invalid', InMemoryUserRepository::PASSWORD));
        $strict = new SpySecurityEventRecorder();

        $result = $this->service($strict, $this->sqliteDashboard())->listEvents(SecurityEventFilter::fromQuery([]));

        self::assertSame(200, $result['status']);
        self::assertSame(1, $this->monitorConnections);
        self::assertSame(1, $result['total']);
        self::assertArrayNotHasKey('attempted_identifier_hash', $result['events'][0]);
        self::assertArrayNotHasKey('user_agent', $result['events'][0]);
        self::assertArrayNotHasKey('details', $result['events'][0]);
        self::assertSame(['SECURITY_DASHBOARD_VIEWED'], $strict->types());
        self::assertSame(41, $strict->events[0]->userId());
    }

    public function testDashboardFailsClosedWhenTheViewCannotBeAudited(): void
    {
        self::assertTrue($this->auth->login('taylor.admin@example.invalid', InMemoryUserRepository::PASSWORD));
        $strict = new SpySecurityEventRecorder(new SecurityEventRecordingException('audit unavailable'));

        $result = $this->service($strict, $this->sqliteDashboard())->listEvents(SecurityEventFilter::fromQuery([]));

        self::assertSame(['status' => 503], $result, 'No security data may be returned if the access is not audited.');
        $this->assertOperationalLogIsSanitized('could not be audited');
    }

    public function testDashboardFailsClosedWhenTheMonitorDatabaseIsUnavailable(): void
    {
        self::assertTrue($this->auth->login('taylor.admin@example.invalid', InMemoryUserRepository::PASSWORD));

        $result = $this->service(new SpySecurityEventRecorder())->listEvents(SecurityEventFilter::fromQuery([]));

        self::assertSame(['status' => 503], $result);
        $this->assertOperationalLogIsSanitized('dashboard read failed');
    }

    private function assertOperationalLogIsSanitized(string $expected): void
    {
        $log = (string) file_get_contents($this->errorLog);

        self::assertStringContainsString($expected, $log);
        foreach (['taylor', 'example.invalid', InMemoryUserRepository::PASSWORD, 'CLAIMSHIELDSESSID'] as $secret) {
            self::assertStringNotContainsString($secret, $log);
        }
    }

    public function testInvalidFilterReturns403ToNonAdministratorsAnd400ToAdministrators(): void
    {
        self::assertTrue($this->auth->login('alice.customer@example.invalid', InMemoryUserRepository::PASSWORD));

        ob_start();
        (new SecurityEventsController($this->service(new SpySecurityEventRecorder())))->index(['severity' => 'nope']);
        $body = (string) ob_get_clean();

        self::assertSame(403, http_response_code());
        self::assertStringNotContainsString('filter', $body);
        self::assertSame(0, $this->monitorConnections);

        $this->auth->logout();
        SessionManager::start();
        self::assertTrue($this->auth->login('taylor.admin@example.invalid', InMemoryUserRepository::PASSWORD));
        $strict = new SpySecurityEventRecorder();

        ob_start();
        (new SecurityEventsController($this->service($strict)))->index(['severity' => 'nope']);
        ob_end_clean();

        self::assertSame(400, http_response_code());
        self::assertSame(0, $this->monitorConnections, 'Invalid filters never reach the monitor connection.');
        self::assertSame([], $strict->events);
    }

    /** SQLite stand-in for v_security_dashboard (same columns as the MySQL view). */
    private function sqliteDashboard(): PDO
    {
        $pdo = new PDO('sqlite::memory:', null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
        $pdo->exec('CREATE TABLE v_security_dashboard (event_id INTEGER, occurred_at TEXT, source TEXT, event_type TEXT,
            category TEXT, severity TEXT, outcome TEXT, user_id INTEGER, user_role_code TEXT, target_user_id INTEGER,
            resource_type TEXT, resource_id INTEGER, reason_code TEXT, http_status INTEGER, request_method TEXT,
            request_path TEXT, source_ip TEXT, request_id TEXT)');
        $pdo->exec("INSERT INTO v_security_dashboard VALUES (1, '" . gmdate('Y-m-d H:i:s') . ".000000', 'APPLICATION',
            'ACCESS_DENIED', 'AUTHORIZATION', 'WARNING', 'DENIED', 21, 'ADJUSTER', NULL, 'claim', 303,
            'NOT_ASSIGNED', 403, 'GET', '/claims/303', '10.10.0.21', 'req')");

        return $pdo;
    }
}
