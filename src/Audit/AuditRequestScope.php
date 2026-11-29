<?php

declare(strict_types=1);

namespace ClaimShield\Audit;

use ClaimShield\Config\Database;
use ClaimShield\Config\MonitoringDatabase;
use ClaimShield\Middleware\RoleMiddleware;
use ClaimShield\Monitoring\SecurityMonitoringRepository;
use ClaimShield\Monitoring\SecurityMonitoringService;
use ClaimShield\Repositories\MySqlUserRepository;
use ClaimShield\Services\AuthenticationService;
use Closure;
use PDO;

/**
 * Request-scoped wiring for the audit layer (integration points I1/I2).
 *
 * - ONE business PDO per HTTP request, shared by authentication, repositories and audit.
 * - beginRequest() clears stale context as soon as that PDO is opened, before any business query.
 * - The actor is bound only after AuthenticationService::currentUser() validated the session.
 * - close() clears the context; it runs on normal termination, exceptions (finally) and shutdown.
 */
final class AuditRequestScope
{
    private ?PDO $pdo = null;
    private ?AuditContextInterface $auditContext = null;
    private ?AuthenticationService $auth = null;
    private bool $closed = false;

    /** @var Closure(): PDO */
    private readonly Closure $connect;

    /** @param (callable(): PDO)|null $connect defaults to Database::connect() */
    public function __construct(
        private readonly RequestContext $request,
        ?callable $connect = null
    ) {
        $this->connect = $connect !== null
            ? Closure::fromCallable($connect)
            : static fn (): PDO => Database::connect();
    }

    public function request(): RequestContext
    {
        return $this->request;
    }

    /** The single business connection for this request (opened on first use). */
    public function pdo(): PDO
    {
        if ($this->pdo === null) {
            $this->pdo = ($this->connect)();
            $this->auditContext = new MySqlAuditContext($this->pdo);
            // Fail closed: if stale context cannot be cleared, no business operation runs.
            $this->auditContext->beginRequest($this->request);
            register_shutdown_function([$this, 'close']);
        }

        return $this->pdo;
    }

    public function auditContext(): AuditContextInterface
    {
        $this->pdo();

        return $this->auditContext;
    }

    /**
     * AuthenticationService on the shared PDO. If the session is valid, the user
     * is bound to the audit context immediately (AuditContextException propagates).
     */
    public function authentication(): AuthenticationService
    {
        if ($this->auth === null) {
            $this->auth = new AuthenticationService(new MySqlUserRepository($this->pdo()));
            $this->bindCurrentUser();
        }

        return $this->auth;
    }

    /** Re-binds after a successful login (the session changed during the request). */
    public function bindCurrentUser(): void
    {
        $user = $this->authentication()->currentUser();

        if ($user !== null) {
            $this->auditContext()->bindAuthenticatedUser($user);
        }
    }

    /** Non-critical telemetry (login, logout, CSRF, 401/403): controlled fail-open. */
    public function events(): SecurityEventRecorderInterface
    {
        return new FailOpenSecurityEventRecorder(new MySqlSecurityEventRecorder($this->pdo()));
    }

    /** Critical paths (admin dashboard): failures propagate. */
    public function strictEvents(): SecurityEventRecorderInterface
    {
        return new MySqlSecurityEventRecorder($this->pdo());
    }

    public function roleChecker(string $resourceType = 'page', ?int $resourceId = null): AuditedRoleMiddleware
    {
        $auth = $this->authentication();

        return new AuditedRoleMiddleware(
            new RoleMiddleware($auth),
            $auth,
            $this->events(),
            $this->request,
            $resourceType,
            $resourceId
        );
    }

    /** @param (callable(): PDO)|null $monitorConnect defaults to MonitoringDatabase::connect() */
    public function securityMonitoring(?callable $monitorConnect = null): SecurityMonitoringService
    {
        $monitorConnect ??= static fn (): PDO => MonitoringDatabase::connect();

        return new SecurityMonitoringService(
            $this->roleChecker('security_dashboard'),
            $this->authentication(),
            // Lazy: the monitor connection is opened only after the ADMIN check passed.
            static fn (): SecurityMonitoringRepository => new SecurityMonitoringRepository($monitorConnect()),
            $this->strictEvents(),
            $this->request
        );
    }

    /** Clears the audit context. Idempotent and never throws. */
    public function close(): void
    {
        if ($this->closed) {
            return;
        }

        $this->closed = true;
        $this->auditContext?->clear();
    }
}
