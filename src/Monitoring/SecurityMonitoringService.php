<?php

declare(strict_types=1);

namespace ClaimShield\Monitoring;

use ClaimShield\Audit\RequestContext;
use ClaimShield\Audit\SecurityEvent;
use ClaimShield\Audit\SecurityEventRecorderInterface;
use ClaimShield\Middleware\RoleCheckerInterface;
use ClaimShield\Services\AuthenticationService;
use Closure;
use Throwable;

/**
 * Backend of GET /admin/security-events.
 *
 * Order of operations (fail closed):
 *   1. ADMIN role check (denials are audited by the role checker).
 *      On 401/403 the monitor connection is NEVER opened.
 *   2. Open the read-only monitor connection lazily and read v_security_dashboard.
 *   3. Record SECURITY_DASHBOARD_VIEWED with a STRICT recorder.
 *      If the view cannot be recorded, no data is returned (503).
 */
final class SecurityMonitoringService
{
    /** @var Closure(): SecurityMonitoringRepository */
    private readonly Closure $repositoryFactory;

    /** @param callable(): SecurityMonitoringRepository $repositoryFactory */
    public function __construct(
        private readonly RoleCheckerInterface $roles,
        private readonly AuthenticationService $auth,
        callable $repositoryFactory,
        private readonly SecurityEventRecorderInterface $strictRecorder,
        private readonly RequestContext $request
    ) {
        $this->repositoryFactory = Closure::fromCallable($repositoryFactory);
    }

    /**
     * Role check only (audited). Used to answer invalid requests without revealing
     * anything to non-administrators and without opening the monitor connection.
     */
    public function checkAccess(): int
    {
        return $this->roles->check(['ADMIN']);
    }

    /**
     * @return array{status: int, events?: list<array<string, mixed>>, total?: int,
     *               summary?: array<string, int>, filter?: array<string, mixed>}
     */
    public function listEvents(SecurityEventFilter $filter): array
    {
        $status = $this->roles->check(['ADMIN']);

        if ($status !== 200) {
            return ['status' => $status];
        }

        $admin = $this->auth->currentUser();

        if ($admin === null || $admin['role'] !== 'ADMIN') {
            return ['status' => 401];
        }

        try {
            $repository = ($this->repositoryFactory)();
            $events = $repository->listEvents($filter);
            $total = $repository->countEvents($filter);
            $summary = $repository->severitySummary($filter);
        } catch (Throwable $failure) {
            error_log('ClaimShield monitoring: dashboard read failed (request ' . $this->request->requestId() . ').');

            return ['status' => 503];
        }

        try {
            $this->strictRecorder->record(SecurityEvent::dashboardViewed($admin['id']), $this->request);
        } catch (Throwable $failure) {
            error_log('ClaimShield monitoring: dashboard access could not be audited (request ' . $this->request->requestId() . ').');

            return ['status' => 503];
        }

        return [
            'status' => 200,
            'events' => $events,
            'total' => $total,
            'summary' => $summary,
            'filter' => $filter->toArray(),
        ];
    }
}
