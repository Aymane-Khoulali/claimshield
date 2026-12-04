<?php

declare(strict_types=1);

namespace ClaimShield\Audit;

use ClaimShield\Middleware\RoleCheckerInterface;
use ClaimShield\Services\AuthenticationService;

/**
 * Decorator: same decision as the wrapped checker, plus a security event
 * for every denial (401 -> UNAUTHENTICATED_ACCESS, 403 -> ACCESS_DENIED).
 *
 * The authorization decision is never changed by the audit layer.
 * Use a FailOpenSecurityEventRecorder: a logging outage must not turn a 403 into a 500.
 */
final class AuditedRoleMiddleware implements RoleCheckerInterface
{
    public function __construct(
        private readonly RoleCheckerInterface $inner,
        private readonly AuthenticationService $auth,
        private readonly SecurityEventRecorderInterface $events,
        private readonly RequestContext $request,
        private readonly string $resourceType = 'page',
        private readonly ?int $resourceId = null
    ) {
    }

    public function check(array $allowedRoles): int
    {
        $status = $this->inner->check($allowedRoles);

        if ($status === 401) {
            $this->events->record(
                SecurityEvent::unauthenticatedAccess($this->resourceType, $this->resourceId),
                $this->request
            );
        } elseif ($status === 403) {
            $user = $this->auth->currentUser();

            if ($user !== null) {
                $this->events->record(
                    SecurityEvent::accessDenied($user['id'], $this->resourceType, $this->resourceId, 'ROLE_NOT_PERMITTED'),
                    $this->request
                );
            }
        }

        return $status;
    }

    /** Same checker for a specific resource (e.g. the security dashboard). */
    public function forResource(string $resourceType, ?int $resourceId = null): self
    {
        return new self($this->inner, $this->auth, $this->events, $this->request, $resourceType, $resourceId);
    }
}
