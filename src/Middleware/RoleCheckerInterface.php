<?php

declare(strict_types=1);

namespace ClaimShield\Middleware;

/**
 * Role check contract shared by RoleMiddleware and AuditedRoleMiddleware.
 * Returns 200 (allowed), 401 (not authenticated) or 403 (authenticated, role not allowed).
 */
interface RoleCheckerInterface
{
    /** @param list<string> $allowedRoles */
    public function check(array $allowedRoles): int;
}
