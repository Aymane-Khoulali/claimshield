<?php

declare(strict_types=1);

namespace ClaimShield\Middleware;

use ClaimShield\Services\AuthenticationService;
use ClaimShield\Security\ApplicationRole;

final class RoleMiddleware implements RoleCheckerInterface
{
    public function __construct(
        private readonly AuthenticationService $auth
    ) {
    }

    public function check(array $allowedRoles): int
    {
        $user = $this->auth->currentUser();

        if ($user === null) {
            return 401;
        }

        if (!ApplicationRole::isValid($user['role'])
            || !in_array($user['role'], $allowedRoles, true)) {
            return 403;
        }

        return 200;
    }
}
