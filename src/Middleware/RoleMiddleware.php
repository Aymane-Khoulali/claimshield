<?php

declare(strict_types=1);

namespace ClaimShield\Middleware;

use ClaimShield\Services\AuthenticationService;

final class RoleMiddleware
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

        if (!in_array($user['role'], $allowedRoles, true)) {
            return 403;
        }

        return 200;
    }
}
