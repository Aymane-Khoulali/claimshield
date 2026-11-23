<?php

declare(strict_types=1);

namespace ClaimShield\Controllers;

use ClaimShield\Security\CsrfToken;
use ClaimShield\Services\AuthenticationService;

final class LogoutController
{
    public function __construct(
        private readonly AuthenticationService $auth
    ) {
    }

    public function submit(array $input): void
    {
        if (!CsrfToken::validate($input['csrf_token'] ?? null)) {
            http_response_code(403);
            header('Content-Type: text/plain; charset=UTF-8');
            header('Cache-Control: no-store');

            echo '403 Forbidden';
            return;
        }

        if ($this->auth->currentUser() === null) {
            http_response_code(401);
            header('Content-Type: text/plain; charset=UTF-8');
            header('Cache-Control: no-store');

            echo '401 Unauthorized';
            return;
        }

        $this->auth->logout();

        header('Location: /login', true, 303);
        header('Cache-Control: no-store');
    }
}
