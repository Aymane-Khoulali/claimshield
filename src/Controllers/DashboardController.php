<?php

declare(strict_types=1);

namespace ClaimShield\Controllers;

use ClaimShield\Middleware\RoleMiddleware;
use ClaimShield\Services\AuthenticationService;

final class DashboardController
{
    public function __construct(
        private readonly AuthenticationService $auth,
        private readonly RoleMiddleware $roles
    ) {
    }

    public function show(): void
    {
        $status = $this->roles->check([
            'CUSTOMER',
            'ADJUSTER',
            'MANAGER',
            'ADMIN',
        ]);

        if ($status !== 200) {
            http_response_code($status);
            header('Content-Type: text/plain; charset=UTF-8');
            echo $status === 401
                ? '401 Unauthorized'
                : '403 Forbidden';
            return;
        }

        $user = $this->auth->currentUser();

        if ($user === null) {
            http_response_code(401);
            header('Content-Type: text/plain; charset=UTF-8');
            echo '401 Unauthorized';
            return;
        }

        $role = htmlspecialchars(
            $user['role'],
            ENT_QUOTES,
            'UTF-8'
        );

        $userId = (int) $user['id'];

        header('Content-Type: text/html; charset=UTF-8');
        header('Cache-Control: no-store');

        echo <<<HTML
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Dashboard | ClaimShield</title>
    <style>
        body {
            font-family: system-ui, sans-serif;
            background: #f4f6fa;
            color: #172033;
            display: grid;
            place-items: center;
            min-height: 100vh;
            margin: 0;
        }
        main {
            background: white;
            padding: 2rem;
            border: 1px solid #e2e8f0;
            border-radius: 12px;
            width: min(480px, 90vw);
        }
        .role {
            display: inline-block;
            padding: .4rem .8rem;
            background: #e0e7ff;
            border-radius: 6px;
            font-weight: 600;
        }
    </style>
</head>
<body>
<main>
    <h1>ClaimShield Dashboard</h1>
    <p>Authentication successful.</p>
    <p>Account ID: {$userId}</p>
    <p>Role: <span class="role">{$role}</span></p>
    <p>Your protected dashboard is operational.</p>
</main>
</body>
</html>
HTML;
    }
}
