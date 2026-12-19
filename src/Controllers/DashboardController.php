<?php

declare(strict_types=1);

namespace ClaimShield\Controllers;

use ClaimShield\Middleware\RoleCheckerInterface;
use ClaimShield\Security\CsrfToken;
use ClaimShield\Services\AuthenticationService;

final class DashboardController
{
    public function __construct(
        private readonly AuthenticationService $auth,
        private readonly RoleCheckerInterface $roles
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

        $csrfToken = htmlspecialchars(
            CsrfToken::generate(),
            ENT_QUOTES,
            'UTF-8'
        );

        $navigation = match ($user['role']) {
            'CUSTOMER' => '<p><a href="/policies">My policies</a> · <a href="/claims">My claims</a> · <a href="/claims/new">Submit claim</a></p>',
            'ADJUSTER', 'MANAGER' => '<p><a href="/claims">Claims</a></p>',
            'ADMIN' => '<p><a href="/admin/users">User administration</a> · <a href="/admin/security-events">Security events</a></p>',
            default => '',
        };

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

        .logout-form {
            margin-top: 2rem;
            padding-top: 1.5rem;
            border-top: 1px solid #e2e8f0;
        }

        .logout-button {
            background: #172033;
            color: white;
            border: none;
            border-radius: 6px;
            padding: .75rem 1.25rem;
            font: inherit;
            cursor: pointer;
        }

        .logout-button:hover {
            background: #334155;
        }
    </style>
</head>
<body>
<main>
    <h1>ClaimShield Dashboard</h1>

    <p>Authentication successful.</p>

    <p>Account ID: {$userId}</p>

    <p>Role: <span class="role">{$role}</span></p>

    {$navigation}

    <form
        class="logout-form"
        method="post"
        action="/logout"
    >
        <input
            type="hidden"
            name="csrf_token"
            value="{$csrfToken}"
        >

        <button
            class="logout-button"
            type="submit"
        >
            Sign out
        </button>
    </form>
</main>
</body>
</html>
HTML;
    }
}
