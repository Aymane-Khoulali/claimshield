<?php

declare(strict_types=1);

require_once dirname(__DIR__) . '/src/bootstrap.php';

use ClaimShield\Config\Database;
use ClaimShield\Config\Env;
use ClaimShield\Controllers\DashboardController;
use ClaimShield\Controllers\LoginController;
use ClaimShield\Controllers\LogoutController;
use ClaimShield\Http\Router;
use ClaimShield\Middleware\RoleMiddleware;
use ClaimShield\Repositories\MySqlUserRepository;
use ClaimShield\Services\AuthenticationService;
use ClaimShield\Services\SessionManager;

SessionManager::start();

header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header('Referrer-Policy: no-referrer');
header('Cache-Control: no-store');

$router = new Router();

/*
 * Public landing page.
 */
$router->get('/', static function (): void {
    $appName = Env::get('APP_NAME', 'ClaimShield');

    header('Content-Type: text/html; charset=UTF-8');

    ?>
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title><?= htmlspecialchars($appName, ENT_QUOTES, 'UTF-8') ?></title>
        <style>
            body {
                font-family: system-ui, sans-serif;
                margin: 0;
                min-height: 100vh;
                display: grid;
                place-items: center;
                background: #f4f6fa;
                color: #172033;
            }

            main {
                padding: 2.5rem;
                background: white;
                border: 1px solid #e2e8f0;
                border-radius: 12px;
                text-align: center;
                max-width: 440px;
            }

            p {
                color: #64748b;
            }

            a {
                display: inline-block;
                margin-top: 1rem;
            }
        </style>
    </head>
    <body>
        <main>
            <h1><?= htmlspecialchars($appName, ENT_QUOTES, 'UTF-8') ?></h1>
            <p>Secure Insurance Claims Management System</p>
            <p>Application routing initialized successfully.</p>
            <a href="/login">Sign in</a>
        </main>
    </body>
    </html>
    <?php
});

/*
 * Authentication dependencies.
 *
 * Dependencies are created only when an authentication
 * or dashboard route is requested.
 */
$authentication = static function (): AuthenticationService {
    $pdo = Database::connect();

    $repository = new MySqlUserRepository($pdo);

    return new AuthenticationService($repository);
};

/*
 * GET /login
 *
 * Display the CSRF-protected login form.
 */
$router->get('/login', static function () use ($authentication): void {
    $controller = new LoginController($authentication());

    $controller->show();
});

/*
 * POST /login
 *
 * Validate CSRF token and authenticate credentials.
 */
$router->post('/login', static function () use ($authentication): void {
    $controller = new LoginController($authentication());

    $controller->submit($_POST);
});

/*
 * GET /dashboard
 *
 * Display the authenticated user's dashboard.
 *
 * DashboardController uses RoleMiddleware and
 * AuthenticationService to verify access.
 */
$router->get('/dashboard', static function () use ($authentication): void {
    $auth = $authentication();

    $middleware = new RoleMiddleware($auth);

    $controller = new DashboardController(
        $auth,
        $middleware
    );

    $controller->show();
});

/*
 * POST /logout
 *
 * Validate the CSRF token, destroy the authenticated
 * session, and redirect to the login page.
 */
$router->post('/logout', static function () use ($authentication): void {
    $controller = new LogoutController($authentication());

    $controller->submit($_POST);
});

/*
 * Dispatch the incoming HTTP request.
 */
$router->dispatch(
    $_SERVER['REQUEST_METHOD'] ?? 'GET',
    $_SERVER['REQUEST_URI'] ?? '/'
);
