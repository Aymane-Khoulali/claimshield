<?php

declare(strict_types=1);

require_once dirname(__DIR__) . '/src/bootstrap.php';

use ClaimShield\Audit\AuditRequestScope;
use ClaimShield\Audit\RequestContext;
use ClaimShield\Config\Env;
use ClaimShield\Controllers\ClaimCreationController;
use ClaimShield\Repositories\MySqlClaimRepository;
use ClaimShield\Repositories\MySqlPolicyRepository;
use ClaimShield\Repositories\MySqlTransactionManager;
use ClaimShield\Services\ClaimService;
use ClaimShield\Services\ClaimSubmissionPreparer;
use ClaimShield\Validation\ClaimInputValidator;
use ClaimShield\Controllers\ClaimSubmissionController;
use ClaimShield\Controllers\DashboardController;
use ClaimShield\Controllers\LoginController;
use ClaimShield\Controllers\LogoutController;
use ClaimShield\Controllers\SecurityEventsController;
use ClaimShield\Http\Router;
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
 * Request-scoped services (audit integration points I1/I2).
 *
 * One business PDO per request, shared by authentication, repositories and audit.
 * The connection is opened lazily; when it is, stale audit context is cleared first,
 * and the session user is bound only after AuthenticationService::currentUser()
 * validated it. Claim services must receive $scope->pdo().
 */
$scope = new AuditRequestScope(RequestContext::fromGlobals($_SERVER));

/*
 * GET /login
 *
 * Display the CSRF-protected login form.
 */
$router->get('/login', static function () use ($scope): void {
    $controller = new LoginController($scope->authentication());

    $controller->show();
});

/*
 * POST /login
 *
 * Validate CSRF token and authenticate credentials.
 * Audited: CSRF_VALIDATION_FAILED, LOGIN_FAILURE (AUTH_FAILED), LOGIN_SUCCESS.
 */
$router->post('/login', static function () use ($scope): void {
    $controller = new LoginController(
        $scope->authentication(),
        $scope->events(),
        $scope->request(),
        $scope->auditContext()
    );

    $controller->submit($_POST);
});

/*
 * GET /dashboard
 *
 * Display the authenticated user's dashboard.
 * Audited role check: 401 -> UNAUTHENTICATED_ACCESS, 403 -> ACCESS_DENIED.
 */
$router->get('/dashboard', static function () use ($scope): void {
    $controller = new DashboardController(
        $scope->authentication(),
        $scope->roleChecker('page')
    );

    $controller->show();
});

/*
 * GET /claims/new
 *
 * Customer-only claim submission form preview.
 */
$router->post('/claims', static function () use ($scope): void {
    $pdo = $scope->pdo();

    $service = new ClaimService(
        new ClaimSubmissionPreparer(new ClaimInputValidator()),
        new MySqlClaimRepository($pdo),
        new MySqlPolicyRepository($pdo),
        new MySqlTransactionManager($pdo),
        $scope->auditContext()
    );

    $controller = new ClaimCreationController(
        $scope->roleChecker('claim'),
        $scope->authentication(),
        $service
    );

    $controller->submit($_POST);
});

$router->get('/claims/new', static function () use ($scope): void {
    $controller = new ClaimSubmissionController(
        $scope->roleChecker('claim')
    );

    $controller->show();
});

/*
 * POST /logout
 *
 * Validate the CSRF token, destroy the authenticated
 * session, and redirect to the login page.
 * Audited: CSRF_VALIDATION_FAILED, UNAUTHENTICATED_ACCESS, LOGOUT (then context cleared).
 */
$router->post('/logout', static function () use ($scope): void {
    $controller = new LogoutController(
        $scope->authentication(),
        $scope->events(),
        $scope->request(),
        $scope->auditContext()
    );

    $controller->submit($_POST);
});

/*
 * GET /admin/security-events
 *
 * Read-only security monitoring backend (JSON), ADMIN only.
 * The claimshield_monitor connection is opened only after the ADMIN check.
 */
$router->get('/admin/security-events', static function () use ($scope): void {
    $controller = new SecurityEventsController($scope->securityMonitoring());

    $controller->index($_GET);
});

/*
 * Dispatch the incoming HTTP request.
 */
try {
    $router->dispatch(
        $_SERVER['REQUEST_METHOD'] ?? 'GET',
        $_SERVER['REQUEST_URI'] ?? '/'
    );
} finally {
    // The audit context never outlives the request, including on exceptions.
    $scope->close();
}
