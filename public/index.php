<?php

declare(strict_types=1);

// Serve only the known public stylesheet directly when using the demo server.
if (PHP_SAPI === 'cli-server' && in_array($_SERVER['REQUEST_METHOD'] ?? '', ['GET', 'HEAD'], true)
    && ($_SERVER['REQUEST_URI'] ?? '') === '/assets/css/claimshield.css') {
    return false;
}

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
    \ClaimShield\Views\Portal::head('Insurance claims');
    echo '<body class="landing"><header class="public-nav">' . \ClaimShield\Views\Portal::brand() . '<a class="button light" href="/login">Sign in →</a></header>'
        . '<main><section class="hero">'
        . '<div class="hero-copy"><div class="eyebrow">Insurance claims management</div><h1>Protection you can <em>count on.</em></h1>'
        . '<p>Submit, assess and resolve insurance claims in one secure workspace. Every role has a clear responsibility, and every critical action leaves an audit trail.</p>'
        . '<a class="button light" href="/login">Access your workspace →</a></div>'
        . '<div class="hero-art" aria-hidden="true"><div class="orbit"><div class="hero-shield"></div></div></div></section>'
        . '<div class="landing-features"><article><h2>Manage your claims</h2><p>Review policy coverage, submit claims and follow decisions.</p></article>'
        . '<article><h2>Assess with confidence</h2><p>Review assigned claims, evidence and recommendations.</p></article>'
        . '<article><h2>Monitor security</h2><p>Manage account access and investigate recorded security events.</p></article></div></main>'
        . '<footer class="landing-footer">ClaimShield · Insurance claims and security management</footer></body></html>';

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
        $scope->auditContext(),
        new \ClaimShield\Security\LoginThrottle($scope->pdo())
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
        $scope->roleChecker('page'),
        static function (array $actor) use ($scope): array {
            $pdo = $scope->pdo();
            return (new \ClaimShield\Services\ClaimWorkflowService(
                new MySqlClaimRepository($pdo), new \ClaimShield\Repositories\MySqlAccountRepository($pdo),
                new MySqlTransactionManager($pdo), $scope->auditContext()
            ))->list($actor, 0);
        }
    );

    $controller->show();
});

/*
 * GET /claims/new
 *
 * Customer-only claim submission.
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
        $service,
        $scope->events(),
        $scope->request()
    );

    $controller->submit($_POST);
});

$router->get('/claims/new', static function () use ($scope): void {
    $controller = new ClaimSubmissionController(
        $scope->roleChecker('claim'), $scope->authentication()
    );

    $controller->show();
});


$documentService = static function () use ($scope): \ClaimShield\Services\ClaimDocumentService {
    $pdo = $scope->pdo();
    return new \ClaimShield\Services\ClaimDocumentService(
        new MySqlClaimRepository($pdo), new \ClaimShield\Repositories\MySqlDocumentRepository($pdo),
        new MySqlTransactionManager($pdo), $scope->auditContext(),
        Env::get('DOCUMENT_STORAGE_DIR', dirname(__DIR__) . '/storage/documents'),
        \ClaimShield\Security\DocumentCipher::fromBase64(Env::required('DOCUMENT_ENCRYPTION_KEY'))
    );
};
$router->get('/claims/document', static fn () => (new \ClaimShield\Controllers\ClaimDocumentController($scope, $documentService()))->handle($_GET));
$router->post('/claims/document', static fn () => (new \ClaimShield\Controllers\ClaimDocumentController($scope, $documentService()))->handle($_POST, $_FILES['document'] ?? []));

$claimWorkflow = static function () use ($scope, $documentService): \ClaimShield\Controllers\ClaimWorkflowController {
    $pdo = $scope->pdo();
    $accounts = new \ClaimShield\Repositories\MySqlAccountRepository($pdo);
    $service = new \ClaimShield\Services\ClaimWorkflowService(
        new MySqlClaimRepository($pdo), $accounts, new MySqlTransactionManager($pdo), $scope->auditContext()
    );
    return new \ClaimShield\Controllers\ClaimWorkflowController(
        $scope, $service, $accounts, new MySqlPolicyRepository($pdo), $documentService()
    );
};
$router->get('/claims', static fn () => $claimWorkflow()->index($_GET));
$router->get('/claims/detail', static fn () => $claimWorkflow()->detail($_GET));
$router->get('/policies', static fn () => $claimWorkflow()->policies($_GET));
$router->post('/claims/action', static fn () => $claimWorkflow()->mutate($_POST));

$accountManagement = static function () use ($scope): \ClaimShield\Controllers\AccountManagementController {
    $pdo = $scope->pdo();
    $accounts = new \ClaimShield\Repositories\MySqlAccountRepository($pdo);
    return new \ClaimShield\Controllers\AccountManagementController(
        $scope, $accounts, new \ClaimShield\Services\AccountManagementService(
            $accounts, new MySqlTransactionManager($pdo), $scope->auditContext()
        )
    );
};
$router->get('/admin/users', static fn () => $accountManagement()->index($_GET));
$router->post('/admin/users/create', static fn () => $accountManagement()->create($_POST));
$router->post('/admin/users', static fn () => $accountManagement()->update($_POST));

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

$router->get('/admin/security-monitor', static function () use ($scope): void {
    (new SecurityEventsController($scope->securityMonitoring()))->page($_GET, $scope->authentication());
});

/*
 * Dispatch the incoming HTTP request.
 */
try {
    $router->dispatch(
        $_SERVER['REQUEST_METHOD'] ?? 'GET',
        $_SERVER['REQUEST_URI'] ?? '/'
    );
} catch (Throwable $error) {
    error_log('ClaimShield request error: ' . get_class($error));
    if (!headers_sent()) {
        http_response_code(500);
        header('Content-Type: text/plain; charset=UTF-8');
        echo 'Unable to complete request.';
    }
} finally {
    // The audit context never outlives the request, including on exceptions.
    $scope->close();
}
