<?php

declare(strict_types=1);

namespace ClaimShield\Tests\Security\Audit;

use ClaimShield\Audit\AuditedRoleMiddleware;
use ClaimShield\Audit\RequestContext;
use ClaimShield\Controllers\DashboardController;
use ClaimShield\Controllers\LoginController;
use ClaimShield\Controllers\LogoutController;
use ClaimShield\Middleware\RoleMiddleware;
use ClaimShield\Security\CsrfToken;
use ClaimShield\Services\AuthenticationService;
use ClaimShield\Services\SessionManager;
use ClaimShield\Tests\Fixtures\Audit\InMemoryUserRepository;
use ClaimShield\Tests\Fixtures\Audit\SpyAuditContext;
use ClaimShield\Tests\Fixtures\Audit\SpySecurityEventRecorder;
use PHPUnit\Framework\Attributes\PreserveGlobalState;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use PHPUnit\Framework\TestCase;

/**
 * Audit-event side of integration points I3–I7.
 * Authentication/CSRF behaviour itself is covered by Aymane's and Ghizlane's tests;
 * these tests only assert which security events are produced and how the context is handled.
 */
#[RunTestsInSeparateProcesses]
#[PreserveGlobalState(false)]
final class ControllerAuditEventsTest extends TestCase
{
    private InMemoryUserRepository $users;
    private AuthenticationService $auth;
    private SpySecurityEventRecorder $events;
    private SpyAuditContext $context;
    private RequestContext $request;

    protected function setUp(): void
    {
        $this->users = new InMemoryUserRepository();
        $this->auth = new AuthenticationService($this->users);
        $this->events = new SpySecurityEventRecorder();
        $this->context = new SpyAuditContext();
        $this->request = RequestContext::forCli();
        SessionManager::start();
    }

    private function login(): LoginController
    {
        return new LoginController($this->auth, $this->events, $this->request, $this->context);
    }

    public function testInvalidCsrfOnLoginRecordsCsrfFailureOnly(): void
    {
        ob_start();
        $this->login()->submit(['csrf_token' => 'forged', 'email' => 'alice.customer@example.invalid', 'password' => 'x']);
        ob_end_clean();

        self::assertSame(['CSRF_VALIDATION_FAILED'], $this->events->types());
        self::assertNull($this->events->events[0]->attemptedIdentifier());
    }

    public function testWrongPasswordRecordsGenericLoginFailure(): void
    {
        ob_start();
        $this->login()->submit(['csrf_token' => CsrfToken::generate(), 'email' => 'alice.customer@example.invalid', 'password' => 'wrong']);
        ob_end_clean();

        self::assertSame(['LOGIN_FAILURE'], $this->events->types());
        self::assertSame('AUTH_FAILED', $this->events->events[0]->reasonCode());
        self::assertSame([], $this->context->calls, 'No actor may be bound after a failed login.');
    }

    public function testMissingCredentialsStillRecordAFailure(): void
    {
        ob_start();
        $this->login()->submit(['csrf_token' => CsrfToken::generate(), 'email' => ['array'], 'password' => null]);
        ob_end_clean();

        self::assertSame(['LOGIN_FAILURE'], $this->events->types());
        self::assertNull($this->events->events[0]->attemptedIdentifier());
    }

    public function testSuccessfulLoginRecordsSuccessThenBindsTheValidatedUser(): void
    {
        $this->login()->submit([
            'csrf_token' => CsrfToken::generate(),
            'email' => 'morgan.manager@example.invalid',
            'password' => InMemoryUserRepository::PASSWORD,
        ]);

        self::assertSame(['LOGIN_SUCCESS'], $this->events->types());
        self::assertSame(31, $this->events->events[0]->userId());
        self::assertSame(['bind:31'], $this->context->calls);
    }

    public function testLogoutRecordsTheUserThenClearsContextBeforeTheSessionEnds(): void
    {
        self::assertTrue($this->auth->login('taylor.admin@example.invalid', InMemoryUserRepository::PASSWORD));

        (new LogoutController($this->auth, $this->events, $this->request, $this->context))
            ->submit(['csrf_token' => CsrfToken::generate()]);

        self::assertSame(['LOGOUT'], $this->events->types());
        self::assertSame(41, $this->events->events[0]->userId());
        self::assertSame(['clear'], $this->context->calls);
        self::assertSame(PHP_SESSION_NONE, session_status());
    }

    public function testLogoutWithoutSessionRecordsUnauthenticatedAccess(): void
    {
        ob_start();
        (new LogoutController($this->auth, $this->events, $this->request, $this->context))
            ->submit(['csrf_token' => CsrfToken::generate()]);
        ob_end_clean();

        self::assertSame(['UNAUTHENTICATED_ACCESS'], $this->events->types());
        self::assertSame([], $this->context->calls);
    }

    public function testLogoutCsrfFailureIsAttributedToTheSessionUser(): void
    {
        self::assertTrue($this->auth->login('alice.customer@example.invalid', InMemoryUserRepository::PASSWORD));

        ob_start();
        (new LogoutController($this->auth, $this->events, $this->request, $this->context))
            ->submit(['csrf_token' => 'forged']);
        ob_end_clean();

        self::assertSame(['CSRF_VALIDATION_FAILED'], $this->events->types());
        self::assertSame(11, $this->events->events[0]->userId());
        self::assertNotNull($this->auth->currentUser(), 'A CSRF failure must not log the user out.');
    }

    public function testDashboardWithoutSessionRecordsUnauthenticatedAccessAndKeeps401(): void
    {
        $roles = new AuditedRoleMiddleware(new RoleMiddleware($this->auth), $this->auth, $this->events, $this->request);

        ob_start();
        (new DashboardController($this->auth, $roles))->show();
        ob_end_clean();

        self::assertSame(401, http_response_code());
        self::assertSame(['UNAUTHENTICATED_ACCESS'], $this->events->types());
    }

    public function testRoleDenialRecordsAccessDeniedWithoutChangingTheDecision(): void
    {
        self::assertTrue($this->auth->login('alice.customer@example.invalid', InMemoryUserRepository::PASSWORD));
        $roles = new AuditedRoleMiddleware(new RoleMiddleware($this->auth), $this->auth, $this->events, $this->request, 'security_dashboard');

        self::assertSame(403, $roles->check(['ADMIN']));
        self::assertSame(['ACCESS_DENIED'], $this->events->types());
        self::assertSame(['security_dashboard', 'ROLE_NOT_PERMITTED', 11], [
            $this->events->events[0]->resourceType(), $this->events->events[0]->reasonCode(), $this->events->events[0]->userId(),
        ]);

        self::assertSame(200, $roles->check(['CUSTOMER']));
        self::assertCount(1, $this->events->events, 'Allowed access records nothing.');
    }
}
