<?php

declare(strict_types=1);

namespace ClaimShield\Tests\Unit;

use ClaimShield\Controllers\LogoutController;
use ClaimShield\Repositories\UserRepositoryInterface;
use ClaimShield\Security\CsrfToken;
use ClaimShield\Services\AuthenticationService;
use ClaimShield\Services\SessionManager;
use PHPUnit\Framework\Attributes\PreserveGlobalState;
use PHPUnit\Framework\Attributes\RunInSeparateProcess;
use PHPUnit\Framework\TestCase;

final class LogoutControllerTest extends TestCase
{
    private function createAuth(): AuthenticationService
    {
        $user = [
            'id' => 101,
            'email' => 'customer@example.test',
            'password_hash' => password_hash(
                'SecurePassword123!',
                PASSWORD_DEFAULT
            ),
            'role' => 'CUSTOMER',
            'status' => 'ACTIVE',
        ];

        $repository = new class($user) implements UserRepositoryInterface {
            public function __construct(
                private array $user
            ) {
            }

            public function findByEmail(string $email): ?array
            {
                return $email === $this->user['email']
                    ? $this->user
                    : null;
            }

            public function findById(int $id): ?array
            {
                return $id === $this->user['id']
                    ? $this->user
                    : null;
            }
        };

        return new AuthenticationService($repository);
    }

    private function login(AuthenticationService $auth): void
    {
        self::assertTrue(
            $auth->login(
                'customer@example.test',
                'SecurePassword123!'
            )
        );
    }

    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testMissingCsrfTokenIsRejected(): void
    {
        $auth = $this->createAuth();
        $this->login($auth);

        $controller = new LogoutController($auth);

        ob_start();
        $controller->submit([]);
        $output = ob_get_clean();

        self::assertSame(403, http_response_code());
        self::assertSame('403 Forbidden', $output);
        self::assertSame(
            101,
            $auth->currentUser()['id']
        );

        SessionManager::destroy();
    }

    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testInvalidCsrfTokenPreservesSession(): void
    {
        $auth = $this->createAuth();
        $this->login($auth);

        $validToken = CsrfToken::generate();

        $controller = new LogoutController($auth);

        ob_start();
        $controller->submit([
            'csrf_token' => str_repeat('0', 64),
        ]);
        $output = ob_get_clean();

        self::assertSame(403, http_response_code());
        self::assertSame('403 Forbidden', $output);
        self::assertSame(
            101,
            $auth->currentUser()['id']
        );
        self::assertTrue(
            CsrfToken::validate($validToken)
        );

        SessionManager::destroy();
    }

    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testUnauthenticatedUserCannotLogout(): void
    {
        SessionManager::start();

        $auth = $this->createAuth();
        $token = CsrfToken::generate();

        $controller = new LogoutController($auth);

        ob_start();
        $controller->submit([
            'csrf_token' => $token,
        ]);
        $output = ob_get_clean();

        self::assertSame(401, http_response_code());
        self::assertSame('401 Unauthorized', $output);
        self::assertSame(
            PHP_SESSION_ACTIVE,
            session_status()
        );

        SessionManager::destroy();
    }

    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testValidLogoutDestroysAuthenticatedSession(): void
    {
        $auth = $this->createAuth();
        $this->login($auth);

        $token = CsrfToken::generate();

        self::assertSame(
            101,
            $auth->currentUser()['id']
        );

        $controller = new LogoutController($auth);

        ob_start();
        $controller->submit([
            'csrf_token' => $token,
        ]);
        $output = ob_get_clean();

        self::assertSame('', $output);
        self::assertSame(303, http_response_code());
        self::assertSame(
            PHP_SESSION_NONE,
            session_status()
        );
        self::assertNull($auth->currentUser());
        self::assertFalse(CsrfToken::validate($token));
    }
}
