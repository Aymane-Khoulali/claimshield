<?php

declare(strict_types=1);

namespace ClaimShield\Tests\Unit;

use ClaimShield\Controllers\LoginController;
use ClaimShield\Repositories\UserRepositoryInterface;
use ClaimShield\Security\CsrfToken;
use ClaimShield\Services\AuthenticationService;
use ClaimShield\Services\SessionManager;
use PHPUnit\Framework\Attributes\PreserveGlobalState;
use PHPUnit\Framework\Attributes\RunInSeparateProcess;
use PHPUnit\Framework\TestCase;

final class LoginControllerTest extends TestCase
{
    private function controller(): LoginController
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
            public function __construct(private array $user)
            {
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

        return new LoginController(
            new AuthenticationService($repository)
        );
    }

    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testLoginPageContainsCsrfProtectedForm(): void
    {
        $controller = $this->controller();

        ob_start();
        $controller->show();
        $html = ob_get_clean();

        self::assertStringContainsString(
            'method="post" action="/login"',
            $html
        );
        self::assertStringContainsString(
            'name="csrf_token"',
            $html
        );
        self::assertStringContainsString(
            'type="password"',
            $html
        );

        SessionManager::destroy();
    }

    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testMissingCsrfTokenIsRejected(): void
    {
        $controller = $this->controller();

        ob_start();
        $controller->submit([
            'email' => 'customer@example.test',
            'password' => 'SecurePassword123!',
        ]);
        $output = ob_get_clean();

        self::assertSame(403, http_response_code());
        self::assertSame('403 Forbidden', $output);

        SessionManager::destroy();
    }

    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testInvalidCredentialsShowGenericError(): void
    {
        $controller = $this->controller();
        $token = CsrfToken::generate();

        ob_start();
        $controller->submit([
            'csrf_token' => $token,
            'email' => 'customer@example.test',
            'password' => 'IncorrectPassword!',
        ]);
        $html = ob_get_clean();

        self::assertStringContainsString(
            'Invalid email or password.',
            $html
        );

        self::assertStringNotContainsString(
            'IncorrectPassword!',
            $html
        );

        SessionManager::destroy();
    }

    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testSuccessfulLoginCreatesAuthenticatedSession(): void
    {
        $controller = $this->controller();
        $token = CsrfToken::generate();

        ob_start();
        $controller->submit([
            'csrf_token' => $token,
            'email' => 'customer@example.test',
            'password' => 'SecurePassword123!',
        ]);
        $output = ob_get_clean();

        self::assertSame('', $output);
        self::assertSame(303, http_response_code());
        self::assertSame(101, $_SESSION['user_id']);
        self::assertSame('CUSTOMER', $_SESSION['user_role']);
        self::assertFalse(CsrfToken::validate($token));

        SessionManager::destroy();
    }

    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testMalformedInputDoesNotAuthenticate(): void
    {
        $controller = $this->controller();
        $token = CsrfToken::generate();

        ob_start();
        $controller->submit([
            'csrf_token' => $token,
            'email' => ['unexpected'],
            'password' => 'SecurePassword123!',
        ]);
        $html = ob_get_clean();

        self::assertStringContainsString(
            'Invalid email or password.',
            $html
        );
        self::assertArrayNotHasKey('user_id', $_SESSION);

        SessionManager::destroy();
    }
}
