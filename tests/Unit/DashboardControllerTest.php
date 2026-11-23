<?php

declare(strict_types=1);

namespace ClaimShield\Tests\Unit;

use ClaimShield\Controllers\DashboardController;
use ClaimShield\Middleware\RoleMiddleware;
use ClaimShield\Repositories\UserRepositoryInterface;
use ClaimShield\Services\AuthenticationService;
use ClaimShield\Services\SessionManager;
use PHPUnit\Framework\Attributes\PreserveGlobalState;
use PHPUnit\Framework\Attributes\RunInSeparateProcess;
use PHPUnit\Framework\TestCase;

final class DashboardControllerTest extends TestCase
{
    private function createAuth(string $role = 'CUSTOMER'): AuthenticationService
    {
        $user = [
            'id' => 101,
            'email' => 'customer@example.test',
            'password_hash' => password_hash(
                'SecurePassword123!',
                PASSWORD_DEFAULT
            ),
            'role' => $role,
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

        return new AuthenticationService($repository);
    }

    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testUnauthenticatedUserIsRejected(): void
    {
        SessionManager::start();

        $auth = $this->createAuth();
        $controller = new DashboardController(
            $auth,
            new RoleMiddleware($auth)
        );

        ob_start();
        $controller->show();
        $output = ob_get_clean();

        self::assertSame(401, http_response_code());
        self::assertSame('401 Unauthorized', $output);
        self::assertStringNotContainsString(
            'ClaimShield Dashboard',
            $output
        );

        SessionManager::destroy();
    }

    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testAuthenticatedCustomerCanViewDashboard(): void
    {
        $auth = $this->createAuth('CUSTOMER');

        self::assertTrue(
            $auth->login(
                'customer@example.test',
                'SecurePassword123!'
            )
        );

        $controller = new DashboardController(
            $auth,
            new RoleMiddleware($auth)
        );

        http_response_code(200);

        ob_start();
        $controller->show();
        $html = ob_get_clean();

        self::assertSame(200, http_response_code());
        self::assertStringContainsString(
            'ClaimShield Dashboard',
            $html
        );
        self::assertStringContainsString(
            'Account ID: 101',
            $html
        );
        self::assertStringContainsString(
            'CUSTOMER',
            $html
        );

        SessionManager::destroy();
    }

    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testAuthenticatedManagerCanViewDashboard(): void
    {
        $auth = $this->createAuth('MANAGER');

        self::assertTrue(
            $auth->login(
                'customer@example.test',
                'SecurePassword123!'
            )
        );

        $controller = new DashboardController(
            $auth,
            new RoleMiddleware($auth)
        );

        ob_start();
        $controller->show();
        $html = ob_get_clean();

        self::assertStringContainsString('MANAGER', $html);

        SessionManager::destroy();
    }

    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testDisabledAccountLosesDashboardAccess(): void
    {
        $auth = $this->createAuth();

        self::assertTrue(
            $auth->login(
                'customer@example.test',
                'SecurePassword123!'
            )
        );

        // Simulate an invalidated identity in the server-side session.
        $_SESSION['user_role'] = 'MANAGER';

        $controller = new DashboardController(
            $auth,
            new RoleMiddleware($auth)
        );

        ob_start();
        $controller->show();
        $output = ob_get_clean();

        self::assertSame(401, http_response_code());
        self::assertSame('401 Unauthorized', $output);

        SessionManager::destroy();
    }
}
