<?php

declare(strict_types=1);

namespace ClaimShield\Tests\Unit;

use ClaimShield\Middleware\RoleMiddleware;
use ClaimShield\Repositories\UserRepositoryInterface;
use ClaimShield\Services\AuthenticationService;
use ClaimShield\Services\SessionManager;
use PHPUnit\Framework\Attributes\PreserveGlobalState;
use PHPUnit\Framework\Attributes\RunInSeparateProcess;
use PHPUnit\Framework\TestCase;

final class RoleMiddlewareTest extends TestCase
{
    private function auth(string $role = 'CUSTOMER'): AuthenticationService
    {
        $user = [
            'id' => 42,
            'email' => 'test@example.test',
            'password_hash' => password_hash('CorrectPassword123!', PASSWORD_DEFAULT),
            'role' => $role,
            'status' => 'ACTIVE',
        ];

        $repository = new class($user) implements UserRepositoryInterface {
            public function __construct(private readonly array $user)
            {
            }

            public function findByEmail(string $email): ?array
            {
                return $email === $this->user['email'] ? $this->user : null;
            }

            public function findById(int $id): ?array
            {
                return $id === $this->user['id'] ? $this->user : null;
            }
        };

        return new AuthenticationService($repository);
    }

    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testAnonymousVisitorIsUnauthenticated(): void
    {
        $middleware = new RoleMiddleware($this->auth());

        self::assertSame(401, $middleware->check(['CUSTOMER']));
    }

    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testCustomerCanAccessCustomerRole(): void
    {
        $auth = $this->auth();

        self::assertTrue($auth->login('test@example.test', 'CorrectPassword123!'));

        $middleware = new RoleMiddleware($auth);

        self::assertSame(200, $middleware->check(['CUSTOMER']));

        SessionManager::destroy();
    }

    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testCustomerCannotAccessManagerRole(): void
    {
        $auth = $this->auth();

        self::assertTrue($auth->login('test@example.test', 'CorrectPassword123!'));

        $middleware = new RoleMiddleware($auth);

        self::assertSame(403, $middleware->check(['MANAGER']));

        SessionManager::destroy();
    }

    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testManagerCanAccessManagerButNotAdministratorRole(): void
    {
        $auth = $this->auth('MANAGER');

        self::assertTrue($auth->login('test@example.test', 'CorrectPassword123!'));

        $middleware = new RoleMiddleware($auth);

        self::assertSame(200, $middleware->check(['MANAGER']));
        self::assertSame(403, $middleware->check(['ADMIN']));

        SessionManager::destroy();
    }

    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testInvalidSessionRoleIsAlwaysRejected(): void
    {
        SessionManager::start();

        $_SESSION['user_id'] = 42;
        $_SESSION['user_role'] = 'SUPERADMIN';

        $middleware = new RoleMiddleware($this->auth());

        self::assertSame(
            401,
            $middleware->check(['SUPERADMIN', 'ADMIN'])
        );

        self::assertArrayNotHasKey('user_id', $_SESSION);
        self::assertArrayNotHasKey('user_role', $_SESSION);

        SessionManager::destroy();
    }

    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testValidSessionRoleCannotAccessUnrelatedRole(): void
    {
        SessionManager::start();

        $_SESSION['user_id'] = 42;
        $_SESSION['user_role'] = 'CUSTOMER';

        $middleware = new RoleMiddleware($this->auth());

        self::assertSame(
            403,
            $middleware->check(['ADMIN'])
        );

        SessionManager::destroy();
    }

}
