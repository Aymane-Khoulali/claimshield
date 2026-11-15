<?php

declare(strict_types=1);

namespace ClaimShield\Tests\Security;

use ClaimShield\Middleware\RoleMiddleware;
use ClaimShield\Repositories\UserRepositoryInterface;
use ClaimShield\Services\AuthenticationService;
use ClaimShield\Services\SessionManager;
use ClaimShield\Tests\Fixtures\SecurityUserFactory;
use PHPUnit\Framework\Attributes\PreserveGlobalState;
use PHPUnit\Framework\Attributes\RunInSeparateProcess;
use PHPUnit\Framework\TestCase;

final class AuthorizationSecurityTest extends TestCase
{
    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testCustomerCannotAccessManagerOperations(): void
    {
        $user = SecurityUserFactory::customer();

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

        $auth = new AuthenticationService($repository);

        self::assertTrue(
            $auth->login($user['email'], 'SecurePassword123!')
        );

        $middleware = new RoleMiddleware($auth);

        self::assertSame(403, $middleware->check(['MANAGER']));

        SessionManager::destroy();
    }

#[RunInSeparateProcess]
#[PreserveGlobalState(false)]
public function testAdministratorCannotAccessManagerOperations(): void
{
    $user = SecurityUserFactory::administrator();

    $auth = new AuthenticationService(
        $this->createUserRepository($user)
    );

    self::assertTrue(
        $auth->login($user['email'], 'SecurePassword123!')
    );

    $middleware = new RoleMiddleware($auth);

    self::assertSame(403, $middleware->check(['MANAGER']));

    SessionManager::destroy();
}

#[RunInSeparateProcess]
#[PreserveGlobalState(false)]
public function testAdjusterCannotAccessManagerOperations(): void
{
    $user = SecurityUserFactory::adjuster();

    $auth = new AuthenticationService(
        $this->createUserRepository($user)
    );

    self::assertTrue(
        $auth->login($user['email'], 'SecurePassword123!')
    );

    $middleware = new RoleMiddleware($auth);

    self::assertSame(403, $middleware->check(['MANAGER']));

    SessionManager::destroy();
}

private function createUserRepository(array $user): UserRepositoryInterface
{
    return new class($user) implements UserRepositoryInterface {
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
}
}
