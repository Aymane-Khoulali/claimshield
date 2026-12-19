<?php

declare(strict_types=1);

namespace ClaimShield\Tests\Unit;

use ClaimShield\Repositories\UserRepositoryInterface;
use ClaimShield\Services\AuthenticationService;
use ClaimShield\Services\SessionManager;
use PHPUnit\Framework\Attributes\PreserveGlobalState;
use PHPUnit\Framework\Attributes\RunInSeparateProcess;
use PHPUnit\Framework\TestCase;

final class AuthenticationServiceTest extends TestCase
{
    private function repository(?array $user): UserRepositoryInterface
    {
        return new class($user) implements UserRepositoryInterface {
            public function __construct(private readonly ?array $user)
            {
            }

            public function findByEmail(string $email): ?array
            {
                if ($this->user === null || $email !== $this->user['email']) {
                    return null;
                }

                return $this->user;
            }

            public function findById(int $id): ?array
            {
                return $this->user !== null
                    && $this->user['id'] === $id
                    ? $this->user
                    : null;
            }
        };
    }

    private function user(
        string $password = 'CorrectPassword123!',
        string $role = 'CUSTOMER',
        string $status = 'ACTIVE'
    ): array {
        return [
            'id' => 42,
            'email' => 'customer@example.test',
            'password_hash' => password_hash($password, PASSWORD_DEFAULT),
            'role' => $role,
            'status' => $status,
        ];
    }

    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testValidCredentialsCreateAuthenticatedSession(): void
    {
        $service = new AuthenticationService(
            $this->repository($this->user())
        );

        self::assertTrue(
            $service->login(' CUSTOMER@EXAMPLE.TEST ', 'CorrectPassword123!')
        );

        self::assertSame([
            'id' => 42,
            'role' => 'CUSTOMER',
        ], $service->currentUser());

        self::assertSame(42, $_SESSION['user_id']);
        self::assertSame('CUSTOMER', $_SESSION['user_role']);

        SessionManager::destroy();
    }

    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testIncorrectPasswordIsRejected(): void
    {
        $service = new AuthenticationService(
            $this->repository($this->user())
        );

        self::assertFalse(
            $service->login('customer@example.test', 'WrongPassword!')
        );

        self::assertNull($service->currentUser());
    }

    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testUnknownEmailIsRejected(): void
    {
        $service = new AuthenticationService(
            $this->repository(null)
        );

        self::assertFalse(
            $service->login('unknown@example.test', 'AnyPassword123!')
        );

        self::assertNull($service->currentUser());
    }

    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testDisabledAccountIsRejected(): void
    {
        $service = new AuthenticationService(
            $this->repository($this->user(status: 'DISABLED'))
        );

        self::assertFalse(
            $service->login('customer@example.test', 'CorrectPassword123!')
        );

        self::assertNull($service->currentUser());
    }

    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testLockedAccountIsRejected(): void
    {
        $service = new AuthenticationService($this->repository($this->user(status: 'LOCKED')));
        self::assertFalse($service->login('customer@example.test', 'CorrectPassword123!'));
        self::assertNull($service->currentUser());
    }

    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testInvalidRoleIsRejected(): void
    {
        $service = new AuthenticationService(
            $this->repository($this->user(role: 'SUPERADMIN'))
        );

        self::assertFalse(
            $service->login('customer@example.test', 'CorrectPassword123!')
        );

        self::assertNull($service->currentUser());
    }

    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testFailedLoginClearsPreviousAuthentication(): void
    {
        $service = new AuthenticationService(
            $this->repository($this->user())
        );

        self::assertTrue(
            $service->login('customer@example.test', 'CorrectPassword123!')
        );

        self::assertNotNull($service->currentUser());

        self::assertFalse(
            $service->login('customer@example.test', 'WrongPassword!')
        );

        self::assertNull($service->currentUser());
        self::assertArrayNotHasKey('user_id', $_SESSION);
        self::assertArrayNotHasKey('user_role', $_SESSION);

        SessionManager::destroy();
    }

    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testEmptyCredentialsClearPreviousAuthentication(): void
    {
        $service = new AuthenticationService(
            $this->repository($this->user())
        );

        self::assertTrue(
            $service->login('customer@example.test', 'CorrectPassword123!')
        );

        self::assertFalse($service->login('', ''));

        self::assertNull($service->currentUser());
        self::assertArrayNotHasKey('user_id', $_SESSION);

        SessionManager::destroy();
    }


    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testDisabledAccountInvalidatesExistingSession(): void
    {
        SessionManager::start();
        $_SESSION['user_id'] = 42;
        $_SESSION['user_role'] = 'CUSTOMER';

        $service = new AuthenticationService(
            $this->repository($this->user(status: 'DISABLED'))
        );

        self::assertNull($service->currentUser());
        self::assertArrayNotHasKey('user_id', $_SESSION);
        self::assertArrayNotHasKey('user_role', $_SESSION);

        SessionManager::destroy();
    }

    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testChangedRoleInvalidatesExistingSession(): void
    {
        SessionManager::start();
        $_SESSION['user_id'] = 42;
        $_SESSION['user_role'] = 'MANAGER';

        $service = new AuthenticationService(
            $this->repository($this->user(role: 'CUSTOMER'))
        );

        self::assertNull($service->currentUser());
        self::assertArrayNotHasKey('user_id', $_SESSION);
        self::assertArrayNotHasKey('user_role', $_SESSION);

        SessionManager::destroy();
    }

    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testDeletedAccountInvalidatesExistingSession(): void
    {
        SessionManager::start();
        $_SESSION['user_id'] = 42;
        $_SESSION['user_role'] = 'CUSTOMER';

        $service = new AuthenticationService(
            $this->repository(null)
        );

        self::assertNull($service->currentUser());
        self::assertArrayNotHasKey('user_id', $_SESSION);
        self::assertArrayNotHasKey('user_role', $_SESSION);

        SessionManager::destroy();
    }

}
