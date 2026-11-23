<?php

declare(strict_types=1);

namespace ClaimShield\Tests\Security;
use ClaimShield\Repositories\UserRepositoryInterface;
use ClaimShield\Services\AuthenticationService;
use ClaimShield\Services\SessionManager;
use PHPUnit\Framework\Attributes\PreserveGlobalState;
use PHPUnit\Framework\Attributes\RunInSeparateProcess;

use PHPUnit\Framework\TestCase;

final class AuthenticationSecurityTest extends TestCase
{
    public function testPasswordIsSecurelyHashed(): void
    {
        $password = 'SecurePassword123!';

        $hash = password_hash($password, PASSWORD_DEFAULT);

        self::assertNotSame($password, $hash);
        self::assertTrue(password_verify($password, $hash));
        self::assertFalse(password_verify('WrongPassword!', $hash));
    }

    public function testSamePasswordProducesDifferentHashes(): void
    {
        $password = 'SecurePassword123!';

        $firstHash = password_hash($password, PASSWORD_DEFAULT);
        $secondHash = password_hash($password, PASSWORD_DEFAULT);

        self::assertNotSame($firstHash, $secondHash);
        self::assertTrue(password_verify($password, $firstHash));
        self::assertTrue(password_verify($password, $secondHash));
    }

#[RunInSeparateProcess]
#[PreserveGlobalState(false)]
public function testLogoutInvalidatesAuthenticatedSession(): void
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

    $auth = new AuthenticationService($repository);

    self::assertTrue(
        $auth->login('customer@example.test', 'SecurePassword123!')
    );

    self::assertSame(
        ['id' => 101, 'role' => 'CUSTOMER'],
        $auth->currentUser()
    );

    $auth->logout();

    self::assertNull($auth->currentUser());
    self::assertSame(PHP_SESSION_NONE, session_status());
    self::assertSame([], $_SESSION);
}

#[RunInSeparateProcess]
#[PreserveGlobalState(false)]
public function testCustomerCannotSpoofManagerRole(): void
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

    $auth = new AuthenticationService($repository);

    self::assertTrue(
        $auth->login('customer@example.test', 'SecurePassword123!')
    );

    // Simulate tampering with the server-side session.
    $_SESSION['user_role'] = 'MANAGER';

    // ClaimShield must reject the forged identity.
    self::assertNull($auth->currentUser());

    // Authentication data must be cleared.
    self::assertArrayNotHasKey('user_id', $_SESSION);
    self::assertArrayNotHasKey('user_role', $_SESSION);

    SessionManager::destroy();
}

}
