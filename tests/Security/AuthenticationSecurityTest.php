<?php

declare(strict_types=1);

namespace ClaimShield\Tests\Security;

use ClaimShield\Repositories\MySqlUserRepository;
use ClaimShield\Repositories\UserRepositoryInterface;
use ClaimShield\Services\AuthenticationService;
use ClaimShield\Services\SessionManager;
use PDO;
use PHPUnit\Framework\Attributes\PreserveGlobalState;
use PHPUnit\Framework\Attributes\RunInSeparateProcess;
use PHPUnit\Framework\TestCase;

final class AuthenticationSecurityTest extends TestCase
{
    private const PASSWORD = 'SecurePassword123!';

    private function createUser(): array
    {
        return [
            'id' => 101,
            'email' => 'customer@example.test',
            'password_hash' => password_hash(
                self::PASSWORD,
                PASSWORD_DEFAULT
            ),
            'role' => 'CUSTOMER',
            'status' => 'ACTIVE',
        ];
    }

    private function createRepository(
        array $user
    ): UserRepositoryInterface {
        return new class($user) implements UserRepositoryInterface {
            public function __construct(
                private readonly array $user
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
    }

    public function testPasswordIsSecurelyHashed(): void
    {
        $password = self::PASSWORD;

        $hash = password_hash(
            $password,
            PASSWORD_DEFAULT
        );

        self::assertNotSame($password, $hash);
        self::assertTrue(password_verify($password, $hash));
        self::assertFalse(
            password_verify('WrongPassword!', $hash)
        );
    }

    public function testSamePasswordProducesDifferentHashes(): void
    {
        $password = self::PASSWORD;

        $firstHash = password_hash(
            $password,
            PASSWORD_DEFAULT
        );

        $secondHash = password_hash(
            $password,
            PASSWORD_DEFAULT
        );

        self::assertNotSame($firstHash, $secondHash);
        self::assertTrue(password_verify($password, $firstHash));
        self::assertTrue(password_verify($password, $secondHash));
    }

    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testLogoutInvalidatesAuthenticatedSession(): void
    {
        $user = $this->createUser();

        $auth = new AuthenticationService(
            $this->createRepository($user)
        );

        self::assertTrue(
            $auth->login($user['email'], self::PASSWORD)
        );

        self::assertSame(
            ['id' => 101, 'role' => 'CUSTOMER'],
            $auth->currentUser()
        );

        $auth->logout();

        self::assertNull($auth->currentUser());
        self::assertSame(
            PHP_SESSION_NONE,
            session_status()
        );
        self::assertSame([], $_SESSION);
    }

    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testCustomerCannotSpoofManagerRole(): void
    {
        $user = $this->createUser();

        $auth = new AuthenticationService(
            $this->createRepository($user)
        );

        self::assertTrue(
            $auth->login($user['email'], self::PASSWORD)
        );

        // Simulate server-side session tampering.
        $_SESSION['user_role'] = 'MANAGER';

        // The stored role must take precedence.
        self::assertNull($auth->currentUser());

        self::assertArrayNotHasKey(
            'user_id',
            $_SESSION
        );

        self::assertArrayNotHasKey(
            'user_role',
            $_SESSION
        );

        SessionManager::destroy();
    }

    /**
     * Phase 3: Revoke a user's role after authentication.
     *
     * Uses a disposable SQLite database with the same
     * essential user/role relationships as the repository
     * unit tests. No real MySQL records are modified.
     */
    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testRevokedRoleInvalidatesExistingSession(): void
    {
        $pdo = new PDO('sqlite::memory:');

        $pdo->setAttribute(
            PDO::ATTR_ERRMODE,
            PDO::ERRMODE_EXCEPTION
        );

        $pdo->exec(
            'CREATE TABLE users (
                user_id INTEGER PRIMARY KEY,
                email TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                account_status TEXT NOT NULL
            )'
        );

        $pdo->exec(
            'CREATE TABLE roles (
                role_id INTEGER PRIMARY KEY,
                role_code TEXT NOT NULL
            )'
        );

        $pdo->exec(
            'CREATE TABLE user_roles (
                user_role_id INTEGER PRIMARY KEY,
                user_id INTEGER NOT NULL,
                role_id INTEGER NOT NULL,
                revoked_at TEXT NULL
            )'
        );

        $statement = $pdo->prepare(
            'INSERT INTO users
                (user_id, email, password_hash, account_status)
             VALUES
                (:id, :email, :password_hash, :status)'
        );

        $statement->execute([
            'id' => 101,
            'email' => 'customer@example.test',
            'password_hash' => password_hash(
                self::PASSWORD,
                PASSWORD_DEFAULT
            ),
            'status' => 'active',
        ]);

        $pdo->exec(
            "INSERT INTO roles (role_id, role_code)
             VALUES (1, 'CUSTOMER')"
        );

        $pdo->exec(
            'INSERT INTO user_roles
                (user_role_id, user_id, role_id, revoked_at)
             VALUES (1, 101, 1, NULL)'
        );

        $auth = new AuthenticationService(
            new MySqlUserRepository($pdo)
        );

        // Initially, the customer has an active role.
        self::assertTrue(
            $auth->login(
                'customer@example.test',
                self::PASSWORD
            )
        );

        self::assertSame(
            ['id' => 101, 'role' => 'CUSTOMER'],
            $auth->currentUser()
        );

        // Simulate an administrator revoking the role.
        $pdo->exec(
            "UPDATE user_roles
             SET revoked_at = '2026-11-24 12:00:00'
             WHERE user_id = 101"
        );

        // An existing session must lose authentication.
        self::assertNull($auth->currentUser());

        self::assertArrayNotHasKey(
            'user_id',
            $_SESSION
        );

        self::assertArrayNotHasKey(
            'user_role',
            $_SESSION
        );

        SessionManager::destroy();
    }

    /**
     * Phase 3: Verify login rotates an existing
     * anonymous session identifier.
     */
    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testSuccessfulLoginRegeneratesSessionId(): void
    {
        $user = $this->createUser();

        $auth = new AuthenticationService(
            $this->createRepository($user)
        );

        // Establish an anonymous session first.
        SessionManager::start();

        $anonymousSessionId = session_id();

        self::assertNotSame('', $anonymousSessionId);

        // Successful login must regenerate its identifier.
        self::assertTrue(
            $auth->login($user['email'], self::PASSWORD)
        );

        $authenticatedSessionId = session_id();

        self::assertNotSame(
            $anonymousSessionId,
            $authenticatedSessionId
        );

        self::assertSame(
            ['id' => 101, 'role' => 'CUSTOMER'],
            $auth->currentUser()
        );

        SessionManager::destroy();
    }
}
