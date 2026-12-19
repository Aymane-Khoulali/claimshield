<?php

declare(strict_types=1);

namespace ClaimShield\Tests\Integration;

use ClaimShield\Repositories\MySqlUserRepository;
use ClaimShield\Services\AuthenticationService;
use ClaimShield\Services\SessionManager;
use PDO;
use PDOException;
use PHPUnit\Framework\Attributes\PreserveGlobalState;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use PHPUnit\Framework\TestCase;

#[RunTestsInSeparateProcesses]
#[PreserveGlobalState(false)]
final class MySqlAuthenticationTest extends TestCase
{
    private PDO $pdo;
    private AuthenticationService $auth;
    private string $fixturePassword;

    protected function setUp(): void
    {
        $dbPassword = getenv('CLAIMSHIELD_TEST_DB_PASSWORD');
        $fixturePassword = getenv('CLAIMSHIELD_TEST_FIXTURE_PASSWORD');

        if (
            $dbPassword === false ||
            $dbPassword === '' ||
            $fixturePassword === false ||
            $fixturePassword === ''
        ) {
            self::markTestSkipped(
                'Integration test credentials are not configured.'
            );
        }

        $this->fixturePassword = $fixturePassword;
        $database = getenv('CLAIMSHIELD_TEST_DB_NAME') ?: 'claimshield_phase2b_test';
        $user = getenv('CLAIMSHIELD_TEST_DB_USER') ?: 'claimshield_auth';
        if (preg_match('/\A[A-Za-z0-9_]+_test\z/', $database) !== 1) {
            self::fail('Authentication integration tests require a disposable *_test database.');
        }

        $this->pdo = new PDO(
            'mysql:host=127.0.0.1;port=3306;'
            . 'dbname=' . $database . ';charset=utf8mb4',
            $user,
            $dbPassword,
            [
                PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                PDO::ATTR_EMULATE_PREPARES => false,
            ]
        );

        $this->auth = new AuthenticationService(
            new MySqlUserRepository($this->pdo)
        );
    }

    protected function tearDown(): void
    {
        if (session_status() === PHP_SESSION_ACTIVE) {
            SessionManager::destroy();
        }
    }

    public function testValidCustomerLogin(): void
    {
        self::assertTrue(
            $this->auth->login(
                'alice.customer@example.invalid',
                $this->fixturePassword
            )
        );

        self::assertSame(
            ['id' => 11, 'role' => 'CUSTOMER'],
            $this->auth->currentUser()
        );
    }

    public function testWrongPasswordIsRejected(): void
    {
        self::assertFalse(
            $this->auth->login(
                'alice.customer@example.invalid',
                'DefinitelyIncorrectPassword!'
            )
        );
    }

    public function testDisabledAccountIsRejected(): void
    {
        self::assertFalse(
            $this->auth->login(
                'robin.disabled@example.invalid',
                $this->fixturePassword
            )
        );
    }

    public function testAccountWithoutActiveRoleIsRejected(): void
    {
        self::assertFalse(
            $this->auth->login(
                'avery.pending@example.invalid',
                $this->fixturePassword
            )
        );
    }

    public function testRestrictedDatabaseAccountCannotReadClaims(): void
    {
        try {
            $this->pdo->query('SELECT COUNT(*) FROM claims');

            self::fail(
                'Security failure: authentication account accessed claims.'
            );
        } catch (PDOException $exception) {
            self::assertSame(
                '42000',
                (string) $exception->getCode()
            );

            self::assertSame(
                1142,
                (int) ($exception->errorInfo[1] ?? 0)
            );
        }
    }
}
