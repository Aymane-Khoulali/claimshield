<?php

declare(strict_types=1);

namespace ClaimShield\Tests\Unit;

use ClaimShield\Repositories\MySqlUserRepository;
use PDO;
use PHPUnit\Framework\TestCase;

final class MySqlUserRepositoryTest extends TestCase
{
    private PDO $pdo;
    private MySqlUserRepository $repository;

    protected function setUp(): void
    {
        $this->pdo = new PDO('sqlite::memory:');

        $this->pdo->setAttribute(
            PDO::ATTR_ERRMODE,
            PDO::ERRMODE_EXCEPTION
        );

        $this->pdo->exec(
            'CREATE TABLE users (
                user_id INTEGER PRIMARY KEY,
                email TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                account_status TEXT NOT NULL
            )'
        );

        $this->pdo->exec(
            'CREATE TABLE roles (
                role_id INTEGER PRIMARY KEY,
                role_code TEXT NOT NULL
            )'
        );

        $this->pdo->exec(
            'CREATE TABLE user_roles (
                user_role_id INTEGER PRIMARY KEY,
                user_id INTEGER NOT NULL,
                role_id INTEGER NOT NULL,
                revoked_at TEXT NULL
            )'
        );

        $this->pdo->exec(
            "INSERT INTO users VALUES
                (1, 'customer@example.test', 'test-hash', 'active'),
                (2, 'disabled@example.test', 'test-hash', 'disabled'),
                (3, 'unassigned@example.test', 'test-hash', 'active')"
        );

        $this->pdo->exec(
            "INSERT INTO roles VALUES
                (1, 'CUSTOMER'),
                (2, 'ADMIN')"
        );

        $this->pdo->exec(
            'INSERT INTO user_roles VALUES
                (1, 1, 1, NULL),
                (2, 2, 2, NULL)'
        );

        $this->repository = new MySqlUserRepository($this->pdo);
    }

    public function testFindByEmailReturnsActiveRole(): void
    {
        $user = $this->repository->findByEmail(
            'customer@example.test'
        );

        self::assertNotNull($user);
        self::assertSame(1, $user['id']);
        self::assertSame('CUSTOMER', $user['role']);
        self::assertSame('active', $user['status']);
        self::assertSame('test-hash', $user['password_hash']);
    }

    public function testFindByIdReturnsCorrectUser(): void
    {
        $user = $this->repository->findById(1);

        self::assertNotNull($user);
        self::assertSame('customer@example.test', $user['email']);
        self::assertSame('CUSTOMER', $user['role']);
    }

    public function testUnknownEmailReturnsNull(): void
    {
        self::assertNull(
            $this->repository->findByEmail('missing@example.test')
        );
    }

    public function testInvalidUserIdReturnsNull(): void
    {
        self::assertNull($this->repository->findById(0));
        self::assertNull($this->repository->findById(-1));
        self::assertNull($this->repository->findById(999));
    }

    public function testUserWithoutActiveRoleReturnsNull(): void
    {
        self::assertNull($this->repository->findById(3));
    }

    public function testRevokedRoleIsNotAccepted(): void
    {
        $this->pdo->exec(
            "UPDATE user_roles
             SET revoked_at = '2026-11-18 10:00:00'
             WHERE user_id = 1"
        );

        self::assertNull($this->repository->findById(1));
    }

    public function testDisabledUserStatusIsReturned(): void
    {
        $user = $this->repository->findById(2);

        self::assertNotNull($user);
        self::assertSame('disabled', $user['status']);
    }

    public function testMultipleActiveRolesFailClosed(): void
    {
        // The real MySQL schema prevents this with a UNIQUE constraint.
        // Here we simulate corrupted or inconsistent role data.
        $this->pdo->exec(
            'INSERT INTO user_roles VALUES (3, 1, 2, NULL)'
        );

        self::assertNull($this->repository->findById(1));
    }

    public function testSqlInjectionInputCannotBypassLookup(): void
    {
        self::assertNull(
            $this->repository->findByEmail(
                "' OR 1=1 --"
            )
        );
    }
}
