<?php

declare(strict_types=1);

namespace ClaimShield\Tests\Fixtures\Audit;

use ClaimShield\Repositories\UserRepositoryInterface;

/** Fictional users for audit tests; ids and roles mirror database/seeds.sql. */
final class InMemoryUserRepository implements UserRepositoryInterface
{
    public const PASSWORD = 'Audit-Test-Only-Pass1!';

    /** @var array<int, array{id:int,email:string,password_hash:string,role:string,status:string}> */
    private array $users = [];

    public function __construct()
    {
        $hash = password_hash(self::PASSWORD, PASSWORD_DEFAULT);

        foreach ([[11, 'alice.customer@example.invalid', 'CUSTOMER'], [21, 'jordan.adjuster@example.invalid', 'ADJUSTER'],
                  [31, 'morgan.manager@example.invalid', 'MANAGER'], [41, 'taylor.admin@example.invalid', 'ADMIN']] as [$id, $email, $role]) {
            $this->users[$id] = ['id' => $id, 'email' => $email, 'password_hash' => $hash, 'role' => $role, 'status' => 'ACTIVE'];
        }
    }

    public function findByEmail(string $email): ?array
    {
        foreach ($this->users as $user) {
            if ($user['email'] === $email) {
                return $user;
            }
        }

        return null;
    }

    public function findById(int $id): ?array
    {
        return $this->users[$id] ?? null;
    }

    public function email(int $id): string
    {
        return $this->users[$id]['email'];
    }
}
