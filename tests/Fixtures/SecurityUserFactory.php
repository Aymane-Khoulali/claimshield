<?php

declare(strict_types=1);

namespace ClaimShield\Tests\Fixtures;

final class SecurityUserFactory
{
    public static function customer(int $id = 101): array
    {
        return self::create($id, 'CUSTOMER');
    }

    public static function adjuster(int $id = 201): array
    {
        return self::create($id, 'ADJUSTER');
    }

    public static function manager(int $id = 301): array
    {
        return self::create($id, 'MANAGER');
    }

    public static function administrator(int $id = 401): array
    {
        return self::create($id, 'ADMIN');
    }

    private static function create(int $id, string $role): array
    {
        return [
            'id' => $id,
            'email' => strtolower($role) . $id . '@example.test',
            'password_hash' => password_hash(
                'SecurePassword123!',
                PASSWORD_DEFAULT
            ),
            'role' => $role,
            'status' => 'ACTIVE',
        ];
    }
}
