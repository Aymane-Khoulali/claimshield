<?php

declare(strict_types=1);

namespace ClaimShield\Security;

enum ApplicationRole: string
{
    case CUSTOMER = 'CUSTOMER';
    case ADJUSTER = 'ADJUSTER';
    case MANAGER = 'MANAGER';
    case ADMIN = 'ADMIN';

    public static function isValid(string $role): bool
    {
        return self::tryFrom($role) !== null;
    }
}
