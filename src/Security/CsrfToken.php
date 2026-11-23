<?php

declare(strict_types=1);

namespace ClaimShield\Security;

use ClaimShield\Services\SessionManager;

final class CsrfToken
{
    private const SESSION_KEY = 'csrf_token';

    public static function generate(): string
    {
        SessionManager::start();

        $token = $_SESSION[self::SESSION_KEY] ?? null;

        if (
            !is_string($token)
            || !self::isWellFormed($token)
        ) {
            $token = bin2hex(random_bytes(32));
            $_SESSION[self::SESSION_KEY] = $token;
        }

        return $token;
    }

    public static function validate(mixed $submittedToken): bool
    {
        if (session_status() !== PHP_SESSION_ACTIVE) {
            return false;
        }

        $storedToken = $_SESSION[self::SESSION_KEY] ?? null;

        if (
            !is_string($submittedToken)
            || !is_string($storedToken)
            || !self::isWellFormed($submittedToken)
            || !self::isWellFormed($storedToken)
        ) {
            return false;
        }

        return hash_equals($storedToken, $submittedToken);
    }

    public static function rotate(): string
    {
        SessionManager::start();

        $token = bin2hex(random_bytes(32));
        $_SESSION[self::SESSION_KEY] = $token;

        return $token;
    }

    private static function isWellFormed(string $token): bool
    {
        return preg_match('/\A[a-f0-9]{64}\z/D', $token) === 1;
    }
}
