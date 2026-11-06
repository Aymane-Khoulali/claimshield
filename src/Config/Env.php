<?php

declare(strict_types=1);

namespace ClaimShield\Config;

use Dotenv\Dotenv;
use RuntimeException;

final class Env
{
    private static bool $loaded = false;

    public static function load(string $rootPath): void
    {
        if (self::$loaded) {
            return;
        }

        $dotenv = Dotenv::createImmutable($rootPath);
        $dotenv->safeLoad();

        self::$loaded = true;
    }

    public static function get(string $key, ?string $default = null): string
    {
        $value = $_ENV[$key] ?? $_SERVER[$key] ?? $default;

        if (!is_string($value)) {
            throw new RuntimeException(
                "Invalid environment variable: {$key}"
            );
        }

        return $value;
    }

    public static function required(string $key): string
    {
        $value = self::get($key, '');

        if ($value === '') {
            throw new RuntimeException(
                "Missing required environment variable: {$key}"
            );
        }

        return $value;
    }
}
