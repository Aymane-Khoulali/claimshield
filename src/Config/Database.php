<?php

declare(strict_types=1);

namespace ClaimShield\Config;

use PDO;
use PDOException;
use RuntimeException;

final class Database
{
    public static function connect(): PDO
    {
        $host = Env::required('DB_HOST');
        $port = Env::required('DB_PORT');
        $database = Env::required('DB_NAME');
        $username = Env::required('DB_USER');
        $password = Env::required('DB_PASSWORD');

        $dsn = sprintf(
            'mysql:host=%s;port=%s;dbname=%s;charset=utf8mb4',
            $host,
            $port,
            $database
        );

        try {
            return new PDO($dsn, $username, $password, [
                PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                PDO::ATTR_EMULATE_PREPARES => false,
            ]);
        } catch (PDOException $exception) {
            error_log(
                'ClaimShield database connection failed: ' .
                $exception->getCode()
            );

            throw new RuntimeException(
                'Database connection unavailable.',
                0,
                $exception
            );
        }
    }
}
