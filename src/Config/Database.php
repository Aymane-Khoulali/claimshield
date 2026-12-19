<?php

declare(strict_types=1);

namespace ClaimShield\Config;

use PDO;
use PDOException;
use RuntimeException;

final class Database
{
    public static function options(): array
    {
        $options = [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES => false,
        ];
        $ca = Env::get('DB_TLS_CA', '');
        if ($ca !== '') {
            if (!is_readable($ca)) {
                throw new RuntimeException('Database TLS CA unavailable.');
            }
            $verify = Env::get('DB_TLS_VERIFY', 'true') === 'true';
            if (!$verify && !in_array(Env::required('DB_HOST'), ['127.0.0.1', '::1'], true)) {
                throw new RuntimeException('Certificate verification is required for remote databases.');
            }
            $options[defined('Pdo\\Mysql::ATTR_SSL_CA') ? constant('Pdo\\Mysql::ATTR_SSL_CA') : constant('PDO::MYSQL_ATTR_SSL_CA')] = $ca;
            $options[defined('Pdo\\Mysql::ATTR_SSL_VERIFY_SERVER_CERT') ? constant('Pdo\\Mysql::ATTR_SSL_VERIFY_SERVER_CERT') : constant('PDO::MYSQL_ATTR_SSL_VERIFY_SERVER_CERT')] = $verify;
        }
        return $options;
    }

    public static function verifyTransport(PDO $pdo): void
    {
        if (Env::get('DB_REQUIRE_TLS', 'false') !== 'true' && Env::get('DB_TLS_CA', '') === '') {
            return;
        }
        $status = $pdo->query("SHOW SESSION STATUS LIKE 'Ssl_cipher'")->fetch(PDO::FETCH_NUM);
        if (!is_array($status) || ($status[1] ?? '') === '') {
            throw new RuntimeException('Database TLS connection required.');
        }
    }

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
            $pdo = new PDO($dsn, $username, $password, self::options());
            self::verifyTransport($pdo);
            return $pdo;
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
