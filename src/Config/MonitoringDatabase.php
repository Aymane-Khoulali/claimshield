<?php

declare(strict_types=1);

namespace ClaimShield\Config;

use PDO;
use PDOException;
use RuntimeException;

/**
 * Separate, read-only connection for the administrator security dashboard.
 *
 * Identity: MONITOR_DB_USER (claimshield_monitor), SELECT on v_security_dashboard only.
 * It is opened lazily, AFTER the ADMIN check, and never used for business operations.
 */
final class MonitoringDatabase
{
    public static function connect(): PDO
    {
        $dsn = sprintf(
            'mysql:host=%s;port=%s;dbname=%s;charset=utf8mb4',
            Env::required('DB_HOST'),
            Env::required('DB_PORT'),
            Env::required('DB_NAME')
        );

        try {
            $pdo = new PDO($dsn, Env::required('MONITOR_DB_USER'), Env::required('MONITOR_DB_PASSWORD'), [
                PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                PDO::ATTR_EMULATE_PREPARES => false,
            ]);
            $pdo->exec('SET SESSION TRANSACTION READ ONLY');

            return $pdo;
        } catch (PDOException $exception) {
            error_log('ClaimShield monitoring connection failed: ' . $exception->getCode());

            throw new RuntimeException('Monitoring database unavailable.', 0, $exception);
        }
    }
}
