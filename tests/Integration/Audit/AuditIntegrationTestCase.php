<?php

declare(strict_types=1);

namespace ClaimShield\Tests\Integration\Audit;

use PDO;
use PHPUnit\Framework\TestCase;

/**
 * Base for MySQL audit integration tests. Runs only against the disposable database
 * built by scripts/setup-audit-integration-db.sh; skipped when credentials are absent (CI).
 *
 * Environment (no defaults for secrets):
 *   CLAIMSHIELD_IT_APP_PASSWORD, CLAIMSHIELD_IT_MONITOR_PASSWORD, CLAIMSHIELD_IT_INVESTIGATOR_PASSWORD
 *   CLAIMSHIELD_IT_DB_HOST (127.0.0.1), CLAIMSHIELD_IT_DB_PORT (3306), CLAIMSHIELD_IT_DB_NAME (claimshield_phase3_test)
 */
abstract class AuditIntegrationTestCase extends TestCase
{
    protected PDO $app;
    protected PDO $investigator;

    protected function setUp(): void
    {
        foreach (['CLAIMSHIELD_IT_APP_PASSWORD', 'CLAIMSHIELD_IT_MONITOR_PASSWORD', 'CLAIMSHIELD_IT_INVESTIGATOR_PASSWORD'] as $name) {
            if ((string) getenv($name) === '') {
                self::markTestSkipped('Audit integration credentials are not configured.');
            }
        }

        $database = (string) (getenv('CLAIMSHIELD_IT_DB_NAME') ?: 'claimshield_phase3_test');

        if (preg_match('/\A[A-Za-z0-9_]+_test\z/', $database) !== 1) {
            self::fail('Integration tests only run against a disposable *_test database.');
        }

        $this->app = self::connect('claimshield_app', 'CLAIMSHIELD_IT_APP_PASSWORD');
        $this->investigator = self::connect('claimshield_investigator', 'CLAIMSHIELD_IT_INVESTIGATOR_PASSWORD');
    }

    protected static function connect(string $user, string $passwordVariable): PDO
    {
        $dsn = sprintf(
            'mysql:host=%s;port=%s;dbname=%s;charset=utf8mb4',
            getenv('CLAIMSHIELD_IT_DB_HOST') ?: '127.0.0.1',
            getenv('CLAIMSHIELD_IT_DB_PORT') ?: '3306',
            getenv('CLAIMSHIELD_IT_DB_NAME') ?: 'claimshield_phase3_test'
        );

        return new PDO($dsn, $user, (string) getenv($passwordVariable), [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES => false,
        ]);
    }

    /** @return array<string, mixed> latest audit row for a record */
    protected function latestAudit(string $table, int $recordId): array
    {
        $statement = $this->investigator->prepare(
            'SELECT * FROM audit_logs WHERE table_name = ? AND record_id = ? ORDER BY audit_id DESC LIMIT 1'
        );
        $statement->execute([$table, $recordId]);

        return $statement->fetch() ?: [];
    }

    /** @return list<array<string, mixed>> */
    protected function eventsForRequest(string $requestId): array
    {
        $statement = $this->investigator->prepare('SELECT * FROM security_events WHERE request_id = ? ORDER BY event_id');
        $statement->execute([$requestId]);

        return $statement->fetchAll();
    }

    protected static function assertMySqlError(int $expectedCode, callable $operation, string $message): void
    {
        try {
            $operation();
            self::fail($message);
        } catch (\PDOException $exception) {
            self::assertSame($expectedCode, (int) ($exception->errorInfo[1] ?? 0), $message);
        }
    }
}
