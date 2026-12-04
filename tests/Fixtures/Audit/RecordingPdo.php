<?php

declare(strict_types=1);

namespace ClaimShield\Tests\Fixtures\Audit;

use PDO;
use PDOStatement;

/**
 * SQLite-backed PDO that records the SQL sent by the audit services instead of
 * running MySQL procedures. Used to test ordering and guards without a server.
 */
final class RecordingPdo extends PDO
{
    /** @var list<string> */
    public array $statements = [];
    public mixed $contextValue = null;
    /** Number of upcoming sp_audit_clear_context calls that must fail (simulated outage). */
    public int $failClearCalls = 0;

    public function __construct()
    {
        parent::__construct('sqlite::memory:', null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
    }

    public function exec(string $statement): int|false
    {
        $this->statements[] = $statement;

        if (str_contains($statement, 'sp_audit_clear_context')) {
            if ($this->failClearCalls > 0) {
                $this->failClearCalls--;
                throw new \PDOException('SQLSTATE[HY000]: simulated audit outage');
            }

            $this->contextValue = null;
        }

        return 0;
    }

    public function prepare(string $query, array $options = []): PDOStatement|false
    {
        $this->statements[] = $query;

        return parent::prepare('SELECT ?, ?, ?');
    }

    public function query(string $query, ?int $fetchMode = null, mixed ...$fetchModeArgs): PDOStatement|false
    {
        $this->statements[] = $query;
        $value = $this->contextValue === null ? 'NULL' : (string) (int) $this->contextValue;

        return parent::query('SELECT ' . $value);
    }
}
