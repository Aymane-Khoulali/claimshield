<?php

declare(strict_types=1);

namespace ClaimShield\Repositories;

use PDO;
use LogicException;
use RuntimeException;

final class MySqlTransactionManager implements TransactionManagerInterface
{
    public function __construct(private readonly PDO $pdo) {}

    public function begin(): void
    {
        if ($this->inTransaction()) {
            throw new LogicException('Nested transactions are not supported.');
        }
        if (!$this->pdo->beginTransaction()) {
            throw new RuntimeException('Unable to begin transaction.');
        }
    }

    public function commit(): void
    {
        if (!$this->inTransaction()) {
            throw new LogicException('No transaction to commit.');
        }
        if (!$this->pdo->commit()) {
            throw new RuntimeException('Unable to commit transaction.');
        }
    }

    public function rollback(): void
    {
        if ($this->inTransaction() && !$this->pdo->rollBack()) {
            throw new RuntimeException('Unable to roll back transaction.');
        }
    }

    public function inTransaction(): bool
    {
        return $this->pdo->inTransaction();
    }
}
