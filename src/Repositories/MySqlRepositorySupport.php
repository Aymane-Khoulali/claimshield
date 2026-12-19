<?php

declare(strict_types=1);

namespace ClaimShield\Repositories;

use PDO;
use PDOStatement;
use LogicException;
use InvalidArgumentException;
use RuntimeException;

/** Internal PDO helpers; never creates or owns a connection. */
abstract class MySqlRepositorySupport
{
    public function __construct(protected readonly PDO $pdo) {}

    protected function query(string $sql, array $params = []): PDOStatement
    {
        $stmt = $this->pdo->prepare($sql);
        if (!$stmt instanceof PDOStatement) {
            throw new RuntimeException('Unable to prepare repository query.');
        }
        foreach ($params as $key => $value) {
            $stmt->bindValue(':' . $key, $value, match (true) {
                $value === null => PDO::PARAM_NULL,
                is_int($value) => PDO::PARAM_INT,
                default => PDO::PARAM_STR,
            });
        }
        if (!$stmt->execute()) {
            throw new RuntimeException('Unable to execute repository query.');
        }
        return $stmt;
    }

    protected function requireTransaction(): void
    {
        if (!$this->pdo->inTransaction()) {
            throw new LogicException('An active transaction is required.');
        }
    }

    protected function page(int $limit, int $offset): array
    {
        if ($limit < 1 || $limit > 100 || $offset < 0) {
            throw new InvalidArgumentException('Expected limit 1..100 and nonnegative offset.');
        }
        return ['limit' => $limit, 'offset' => $offset];
    }

    protected function normalize(array $row, array $ints, array $strings = []): array
    {
        foreach ($ints as $key) {
            $row[$key] = $row[$key] === null ? null : (int) $row[$key];
        }
        foreach ($strings as $key) {
            $row[$key] = $row[$key] === null ? null : (string) $row[$key];
        }
        return $row;
    }

    protected function insertedId(): int
    {
        $id = (int) $this->pdo->lastInsertId();
        if ($id <= 0) {
            throw new RuntimeException('Missing generated row ID.');
        }
        return $id;
    }
}
