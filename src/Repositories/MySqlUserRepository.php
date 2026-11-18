<?php

declare(strict_types=1);

namespace ClaimShield\Repositories;

use PDO;
use PDOStatement;
use RuntimeException;

final class MySqlUserRepository implements UserRepositoryInterface
{
    public function __construct(
        private readonly PDO $pdo
    ) {
    }

    public function findByEmail(string $email): ?array
    {
        return $this->findUser(
            'u.email = :identifier',
            $email,
            PDO::PARAM_STR
        );
    }

    public function findById(int $id): ?array
    {
        if ($id <= 0) {
            return null;
        }

        return $this->findUser(
            'u.user_id = :identifier',
            $id,
            PDO::PARAM_INT
        );
    }

    private function findUser(
        string $condition,
        string|int $identifier,
        int $parameterType
    ): ?array {
        // The SQL condition is supplied only by our two methods above.
        // Never construct this condition from user input.
        $sql = "
            SELECT
                u.user_id AS id,
                u.email,
                u.password_hash,
                u.account_status AS status,
                r.role_code AS role
            FROM users AS u
            INNER JOIN user_roles AS ur
                ON ur.user_id = u.user_id
                AND ur.revoked_at IS NULL
            INNER JOIN roles AS r
                ON r.role_id = ur.role_id
            WHERE {$condition}
            LIMIT 2
        ";

        $statement = $this->pdo->prepare($sql);

        if (!$statement instanceof PDOStatement) {
            throw new RuntimeException(
                'Unable to prepare user lookup.'
            );
        }

        $statement->bindValue(
            ':identifier',
            $identifier,
            $parameterType
        );

        $statement->execute();

        $rows = $statement->fetchAll(PDO::FETCH_ASSOC);

        // Fail closed if role assignments are inconsistent.
        if (count($rows) !== 1) {
            return null;
        }

        $row = $rows[0];

        return [
            'id' => (int) $row['id'],
            'email' => (string) $row['email'],
            'password_hash' => (string) $row['password_hash'],
            'role' => (string) $row['role'],
            'status' => (string) $row['status'],
        ];
    }
}
