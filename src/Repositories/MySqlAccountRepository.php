<?php

declare(strict_types=1);

namespace ClaimShield\Repositories;

use PDO;

final class MySqlAccountRepository extends MySqlRepositorySupport implements AccountRepositoryInterface
{
    public function listAccounts(?string $role = null, int $limit = 50, int $offset = 0): array
    {
        $sql = 'SELECT u.user_id AS id, u.email, u.account_status AS status, r.role_code AS role
            FROM users u LEFT JOIN user_roles ur ON ur.active_user_id = u.user_id
            LEFT JOIN roles r ON r.role_id = ur.role_id';
        $params = $this->page($limit, $offset);
        if ($role !== null) {
            $sql .= " WHERE r.role_code = :role AND u.account_status = 'active'";
            $params['role'] = $role;
        }
        return $this->query($sql . ' ORDER BY u.user_id LIMIT :limit OFFSET :offset', $params)->fetchAll(PDO::FETCH_ASSOC);
    }

    public function createAccount(string $email, string $passwordHash, string $status): int
    {
        $this->requireTransaction();
        $this->query('INSERT INTO users (email, password_hash, account_status) VALUES (:email, :password, :status)',
            ['email' => $email, 'password' => $passwordHash, 'status' => $status]);
        return $this->insertedId();
    }

    public function lockAccount(int $id): ?array
    {
        $this->requireTransaction();
        $row = $this->query('SELECT u.user_id AS id, u.account_status AS status,
            ur.user_role_id, r.role_code AS role FROM users u
            LEFT JOIN user_roles ur ON ur.active_user_id = u.user_id
            LEFT JOIN roles r ON r.role_id = ur.role_id WHERE u.user_id = :id FOR UPDATE OF u',
            ['id' => $id])->fetch(PDO::FETCH_ASSOC);
        return $row === false ? null : $row;
    }

    public function hasOpenAssignments(int $id): bool
    {
        return (bool) $this->query("SELECT 1 FROM claim_assignments a
            JOIN claims c ON c.claim_id = a.claim_id JOIN claim_statuses s ON s.status_id = c.status_id
            WHERE a.adjuster_user_id = :id AND a.unassigned_at IS NULL
              AND s.status_code NOT IN ('APPROVED', 'REJECTED') LIMIT 1", ['id' => $id])->fetchColumn();
    }

    public function changeRole(int $id, string $role, int $actor): void
    {
        $this->requireTransaction();
        $this->query('UPDATE user_roles SET revoked_at = UTC_TIMESTAMP(6) WHERE active_user_id = :id', ['id' => $id]);
        $this->query('INSERT INTO user_roles (user_id, role_id, assigned_by_user_id, assigned_at)
            SELECT :id, role_id, :actor, UTC_TIMESTAMP(6) FROM roles WHERE role_code = :role',
            ['id' => $id, 'actor' => $actor, 'role' => $role]);
    }

    public function changeStatus(int $id, string $status): void
    {
        $this->requireTransaction();
        $this->query('UPDATE users SET account_status = :status WHERE user_id = :id', ['id' => $id, 'status' => $status]);
    }
}
