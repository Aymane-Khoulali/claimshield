<?php

declare(strict_types=1);

namespace ClaimShield\Services;

use ClaimShield\Audit\AuditContextInterface;
use ClaimShield\Repositories\AccountRepositoryInterface;
use ClaimShield\Repositories\TransactionManagerInterface;
use ClaimShield\Security\ApplicationRole;
use ClaimShield\Security\ClaimAccessDenied;
use DomainException;
use Throwable;

final class AccountManagementService
{
    public function __construct(
        private readonly AccountRepositoryInterface $accounts,
        private readonly TransactionManagerInterface $transactions,
        private readonly AuditContextInterface $audit
    ) {}

    public function create(array $actor, array $input): int
    {
        if ($actor['role'] !== 'ADMIN') {
            throw new ClaimAccessDenied();
        }
        $email = $input['email'] ?? null;
        $password = $input['password'] ?? null;
        $role = $input['role'] ?? null;
        if (!is_string($email) || strlen($email) > 254 || !filter_var($email, FILTER_VALIDATE_EMAIL)
            || !is_string($password) || strlen($password) < 12 || strlen($password) > 72
            || !in_array($role, ['ADJUSTER', 'MANAGER', 'ADMIN'], true)) {
            throw new DomainException('Invalid staff account.');
        }
        $this->transactions->begin();
        try {
            if ($this->audit->requireAttribution() !== $actor['id']) {
                throw new \RuntimeException('Audit identity mismatch.');
            }
            $admin = $this->accounts->lockAccount($actor['id']);
            if ($admin === null || $admin['status'] !== 'active' || $admin['role'] !== 'ADMIN') {
                throw new ClaimAccessDenied();
            }
            $id = $this->accounts->createAccount(strtolower($email), password_hash($password, PASSWORD_DEFAULT), 'active');
            $this->accounts->changeRole($id, $role, $actor['id']);
            $this->transactions->commit();
            return $id;
        } catch (Throwable $error) {
            $this->transactions->rollback();
            throw $error;
        }
    }

    public function update(array $actor, int $id, array $input): void
    {
        if ($actor['role'] !== 'ADMIN' || $actor['id'] === $id) {
            throw new ClaimAccessDenied();
        }
        $role = $input['role'] ?? null;
        $status = $input['status'] ?? null;
        if (!is_string($role) || !ApplicationRole::isValid($role)
            || !in_array($status, ['active', 'pending', 'locked', 'disabled'], true)) {
            throw new DomainException('Invalid account settings.');
        }
        $this->transactions->begin();
        try {
            if ($this->audit->requireAttribution() !== $actor['id']) {
                throw new \RuntimeException('Audit identity mismatch.');
            }
            $admin = $this->accounts->lockAccount($actor['id']);
            $target = $this->accounts->lockAccount($id);
            if ($admin === null || $admin['status'] !== 'active' || $admin['role'] !== 'ADMIN' || $target === null) {
                throw new ClaimAccessDenied();
            }
            if ($target['role'] === 'ADJUSTER' && ($role !== 'ADJUSTER' || $status !== 'active')
                && $this->accounts->hasOpenAssignments($id)) {
                throw new DomainException('Reassign open claims before changing this adjuster.');
            }
            if ($target['role'] !== $role) {
                $this->accounts->changeRole($id, $role, $actor['id']);
            }
            if ($target['status'] !== $status) {
                $this->accounts->changeStatus($id, $status);
            }
            $this->transactions->commit();
        } catch (Throwable $error) {
            $this->transactions->rollback();
            throw $error;
        }
    }
}
