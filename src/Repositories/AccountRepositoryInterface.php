<?php

declare(strict_types=1);

namespace ClaimShield\Repositories;

interface AccountRepositoryInterface
{
    public function createAccount(string $email, string $passwordHash, string $status): int;
    public function lockAccount(int $id): ?array;
    public function hasOpenAssignments(int $id): bool;
    public function changeRole(int $id, string $role, int $actor): void;
    public function changeStatus(int $id, string $status): void;
}
