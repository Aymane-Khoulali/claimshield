<?php

declare(strict_types=1);

namespace ClaimShield\Repositories;

interface UserRepositoryInterface
{
    /**
     * Return a user record by normalized email, or null if not found.
     *
     * Expected fields:
     * - id: int
     * - email: string
     * - password_hash: string
     * - role: string
     * - status: string
     *
     * The MySQL implementation must retrieve the user's active role
     * and account status from the finalized database schema.
     *
     * @return array{
     *     id: int,
     *     email: string,
     *     password_hash: string,
     *     role: string,
     *     status: string
     * }|null
     */
    public function findByEmail(string $email): ?array;

    /**
     * Retrieve current account status and active application role.
     *
     * Used to revalidate authenticated sessions when a user
     * is disabled or their role assignment changes.
     *
     * @return array{
     *     id: int,
     *     email: string,
     *     password_hash: string,
     *     role: string,
     *     status: string
     * }|null
     */
    public function findById(int $id): ?array;
}
