<?php

declare(strict_types=1);

namespace ClaimShield\Repositories;

interface TransactionManagerInterface
{
    /** Start a transaction; nested transactions are not supported. */
    public function begin(): void;
    public function commit(): void;
    /** Safe to call after an exception even if no transaction remains. */
    public function rollback(): void;
    public function inTransaction(): bool;
}
