<?php

declare(strict_types=1);

namespace ClaimShield\Repositories;

interface DocumentRepositoryInterface
{
    public function listForClaim(int $claimId): array;
    public function findForClaim(int $claimId, int $documentId): ?array;
    public function create(array $document): int;
}
