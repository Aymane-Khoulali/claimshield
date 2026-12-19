<?php

declare(strict_types=1);

namespace ClaimShield\Repositories;

use PDO;

final class MySqlDocumentRepository extends MySqlRepositorySupport implements DocumentRepositoryInterface
{
    public function listForClaim(int $claimId): array
    {
        return $this->query('SELECT document_id, original_filename, detected_mime_type, file_size_bytes, uploaded_at
            FROM claim_documents WHERE claim_id = :id AND deleted_at IS NULL ORDER BY document_id DESC',
            ['id' => $claimId])->fetchAll(PDO::FETCH_ASSOC);
    }

    public function findForClaim(int $claimId, int $documentId): ?array
    {
        $row = $this->query('SELECT document_id, storage_key, original_filename, detected_mime_type, file_size_bytes, sha256_hash
            FROM claim_documents WHERE claim_id = :claim AND document_id = :id AND deleted_at IS NULL',
            ['claim' => $claimId, 'id' => $documentId])->fetch(PDO::FETCH_ASSOC);
        return $row === false ? null : $row;
    }

    public function create(array $document): int
    {
        $this->requireTransaction();
        $this->query('INSERT INTO claim_documents (claim_id, uploaded_by_user_id, storage_key, original_filename,
            detected_mime_type, file_size_bytes, sha256_hash, uploaded_at)
            VALUES (:claim, :actor, :storage, :name, :mime, :size, :hash, UTC_TIMESTAMP(6))', $document);
        return $this->insertedId();
    }
}
