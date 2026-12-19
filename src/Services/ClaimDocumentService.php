<?php

declare(strict_types=1);

namespace ClaimShield\Services;

use ClaimShield\Audit\AuditContextInterface;
use ClaimShield\Repositories\ClaimRepositoryInterface;
use ClaimShield\Repositories\DocumentRepositoryInterface;
use ClaimShield\Repositories\TransactionManagerInterface;
use ClaimShield\Security\ClaimAccessDenied;
use ClaimShield\Security\ClaimAuthorizationPolicy;
use ClaimShield\Security\ClaimWorkflowPolicy;
use ClaimShield\Security\DocumentCipher;
use DomainException;
use Throwable;

final class ClaimDocumentService
{
    private const MAX_SIZE = 5 * 1024 * 1024;
    private const MIME_TYPES = ['application/pdf', 'image/jpeg', 'image/png'];

    public function __construct(
        private readonly ClaimRepositoryInterface $claims,
        private readonly DocumentRepositoryInterface $documents,
        private readonly TransactionManagerInterface $transactions,
        private readonly AuditContextInterface $audit,
        private readonly string $storage,
        private readonly DocumentCipher $cipher,
        private readonly ClaimAuthorizationPolicy $authorization = new ClaimAuthorizationPolicy(),
        private readonly ClaimWorkflowPolicy $workflow = new ClaimWorkflowPolicy()
    ) {}

    public function listAuthorized(array $actor, int $claimId): array
    {
        $this->transactions->begin();
        try {
            $this->authorize($actor, $claimId, true);
            $documents = $this->documents->listForClaim($claimId);
            $this->transactions->commit();
            return $documents;
        } catch (Throwable $error) {
            $this->transactions->rollback();
            throw $error;
        }
    }

    public function upload(array $actor, int $claimId, array $file): void
    {
        if ($actor['role'] !== 'CUSTOMER') {
            throw new ClaimAccessDenied();
        }
        $tmp = $file['tmp_name'] ?? null;
        $filename = $file['name'] ?? null;
        if (($file['error'] ?? null) !== UPLOAD_ERR_OK || !is_string($tmp) || !is_uploaded_file($tmp)
            || !is_string($filename) || trim($filename) === '' || mb_strlen($filename) > 255
            || preg_match('/[\x00-\x1f\x7f]/', $filename)) {
            throw new DomainException('Invalid upload.');
        }
        $size = filesize($tmp);
        $mime = (new \finfo(FILEINFO_MIME_TYPE))->file($tmp);
        if (!$size || $size > self::MAX_SIZE || !in_array($mime, self::MIME_TYPES, true)) {
            throw new DomainException('Unsupported file type or size.');
        }
        if ($mime !== 'application/pdf' && @getimagesize($tmp) === false) {
            throw new DomainException('Invalid image.');
        }
        $key = bin2hex(random_bytes(32));
        $path = $this->storage . '/' . $key;
        $hash = hash_file('sha256', $tmp);
        if ($hash === false) {
            throw new DomainException('Unable to verify file.');
        }
        $this->transactions->begin();
        $moved = false;
        try {
            if ($this->audit->requireAttribution() !== $actor['id']) {
                throw new \RuntimeException('Audit identity mismatch.');
            }
            $claim = $this->authorize($actor, $claimId, true);
            if ($this->workflow->isTerminal($claim['status'])) {
                throw new DomainException('Finalized claims cannot receive documents.');
            }
            if (!is_dir($this->storage) && !mkdir($this->storage, 0700, true) && !is_dir($this->storage)) {
                throw new \RuntimeException('Storage unavailable.');
            }
            $bytes = file_get_contents($tmp);
            if ($bytes === false || strlen($bytes) !== $size || !hash_equals($hash, hash('sha256', $bytes))) {
                throw new \RuntimeException('Unable to read upload.');
            }
            $encrypted = $this->cipher->encrypt($bytes, $key);
            $handle = fopen($path, 'x+b');
            if ($handle === false) {
                throw new \RuntimeException('Unable to store upload.');
            }
            $moved = true;
            try {
                if (!chmod($path, 0600) || fwrite($handle, $encrypted) !== strlen($encrypted)) {
                    throw new \RuntimeException('Unable to protect upload.');
                }
            } finally {
                fclose($handle);
            }
            $this->documents->create([
                'claim' => $claimId, 'actor' => $actor['id'], 'storage' => $key,
                'name' => basename(str_replace('\\', '/', $filename)), 'mime' => $mime,
                'size' => $size, 'hash' => $hash,
            ]);
            $this->transactions->commit();
        } catch (Throwable $error) {
            $this->transactions->rollback();
            if ($moved) {
                unlink($path);
            }
            throw $error;
        }
    }

    public function download(array $actor, int $claimId, int $documentId): array
    {
        $this->transactions->begin();
        try {
            $this->authorize($actor, $claimId, true);
            $document = $this->documents->findForClaim($claimId, $documentId);
            $this->transactions->commit();
        } catch (Throwable $error) {
            $this->transactions->rollback();
            throw $error;
        }
        if ($document === null) {
            throw new ClaimAccessDenied();
        }
        $key = $document['storage_key'];
        if (!preg_match('/\A[a-f0-9]{64}\z/', $key)) {
            throw new DomainException('Document content unavailable.');
        }
        $path = $this->storage . '/' . $key;
        if (!is_file($path) || is_link($path) || filesize($path) > self::MAX_SIZE + DocumentCipher::overhead()) {
            throw new DomainException('Document content unavailable.');
        }
        $stored = file_get_contents($path);
        if ($stored === false) {
            throw new DomainException('Document content unavailable.');
        }
        $bytes = $this->cipher->decrypt($stored, $key);
        if (strlen($bytes) > self::MAX_SIZE || !hash_equals($document['sha256_hash'], hash('sha256', $bytes))) {
            throw new DomainException('Document integrity verification failed.');
        }
        return ['filename' => $document['original_filename'], 'bytes' => $bytes];
    }

    private function authorize(array $actor, int $claimId, bool $lock = false): array
    {
        $claim = $this->claims->findById($claimId, $lock);
        if ($claim === null || !$this->authorization->canViewClaim(
            $actor['id'], $actor['role'], $claim['customer_user_id'], $claim['assigned_adjuster_id']
        )) {
            throw new ClaimAccessDenied();
        }
        return $claim;
    }
}
