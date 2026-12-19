<?php

declare(strict_types=1);

namespace ClaimShield\Tests\Unit;

use ClaimShield\Audit\AuditContextInterface;
use ClaimShield\Repositories\ClaimRepositoryInterface;
use ClaimShield\Repositories\DocumentRepositoryInterface;
use ClaimShield\Repositories\TransactionManagerInterface;
use ClaimShield\Security\ClaimAccessDenied;
use ClaimShield\Security\DocumentCipher;
use ClaimShield\Services\ClaimDocumentService;
use DomainException;
use PHPUnit\Framework\TestCase;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;

#[AllowMockObjectsWithoutExpectations]
final class ClaimDocumentServiceTest extends TestCase
{
    private ClaimRepositoryInterface $claims;
    private DocumentRepositoryInterface $documents;
    private TransactionManagerInterface $transactions;
    private ClaimDocumentService $service;
    private string $directory;
    private DocumentCipher $cipher;

    protected function setUp(): void
    {
        $this->claims = $this->createMock(ClaimRepositoryInterface::class);
        $this->documents = $this->createMock(DocumentRepositoryInterface::class);
        $this->transactions = $this->createMock(TransactionManagerInterface::class);
        $this->directory = sys_get_temp_dir() . '/claimshield-documents-' . bin2hex(random_bytes(8));
        mkdir($this->directory, 0700);
        $this->cipher = new DocumentCipher(random_bytes(32));
        $this->service = new ClaimDocumentService(
            $this->claims, $this->documents, $this->transactions,
            $this->createStub(AuditContextInterface::class), $this->directory, $this->cipher
        );
        $this->claims->method('findById')->willReturn([
            'id' => 301, 'customer_user_id' => 11, 'assigned_adjuster_id' => 21, 'status' => 'SUBMITTED',
        ]);
    }

    protected function tearDown(): void
    {
        foreach (glob($this->directory . '/*') ?: [] as $file) {
            unlink($file);
        }
        rmdir($this->directory);
    }

    public function testCrossCustomerDownloadDeniedBeforeMetadataRead(): void
    {
        $this->documents->expects(self::never())->method('findForClaim');
        $this->transactions->expects(self::once())->method('rollback');
        $this->expectException(ClaimAccessDenied::class);
        $this->service->download(['id' => 12, 'role' => 'CUSTOMER'], 301, 801);
    }

    public function testAdminCannotReadClaimDocuments(): void
    {
        $this->documents->expects(self::never())->method('listForClaim');
        $this->expectException(ClaimAccessDenied::class);
        $this->service->listAuthorized(['id' => 41, 'role' => 'ADMIN'], 301);
    }

    public function testAuthorizedDownloadVerifiesStoredBytes(): void
    {
        $key = str_repeat('a', 64);
        $bytes = 'Synthetic document';
        file_put_contents($this->directory . '/' . $key, $this->cipher->encrypt($bytes, $key));
        $this->documents->expects(self::once())->method('findForClaim')->with(301, 801)->willReturn([
            'storage_key' => $key, 'sha256_hash' => hash('sha256', $bytes), 'original_filename' => 'evidence.pdf',
        ]);
        self::assertSame(['filename' => 'evidence.pdf', 'bytes' => $bytes],
            $this->service->download(['id' => 21, 'role' => 'ADJUSTER'], 301, 801));
    }

    public function testCorruptedDocumentIsRejected(): void
    {
        $key = str_repeat('b', 64);
        file_put_contents($this->directory . '/' . $key, 'Changed bytes');
        $this->documents->method('findForClaim')->willReturn([
            'storage_key' => $key, 'sha256_hash' => hash('sha256', 'Original bytes'), 'original_filename' => 'evidence.pdf',
        ]);
        $this->expectException(DomainException::class);
        $this->service->download(['id' => 31, 'role' => 'MANAGER'], 301, 801);
    }

    public function testRejectedUploadCannotReferenceLocalFile(): void
    {
        $this->documents->expects(self::never())->method('create');
        $this->expectException(DomainException::class);
        $this->service->upload(['id' => 11, 'role' => 'CUSTOMER'], 301, [
            'name' => 'evidence.pdf', 'tmp_name' => __FILE__, 'error' => UPLOAD_ERR_OK,
        ]);
    }
}
