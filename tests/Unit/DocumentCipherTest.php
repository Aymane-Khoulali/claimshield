<?php

declare(strict_types=1);

namespace ClaimShield\Tests\Unit;

use ClaimShield\Security\DocumentCipher;
use DomainException;
use PHPUnit\Framework\TestCase;

final class DocumentCipherTest extends TestCase
{
    public function testAuthenticatedEncryptionAndLegacyRead(): void
    {
        $cipher = new DocumentCipher(random_bytes(32));
        $plain = '%PDF synthetic private evidence';
        $encrypted = $cipher->encrypt($plain, 'opaque-key');
        self::assertStringNotContainsString($plain, $encrypted);
        self::assertNotSame($encrypted, $cipher->encrypt($plain, 'opaque-key'));
        self::assertSame($plain, $cipher->decrypt($encrypted, 'opaque-key'));
        self::assertSame($plain, $cipher->decrypt($plain, 'legacy-key'));
    }

    public function testTamperedCiphertextRejected(): void
    {
        $cipher = new DocumentCipher(random_bytes(32));
        $encrypted = $cipher->encrypt('private', 'opaque-key');
        $encrypted[strlen($encrypted) - 1] = chr(ord($encrypted[strlen($encrypted) - 1]) ^ 1);
        $this->expectException(DomainException::class);
        $cipher->decrypt($encrypted, 'opaque-key');
    }

    public function testWrongDocumentBindingRejected(): void
    {
        $cipher = new DocumentCipher(random_bytes(32));
        $this->expectException(DomainException::class);
        $cipher->decrypt($cipher->encrypt('private', 'a'), 'b');
    }
}
