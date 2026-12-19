<?php

declare(strict_types=1);

namespace ClaimShield\Security;

use DomainException;
use RuntimeException;

/** Authenticated encryption for evidence stored outside the web root. */
final class DocumentCipher
{
    private const MAGIC = "CSENC1\0";
    private const NONCE_BYTES = 12;
    private const TAG_BYTES = 16;

    public function __construct(private readonly string $key)
    {
        if (strlen($key) !== 32) {
            throw new RuntimeException('A 256-bit document encryption key is required.');
        }
    }

    public static function fromBase64(string $key): self
    {
        $decoded = base64_decode($key, true);
        return new self($decoded === false ? '' : $decoded);
    }

    public function encrypt(string $bytes, string $storageKey): string
    {
        $nonce = random_bytes(self::NONCE_BYTES);
        $tag = '';
        $ciphertext = openssl_encrypt($bytes, 'aes-256-gcm', $this->key, OPENSSL_RAW_DATA, $nonce, $tag, $storageKey, self::TAG_BYTES);
        if ($ciphertext === false) {
            throw new RuntimeException('Document encryption failed.');
        }
        return self::MAGIC . $nonce . $tag . $ciphertext;
    }

    public function decrypt(string $stored, string $storageKey): string
    {
        if (!str_starts_with($stored, self::MAGIC)) {
            // Existing version-one uploads are verified against their original SHA-256.
            return $stored;
        }
        $prefix = strlen(self::MAGIC);
        $nonce = substr($stored, $prefix, self::NONCE_BYTES);
        $tag = substr($stored, $prefix + self::NONCE_BYTES, self::TAG_BYTES);
        if (strlen($nonce) !== self::NONCE_BYTES || strlen($tag) !== self::TAG_BYTES) {
            throw new DomainException('Invalid encrypted document.');
        }
        $bytes = openssl_decrypt(substr($stored, $prefix + self::NONCE_BYTES + self::TAG_BYTES), 'aes-256-gcm',
            $this->key, OPENSSL_RAW_DATA, $nonce, $tag, $storageKey);
        if ($bytes === false) {
            throw new DomainException('Document integrity verification failed.');
        }
        return $bytes;
    }

    public static function overhead(): int
    {
        return strlen(self::MAGIC) + self::NONCE_BYTES + self::TAG_BYTES;
    }
}
