<?php

declare(strict_types=1);

use ClaimShield\Config\Database;
use ClaimShield\Config\Env;
use ClaimShield\Security\DocumentCipher;

if (PHP_SAPI !== 'cli') {
    exit(2);
}
require dirname(__DIR__) . '/src/bootstrap.php';
$storage = Env::required('DOCUMENT_STORAGE_DIR');
$cipher = DocumentCipher::fromBase64(Env::required('DOCUMENT_ENCRYPTION_KEY'));
$pdo = Database::connect();
$rows = $pdo->query('SELECT storage_key, sha256_hash FROM claim_documents WHERE deleted_at IS NULL');
$count = 0;
foreach ($rows as $row) {
    $key = $row['storage_key'];
    if (!preg_match('/\A[a-f0-9]{64}\z/', $key)) {
        continue; // seeded metadata does not describe uploaded content
    }
    $path = $storage . '/' . $key;
    if (!is_file($path) || is_link($path) || filesize($path) > 5 * 1024 * 1024 + DocumentCipher::overhead()) {
        throw new RuntimeException('Registered evidence unavailable.');
    }
    $stored = file_get_contents($path);
    if ($stored === false) {
        throw new RuntimeException('Evidence read failed.');
    }
    $bytes = $cipher->decrypt($stored, $key);
    if (!hash_equals($row['sha256_hash'], hash('sha256', $bytes))) {
        throw new RuntimeException('Evidence integrity verification failed.');
    }
    if ($stored !== $bytes) {
        continue;
    }
    $temporary = tempnam($storage, '.encrypt-');
    if ($temporary === false) {
        throw new RuntimeException('Unable to prepare encrypted file.');
    }
    try {
        $encrypted = $cipher->encrypt($bytes, $key);
        if (file_put_contents($temporary, $encrypted) !== strlen($encrypted)
            || !chmod($temporary, 0600) || !rename($temporary, $path)) {
            throw new RuntimeException('Unable to replace legacy document.');
        }
        $count++;
    } finally {
        if (is_file($temporary)) {
            unlink($temporary);
        }
    }
}
echo "Legacy evidence encrypted: $count; all registered runtime files verified.\n";
