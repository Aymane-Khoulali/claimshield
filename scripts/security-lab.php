<?php

declare(strict_types=1);

if (PHP_SAPI !== 'cli' || !preg_match('/\A[A-Za-z0-9_]+_test\z/', (string) getenv('LAB_DB'))
    || !preg_match('/\Acs_lab_[a-f0-9]{10}\z/', (string) getenv('LAB_USER'))) {
    exit(2);
}
$mode = $argv[1] ?? '';
if (!in_array($mode, ['before', 'after'], true)) {
    exit(2);
}
$dsn = 'mysql:host=127.0.0.1;port=3306;dbname=' . getenv('LAB_DB') . ';charset=utf8mb4';
$options = [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_EMULATE_PREPARES => false];
if ($mode === 'after') {
    $options[Pdo\Mysql::ATTR_SSL_CA] = getenv('DB_TLS_CA');
    $options[Pdo\Mysql::ATTR_SSL_VERIFY_SERVER_CERT] = false; // self-signed lab on loopback
    try {
        new PDO($dsn, getenv('LAB_USER'), getenv('LAB_PASSWORD'), [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
        throw new RuntimeException('Unencrypted connection unexpectedly succeeded.');
    } catch (PDOException $error) {
        echo "PASS unencrypted connection denied after REQUIRE SSL\n";
    }
}
$pdo = new PDO($dsn, getenv('LAB_USER'), getenv('LAB_PASSWORD'), $options);
$input = "' OR '1'='1' -- ";
if ($mode === 'before') {
    // Deliberately vulnerable: the fixture and account are isolated by security-lab.sh.
    $rows = $pdo->query("SELECT id FROM lookup_fixture WHERE email = '$input'")->fetchAll();
    if (count($rows) !== 2 || (int) $pdo->query('SELECT COUNT(*) FROM restricted_fixture')->fetchColumn() !== 1) {
        throw new RuntimeException('Baseline not reproduced.');
    }
    echo "PASS vulnerable lookup returned both synthetic rows; excessive role read also allowed.\n";
    echo 'Transport before: ' . ($pdo->query("SHOW SESSION STATUS LIKE 'Ssl_cipher'")->fetch(PDO::FETCH_NUM)[1] ?: 'unencrypted') . "\n";
} else {
    $stmt = $pdo->prepare('SELECT id FROM lookup_fixture WHERE email = ?');
    $stmt->execute([$input]);
    if ($stmt->fetchAll() !== []) {
        throw new RuntimeException('Same input returned unauthorized data.');
    }
    $stmt->execute(['alice@example.invalid']);
    if (count($stmt->fetchAll()) !== 1) {
        throw new RuntimeException('Legitimate lookup failed.');
    }
    try {
        $pdo->query('SELECT id FROM restricted_fixture');
        throw new RuntimeException('Revoked privilege still active.');
    } catch (PDOException $error) {
        if (($error->errorInfo[1] ?? null) !== 1142) {
            throw $error;
        }
    }
    $cipher = $pdo->query("SHOW SESSION STATUS LIKE 'Ssl_cipher'")->fetch(PDO::FETCH_NUM)[1];
    if ($cipher === '') {
        throw new RuntimeException('TLS not negotiated.');
    }
    echo "PASS identical SQL injection input returned zero rows; legitimate lookup returned one.\n";
    echo "PASS REVOKE prevented access to restricted fixture.\n";
    echo "PASS encrypted transport: $cipher\n";
}
