<?php

declare(strict_types=1);

namespace ClaimShield\Security;

use PDO;
use RuntimeException;

final class LoginThrottle
{
    public function __construct(private readonly PDO $pdo) {}

    public function reserve(string $identifier, ?string $ip): bool
    {
        if ($this->pdo->inTransaction()) {
            throw new RuntimeException('Login reservation requires autocommit.');
        }
        $statement = $this->pdo->prepare('CALL sp_reserve_login_attempt(?, ?)');
        $statement->execute([mb_substr($identifier, 0, 254), $ip]);
        $allowed = $statement->fetchColumn();
        $statement->closeCursor();
        return (int) $allowed === 1;
    }
}
