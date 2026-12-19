<?php

declare(strict_types=1);

namespace ClaimShield\Audit;

use PDO;
use PDOException;

/**
 * Sets the audit context on the SAME PDO connection used by authentication
 * and business repositories, through sp_audit_clear_context / sp_audit_set_context.
 *
 * The database only trusts this context for the claimshield_app account;
 * PHP is responsible for supplying a user id that comes from a validated session.
 */
final class MySqlAuditContext implements AuditContextInterface
{
    private ?RequestContext $request = null;
    private ?int $boundUserId = null;

    public function __construct(
        private readonly PDO $businessPdo
    ) {
    }

    public function beginRequest(RequestContext $request): void
    {
        try {
            $this->businessPdo->exec('CALL sp_audit_clear_context()');
        } catch (PDOException $exception) {
            throw new AuditContextException('Audit context could not be initialized.', 0, $exception);
        }

        $this->request = $request;
        $this->boundUserId = null;
    }

    public function bindAuthenticatedUser(array $currentUser): void
    {
        if ($this->request === null) {
            throw new AuditContextException('beginRequest() must be called before binding a user.');
        }

        $userId = $currentUser['id'] ?? null;

        if (!is_int($userId) || $userId <= 0) {
            throw new AuditContextException('Only a validated session user can be bound to the audit context.');
        }

        try {
            $statement = $this->businessPdo->prepare('CALL sp_audit_set_context(?, ?, ?)');
            $statement->bindValue(1, $userId, PDO::PARAM_INT);
            $statement->bindValue(2, $this->request->requestId(), PDO::PARAM_STR);
            $statement->bindValue(3, $this->request->sourceIp(), $this->request->sourceIp() === null ? PDO::PARAM_NULL : PDO::PARAM_STR);
            $statement->execute();
            $statement->closeCursor();
        } catch (PDOException $exception) {
            $this->boundUserId = null;
            throw new AuditContextException('Audit context could not be bound.', 0, $exception);
        }

        $this->boundUserId = $userId;
    }

    public function requireAttribution(): int
    {
        if ($this->request === null || $this->boundUserId === null) {
            throw new AuditContextException('No authenticated audit context: critical write refused.');
        }

        try {
            $value = $this->businessPdo->query('SELECT @cs_audit_user_id')->fetchColumn();
        } catch (PDOException $exception) {
            throw new AuditContextException('Audit context could not be verified.', 0, $exception);
        }

        if ($value === null || $value === false || (int) $value !== $this->boundUserId) {
            throw new AuditContextException('Audit context does not match the bound user: critical write refused.');
        }

        return $this->boundUserId;
    }

    public function clear(): void
    {
        $this->boundUserId = null;

        try {
            $this->businessPdo->exec('CALL sp_audit_clear_context()');
        } catch (PDOException) {
            // Cleanup must never throw; the next beginRequest() clears again.
        }
    }

    public function boundUserId(): ?int
    {
        return $this->boundUserId;
    }
}
