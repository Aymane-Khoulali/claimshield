<?php

declare(strict_types=1);

namespace ClaimShield\Audit;

use InvalidArgumentException;

/**
 * Immutable application security event.
 *
 * Values are validated against the database allow-lists so a typo fails in PHP,
 * not inside MySQL. The raw login identifier is only handed to the stored procedure,
 * which stores a SHA-256 hash of it; it is never written to PHP logs.
 */
final class SecurityEvent
{
    /** Must match chk_sec_resource_type in database/audit/audit_schema.sql. */
    public const RESOURCE_TYPES = [
        'claim', 'policy', 'customer', 'document', 'assessment', 'assignment',
        'user', 'role', 'role_permission', 'security_dashboard', 'page',
    ];

    /** Keys refused in details (same intent as the database redaction rule). */
    private const SECRET_KEY_PATTERN = '/pass|pwd|secret|token|csrf|cookie|session|authorization|hash|iban|card|email|identifier/i';
    private const REASON_PATTERN = '/\A[A-Z][A-Z0-9_]{1,49}\z/';
    private const DETAIL_KEY_PATTERN = '/\A[a-z][a-z0-9_]{0,39}\z/';
    private const MAX_DETAILS = 10;

    /** @param array<string, string|int|float|bool|null> $details */
    private function __construct(
        private readonly SecurityEventType $type,
        private readonly ?int $userId,
        private readonly ?string $attemptedIdentifier,
        private readonly ?string $resourceType,
        private readonly ?int $resourceId,
        private readonly ?string $reasonCode,
        private readonly ?int $httpStatus,
        private readonly array $details = []
    ) {
        if ($userId !== null && $userId <= 0) {
            throw new InvalidArgumentException('User id must be positive.');
        }
        if ($resourceType !== null && !in_array($resourceType, self::RESOURCE_TYPES, true)) {
            throw new InvalidArgumentException('Unknown resource type.');
        }
        if ($resourceId !== null && $resourceId <= 0) {
            throw new InvalidArgumentException('Resource id must be positive.');
        }
        if ($reasonCode !== null && preg_match(self::REASON_PATTERN, $reasonCode) !== 1) {
            throw new InvalidArgumentException('Reason codes are UPPER_SNAKE_CASE.');
        }
    }

    public static function loginSuccess(int $userId, string $identifier): self
    {
        return new self(SecurityEventType::LOGIN_SUCCESS, $userId, $identifier, null, null, null, 303);
    }

    /** V1: every failure uses the generic AUTH_FAILED reason (no account enumeration). */
    public static function loginFailure(?string $identifier): self
    {
        return new self(SecurityEventType::LOGIN_FAILURE, null, $identifier, null, null, 'AUTH_FAILED', 200);
    }

    public static function loginBlocked(string $identifier): self
    {
        return new self(SecurityEventType::LOGIN_BLOCKED, null, $identifier, null, null, 'RATE_LIMITED', 429);
    }

    public static function logout(int $userId): self
    {
        return new self(SecurityEventType::LOGOUT, $userId, null, null, null, null, 303);
    }

    public static function unauthenticatedAccess(?string $resourceType = 'page', ?int $resourceId = null): self
    {
        return new self(SecurityEventType::UNAUTHENTICATED_ACCESS, null, null, $resourceType, $resourceId, 'NOT_AUTHENTICATED', 401);
    }

    public static function accessDenied(int $userId, ?string $resourceType, ?int $resourceId, string $reasonCode): self
    {
        return new self(SecurityEventType::ACCESS_DENIED, $userId, null, $resourceType, $resourceId, $reasonCode, 403);
    }

    public static function invalidWorkflowAction(int $userId, int $claimId, string $reasonCode): self
    {
        return new self(SecurityEventType::INVALID_WORKFLOW_ACTION, $userId, null, 'claim', $claimId, $reasonCode, 409);
    }

    public static function csrfFailure(?int $userId): self
    {
        return new self(SecurityEventType::CSRF_VALIDATION_FAILED, $userId, null, null, null, 'CSRF_TOKEN_INVALID', 403);
    }

    public static function sensitiveRecordViewed(int $userId, string $resourceType, int $resourceId): self
    {
        return new self(SecurityEventType::SENSITIVE_RECORD_VIEWED, $userId, null, $resourceType, $resourceId, null, 200);
    }

    public static function documentDownloaded(int $userId, int $documentId): self
    {
        return new self(SecurityEventType::DOCUMENT_DOWNLOADED, $userId, null, 'document', $documentId, null, 200);
    }

    public static function dashboardViewed(int $adminUserId): self
    {
        return new self(SecurityEventType::SECURITY_DASHBOARD_VIEWED, $adminUserId, null, 'security_dashboard', null, null, 200);
    }

    /**
     * Adds small, non-sensitive context. Keys are snake_case, values scalar,
     * and anything that looks like a secret or personal identifier is refused.
     *
     * @param array<string, string|int|float|bool|null> $details
     */
    public function withDetails(array $details): self
    {
        if (count($details) > self::MAX_DETAILS) {
            throw new InvalidArgumentException('Too many detail entries.');
        }

        foreach ($details as $key => $value) {
            if (!is_string($key) || preg_match(self::DETAIL_KEY_PATTERN, $key) !== 1) {
                throw new InvalidArgumentException('Detail keys must be snake_case strings.');
            }
            if (preg_match(self::SECRET_KEY_PATTERN, $key) === 1) {
                throw new InvalidArgumentException('Sensitive detail keys are not allowed.');
            }
            if (!is_scalar($value) && $value !== null) {
                throw new InvalidArgumentException('Detail values must be scalar.');
            }
            if (is_string($value) && mb_strlen($value) > 100) {
                throw new InvalidArgumentException('Detail values are limited to 100 characters.');
            }
        }

        return new self(
            $this->type, $this->userId, $this->attemptedIdentifier, $this->resourceType,
            $this->resourceId, $this->reasonCode, $this->httpStatus, $details
        );
    }

    public function type(): SecurityEventType
    {
        return $this->type;
    }

    public function userId(): ?int
    {
        return $this->userId;
    }

    /** Raw identifier: pass it ONLY to sp_record_security_event, never log it. */
    public function attemptedIdentifier(): ?string
    {
        return $this->attemptedIdentifier;
    }

    public function resourceType(): ?string
    {
        return $this->resourceType;
    }

    public function resourceId(): ?int
    {
        return $this->resourceId;
    }

    public function reasonCode(): ?string
    {
        return $this->reasonCode;
    }

    public function httpStatus(): ?int
    {
        return $this->httpStatus;
    }

    /** @return array<string, string|int|float|bool|null> */
    public function details(): array
    {
        return $this->details;
    }
}
