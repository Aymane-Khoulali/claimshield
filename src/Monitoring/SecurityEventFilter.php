<?php

declare(strict_types=1);

namespace ClaimShield\Monitoring;

use DateTimeImmutable;
use DateTimeZone;
use InvalidArgumentException;

/**
 * Validated query filters for GET /admin/security-events.
 * Every value is checked against an allow-list or a strict format before reaching SQL.
 */
final class SecurityEventFilter
{
    public const SEVERITIES = ['INFO', 'WARNING', 'HIGH', 'CRITICAL'];
    public const CATEGORIES = ['AUTHENTICATION', 'AUTHORIZATION', 'DATA_ACCESS', 'ACCOUNT_ADMIN', 'DATA_INTEGRITY'];
    /** Must match chk_sec_event_type (APPLICATION and DATABASE events can both be filtered). */
    public const EVENT_TYPES = [
        'LOGIN_SUCCESS', 'LOGIN_FAILURE', 'LOGIN_BLOCKED', 'LOGOUT', 'ACCOUNT_LOCKED',
        'UNAUTHENTICATED_ACCESS', 'ACCESS_DENIED', 'INVALID_WORKFLOW_ACTION', 'CSRF_VALIDATION_FAILED',
        'SENSITIVE_RECORD_VIEWED', 'DOCUMENT_DOWNLOADED', 'SECURITY_DASHBOARD_VIEWED',
        'USER_CREATED', 'ROLE_ASSIGNED', 'ROLE_REVOKED', 'ACCOUNT_STATUS_CHANGED', 'PASSWORD_CHANGED',
        'AUTHORIZATION_CATALOGUE_CHANGED', 'DATA_CHANGE_WITHOUT_APP_CONTEXT', 'ASSESSMENT_MODIFIED', 'RECORD_HARD_DELETED',
    ];
    public const DEFAULT_DAYS = 7;
    public const MAX_DAYS = 90;
    public const DEFAULT_LIMIT = 25;
    public const MAX_LIMIT = 100;
    public const MAX_PAGE = 1000;

    private function __construct(
        public readonly DateTimeImmutable $from,
        public readonly DateTimeImmutable $to,
        public readonly ?string $severity,
        public readonly ?string $category,
        public readonly ?string $eventType,
        public readonly int $page,
        public readonly int $limit
    ) {
    }

    /**
     * @param array<string, mixed> $query usually $_GET
     * @throws InvalidArgumentException on any invalid parameter (controller returns 400)
     */
    public static function fromQuery(array $query, ?DateTimeImmutable $now = null): self
    {
        $utc = new DateTimeZone('UTC');
        $now ??= new DateTimeImmutable('now', $utc);

        $to = self::date($query['to'] ?? null, $utc, true) ?? $now;
        $from = self::date($query['from'] ?? null, $utc, false) ?? $to->modify('-' . self::DEFAULT_DAYS . ' days');

        if ($from > $to) {
            throw new InvalidArgumentException('"from" must be before "to".');
        }
        if ($from < $to->modify('-' . self::MAX_DAYS . ' days')) {
            throw new InvalidArgumentException('The period is limited to ' . self::MAX_DAYS . ' days.');
        }

        return new self(
            $from,
            $to,
            self::choice($query['severity'] ?? null, self::SEVERITIES),
            self::choice($query['category'] ?? null, self::CATEGORIES),
            self::choice($query['event_type'] ?? null, self::EVENT_TYPES),
            self::integer($query['page'] ?? null, 1, 1, self::MAX_PAGE),
            self::integer($query['limit'] ?? null, self::DEFAULT_LIMIT, 1, self::MAX_LIMIT)
        );
    }

    public function offset(): int
    {
        return ($this->page - 1) * $this->limit;
    }

    /** @return array<string, string|int|null> public echo of the applied filter */
    public function toArray(): array
    {
        return [
            'from' => $this->from->format('Y-m-d\TH:i:s\Z'),
            'to' => $this->to->format('Y-m-d\TH:i:s\Z'),
            'severity' => $this->severity,
            'category' => $this->category,
            'event_type' => $this->eventType,
            'page' => $this->page,
            'limit' => $this->limit,
        ];
    }

    private static function date(mixed $value, DateTimeZone $utc, bool $endOfDay): ?DateTimeImmutable
    {
        if ($value === null || $value === '') {
            return null;
        }
        if (!is_string($value) || preg_match('/\A\d{4}-\d{2}-\d{2}\z/', $value) !== 1) {
            throw new InvalidArgumentException('Dates use the YYYY-MM-DD format.');
        }

        $date = DateTimeImmutable::createFromFormat('!Y-m-d', $value, $utc);

        if ($date === false || $date->format('Y-m-d') !== $value) {
            throw new InvalidArgumentException('Invalid date.');
        }

        return $endOfDay ? $date->setTime(23, 59, 59, 999999) : $date;
    }

    /** @param list<string> $allowed */
    private static function choice(mixed $value, array $allowed): ?string
    {
        if ($value === null || $value === '') {
            return null;
        }
        if (!is_string($value) || !in_array($value, $allowed, true)) {
            throw new InvalidArgumentException('Unsupported filter value.');
        }

        return $value;
    }

    private static function integer(mixed $value, int $default, int $min, int $max): int
    {
        if ($value === null || $value === '') {
            return $default;
        }
        if (!is_string($value) || preg_match('/\A\d{1,5}\z/', $value) !== 1) {
            throw new InvalidArgumentException('Paging values must be positive integers.');
        }

        $int = (int) $value;

        if ($int < $min || $int > $max) {
            throw new InvalidArgumentException('Paging value out of range.');
        }

        return $int;
    }
}
