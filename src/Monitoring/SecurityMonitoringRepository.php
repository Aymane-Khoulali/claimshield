<?php

declare(strict_types=1);

namespace ClaimShield\Monitoring;

use PDO;

/**
 * Read-only queries on v_security_dashboard, through the claimshield_monitor connection.
 * The view exposes metadata only (no identifier hash, user agent or details).
 */
final class SecurityMonitoringRepository
{
    private const COLUMNS = 'event_id, occurred_at, source, event_type, category, severity, outcome,
        user_id, user_role_code, target_user_id, resource_type, resource_id,
        reason_code, http_status, request_method, request_path, source_ip, request_id';

    public function __construct(
        private readonly PDO $monitorPdo
    ) {
    }

    /** @return list<array<string, mixed>> */
    public function listEvents(SecurityEventFilter $filter): array
    {
        [$where, $params] = $this->where($filter);

        $statement = $this->monitorPdo->prepare(
            'SELECT ' . self::COLUMNS . ' FROM v_security_dashboard ' . $where .
            ' ORDER BY occurred_at DESC, event_id DESC LIMIT :limit OFFSET :offset'
        );
        $this->bind($statement, $params);
        $statement->bindValue(':limit', $filter->limit, PDO::PARAM_INT);
        $statement->bindValue(':offset', $filter->offset(), PDO::PARAM_INT);
        $statement->execute();

        return array_map(self::normalize(...), $statement->fetchAll(PDO::FETCH_ASSOC));
    }

    public function countEvents(SecurityEventFilter $filter): int
    {
        [$where, $params] = $this->where($filter);

        $statement = $this->monitorPdo->prepare('SELECT COUNT(*) FROM v_security_dashboard ' . $where);
        $this->bind($statement, $params);
        $statement->execute();

        return (int) $statement->fetchColumn();
    }

    /** @return array<string, int> counts per severity for the period (other filters ignored) */
    public function severitySummary(SecurityEventFilter $filter): array
    {
        $statement = $this->monitorPdo->prepare(
            'SELECT severity, COUNT(*) AS total FROM v_security_dashboard
              WHERE occurred_at BETWEEN :from AND :to GROUP BY severity'
        );
        $statement->bindValue(':from', $filter->from->format('Y-m-d H:i:s.u'));
        $statement->bindValue(':to', $filter->to->format('Y-m-d H:i:s.u'));
        $statement->execute();

        $summary = array_fill_keys(SecurityEventFilter::SEVERITIES, 0);

        foreach ($statement->fetchAll(PDO::FETCH_ASSOC) as $row) {
            $summary[(string) $row['severity']] = (int) $row['total'];
        }

        return $summary;
    }

    /** @return array{0: string, 1: array<string, string>} */
    private function where(SecurityEventFilter $filter): array
    {
        $conditions = ['occurred_at BETWEEN :from AND :to'];
        $params = [
            ':from' => $filter->from->format('Y-m-d H:i:s.u'),
            ':to' => $filter->to->format('Y-m-d H:i:s.u'),
        ];

        // Column names are fixed here; only values come from the validated filter.
        foreach (['severity' => $filter->severity, 'category' => $filter->category, 'event_type' => $filter->eventType] as $column => $value) {
            if ($value !== null) {
                $conditions[] = "{$column} = :{$column}";
                $params[":{$column}"] = $value;
            }
        }

        return ['WHERE ' . implode(' AND ', $conditions), $params];
    }

    /** @param array<string, string> $params */
    private function bind(\PDOStatement $statement, array $params): void
    {
        foreach ($params as $name => $value) {
            $statement->bindValue($name, $value, PDO::PARAM_STR);
        }
    }

    /** @param array<string, mixed> $row */
    private static function normalize(array $row): array
    {
        foreach (['event_id', 'user_id', 'target_user_id', 'resource_id', 'http_status'] as $column) {
            $row[$column] = $row[$column] === null ? null : (int) $row[$column];
        }

        return $row;
    }
}
