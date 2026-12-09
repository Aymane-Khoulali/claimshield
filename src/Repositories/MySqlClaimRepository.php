<?php

declare(strict_types=1);

namespace ClaimShield\Repositories;

use PDO;
use InvalidArgumentException;

final class MySqlClaimRepository extends MySqlRepositorySupport implements ClaimRepositoryInterface
{
    private const CLAIM_SELECT = 'SELECT c.claim_id AS id, c.claim_number, c.policy_id, c.customer_id,
        cu.user_id AS customer_user_id, s.status_code AS status, c.incident_date, c.submitted_at,
        c.claim_type, c.description, c.claimed_amount, c.currency_code, c.row_version,
        a.adjuster_user_id AS assigned_adjuster_id, a.assignment_id AS active_assignment_id,
        c.created_at, c.updated_at
        FROM claims c JOIN customers cu ON cu.customer_id = c.customer_id
        JOIN claim_statuses s ON s.status_id = c.status_id
        LEFT JOIN claim_assignments a ON a.active_claim_id = c.claim_id';
    private const ASSIGNMENT_SELECT = 'SELECT assignment_id, claim_id, adjuster_user_id, assigned_by_user_id,
        assigned_at, unassigned_at, assignment_note FROM claim_assignments';

    private function claim(array $row): array
    {
        return $this->normalize($row, ['id', 'policy_id', 'customer_id', 'customer_user_id', 'row_version',
            'assigned_adjuster_id', 'active_assignment_id'], ['claimed_amount']);
    }

    private function assignment(array $row): array
    {
        return $this->normalize($row, ['assignment_id', 'claim_id', 'adjuster_user_id', 'assigned_by_user_id']);
    }

    private function statusId(string $status): int
    {
        $id = $this->query('SELECT status_id FROM claim_statuses WHERE status_code = :code', ['code' => $status])->fetchColumn();
        if ($id === false) {
            throw new InvalidArgumentException('Unknown claim status code.');
        }
        return (int) $id;
    }

    public function create(array $claim): int
    {
        $this->requireTransaction();
        $this->query('INSERT INTO claims (claim_number, policy_id, customer_id, status_id, incident_date,
            submitted_at, claim_type, description, claimed_amount, currency_code, row_version, created_at, updated_at)
            VALUES (:claim_number, :policy_id, :customer_id, :status_id, :incident_date,
            UTC_TIMESTAMP(6), :claim_type, :description, :claimed_amount, :currency_code, 1, UTC_TIMESTAMP(6), UTC_TIMESTAMP(6))', [
            'claim_number' => $claim['claim_number'], 'policy_id' => $claim['policy_id'],
            'customer_id' => $claim['customer_id'], 'status_id' => $this->statusId('SUBMITTED'),
            'incident_date' => $claim['incident_date'], 'claim_type' => $claim['claim_type'],
            'description' => $claim['description'], 'claimed_amount' => $claim['claimed_amount'],
            'currency_code' => $claim['currency_code'],
        ]);
        return $this->insertedId();
    }

    public function findById(int $claimId, bool $forUpdate = false): ?array
    {
        if ($forUpdate) {
            $this->requireTransaction();
            // Lock the current claim and joined ownership/assignment data; all workflow
            // writers must take this lock before editing assignment or assessment rows.
        }
        $row = $this->query(self::CLAIM_SELECT . ' WHERE c.claim_id = :id' . ($forUpdate ? ' FOR UPDATE' : ''),
            ['id' => $claimId])->fetch(PDO::FETCH_ASSOC);
        return $row === false ? null : $this->claim($row);
    }

    public function listClaims(array $filters = [], int $limit = 50, int $offset = 0): array
    {
        $columns = ['customer_user_id' => 'cu.user_id', 'adjuster_user_id' => 'a.adjuster_user_id', 'status' => 's.status_code'];
        $where = [];
        $params = [];
        foreach ($filters as $key => $value) {
            if (!isset($columns[$key]) || ($key === 'status' ? !is_string($value) : !is_int($value))) {
                throw new InvalidArgumentException('Unsupported claim filter or filter type.');
            }
            $where[] = $columns[$key] . ' = :' . $key;
            $params[$key] = $value;
        }
        $sql = self::CLAIM_SELECT . ($where === [] ? '' : ' WHERE ' . implode(' AND ', $where))
            . ' ORDER BY c.submitted_at DESC, c.claim_id DESC LIMIT :limit OFFSET :offset';
        return array_map($this->claim(...), $this->query($sql, $params + $this->page($limit, $offset))->fetchAll(PDO::FETCH_ASSOC));
    }

    public function updateStatus(int $claimId, string $expectedStatus, string $newStatus, int $expectedRowVersion): bool
    {
        $this->requireTransaction();
        return $this->query('UPDATE claims SET status_id = :new_status, row_version = row_version + 1,
            updated_at = UTC_TIMESTAMP(6) WHERE claim_id = :id AND status_id = :old_status AND row_version = :version', [
            'new_status' => $this->statusId($newStatus), 'id' => $claimId,
            'old_status' => $this->statusId($expectedStatus), 'version' => $expectedRowVersion,
        ])->rowCount() === 1;
    }

    public function appendStatusHistory(int $claimId, ?string $oldStatus, string $newStatus, ?int $changedByUserId, ?string $reason = null): int
    {
        $this->requireTransaction();
        $this->query('INSERT INTO claim_status_history (claim_id, old_status_id, new_status_id, changed_by_user_id, changed_at, change_reason)
            VALUES (:id, :old_status, :new_status, :actor, UTC_TIMESTAMP(6), :reason)', [
            'id' => $claimId, 'old_status' => $oldStatus === null ? null : $this->statusId($oldStatus),
            'new_status' => $this->statusId($newStatus), 'actor' => $changedByUserId, 'reason' => $reason,
        ]);
        return $this->insertedId();
    }

    public function listStatusHistory(int $claimId, int $limit = 50, int $offset = 0): array
    {
        $rows = $this->query('SELECT h.status_history_id, h.claim_id, os.status_code AS old_status,
            ns.status_code AS new_status, h.changed_by_user_id, h.changed_at, h.change_reason
            FROM claim_status_history h LEFT JOIN claim_statuses os ON os.status_id = h.old_status_id
            JOIN claim_statuses ns ON ns.status_id = h.new_status_id WHERE h.claim_id = :id
            ORDER BY h.changed_at, h.status_history_id LIMIT :limit OFFSET :offset',
            ['id' => $claimId] + $this->page($limit, $offset))->fetchAll(PDO::FETCH_ASSOC);
        return array_map(fn(array $row): array => $this->normalize($row, ['status_history_id', 'claim_id', 'changed_by_user_id']), $rows);
    }

    public function createAssignment(array $assignment): int
    {
        $this->requireTransaction();
        $this->query('INSERT INTO claim_assignments (claim_id, adjuster_user_id, assigned_by_user_id, assigned_at, assignment_note)
            VALUES (:claim, :adjuster, :manager, UTC_TIMESTAMP(6), :note)', [
            'claim' => $assignment['claim_id'], 'adjuster' => $assignment['adjuster_user_id'],
            'manager' => $assignment['assigned_by_user_id'], 'note' => $assignment['assignment_note'] ?? null,
        ]);
        return $this->insertedId();
    }

    public function closeAssignment(int $claimId, int $assignmentId): bool
    {
        $this->requireTransaction();
        return $this->query('UPDATE claim_assignments SET unassigned_at = UTC_TIMESTAMP(6)
            WHERE claim_id = :claim AND assignment_id = :assignment AND unassigned_at IS NULL',
            ['claim' => $claimId, 'assignment' => $assignmentId])->rowCount() === 1;
    }

    public function findActiveAssignment(int $claimId): ?array
    {
        $row = $this->query(self::ASSIGNMENT_SELECT . ' WHERE active_claim_id = :id' . ($this->pdo->inTransaction() ? ' FOR UPDATE' : ''), ['id' => $claimId])->fetch(PDO::FETCH_ASSOC);
        return $row === false ? null : $this->assignment($row);
    }

    public function listAssignments(int $claimId, int $limit = 50, int $offset = 0): array
    {
        $rows = $this->query(self::ASSIGNMENT_SELECT . ' WHERE claim_id = :id ORDER BY assigned_at DESC, assignment_id DESC LIMIT :limit OFFSET :offset',
            ['id' => $claimId] + $this->page($limit, $offset))->fetchAll(PDO::FETCH_ASSOC);
        return array_map($this->assignment(...), $rows);
    }

    public function insertAssessment(array $assessment): int
    {
        $this->requireTransaction();
        $this->query('INSERT INTO claim_assessments (claim_id, assignment_id, assessor_user_id, assessment_version,
            findings, recommended_decision, recommended_amount, created_at)
            VALUES (:claim, :assignment, :assessor, :version, :findings, :decision, :amount, UTC_TIMESTAMP(6))', [
            'claim' => $assessment['claim_id'], 'assignment' => $assessment['assignment_id'],
            'assessor' => $assessment['assessor_user_id'], 'version' => $assessment['assessment_version'],
            'findings' => $assessment['findings'], 'decision' => $assessment['recommended_decision'],
            'amount' => $assessment['recommended_amount'],
        ]);
        return $this->insertedId();
    }

    public function findLatestAssessment(int $claimId): ?array
    {
        // When the caller holds the claim lock, read the latest committed assessment
        // rather than an older repeatable-read snapshot.
        $row = $this->query('SELECT assessment_id, claim_id, assignment_id, assessor_user_id, assessment_version,
            findings, recommended_decision, recommended_amount, created_at FROM claim_assessments
            WHERE claim_id = :id ORDER BY assessment_version DESC LIMIT 1' . ($this->pdo->inTransaction() ? ' FOR UPDATE' : ''),
            ['id' => $claimId])->fetch(PDO::FETCH_ASSOC);
        return $row === false ? null : $this->normalize($row, ['assessment_id', 'claim_id', 'assignment_id', 'assessor_user_id', 'assessment_version'], ['recommended_amount']);
    }
}
