<?php

declare(strict_types=1);

namespace ClaimShield\Repositories;

/**
 * Persistence only. The caller owns business validation, authorization, audit context
 * and transaction boundaries. All writes require an active transaction. Monetary
 * values are decimal strings; dates are YYYY-MM-DD; timestamps are UTC SQL strings.
 *
 * @phpstan-type ClaimRow array{id:int,claim_number:string,policy_id:int,customer_id:int,customer_user_id:?int,status:string,incident_date:string,submitted_at:string,claim_type:string,description:string,claimed_amount:string,currency_code:string,row_version:int,assigned_adjuster_id:?int,active_assignment_id:?int,created_at:string,updated_at:string}
 * @phpstan-type AssignmentRow array{assignment_id:int,claim_id:int,adjuster_user_id:int,assigned_by_user_id:int,assigned_at:string,unassigned_at:?string,assignment_note:?string}
 * @phpstan-type AssessmentRow array{assessment_id:int,claim_id:int,assignment_id:int,assessor_user_id:int,assessment_version:int,findings:string,recommended_decision:string,recommended_amount:?string,created_at:string}
 * @phpstan-type HistoryRow array{status_history_id:int,claim_id:int,old_status:?string,new_status:string,changed_by_user_id:?int,changed_at:string,change_reason:?string}
 */
interface ClaimRepositoryInterface
{
    /**
     * Insert a SUBMITTED claim with row_version=1; caller appends initial history
     * before committing. Returns the generated claim ID.
     * @param array{claim_number:string,policy_id:int,customer_id:int,incident_date:string,claim_type:string,description:string,claimed_amount:string,currency_code:string} $claim
     */
    public function create(array $claim): int;

    /** @return ClaimRow|null Lock the claim row if requested, within a transaction. */
    public function findById(int $claimId, bool $forUpdate = false): ?array;

    /**
     * Filters are combined with AND. No filters means all claims; caller must authorize.
     * customer_user_id is the portal user ID; adjuster_user_id matches active assignments only.
     * Order: submitted_at DESC, claim ID DESC. Limit 1..100, offset >= 0.
     * @param array{customer_user_id?:int,adjuster_user_id?:int,status?:string} $filters
     * @return list<ClaimRow>
     */
    public function listClaims(array $filters = [], int $limit = 50, int $offset = 0): array;

    /** Compare-and-swap on status and row_version; false means no matching row. */
    public function updateStatus(int $claimId, string $expectedStatus, string $newStatus, int $expectedRowVersion): bool;

    /** Insert only; null oldStatus for initial submission. Returns history ID. */
    public function appendStatusHistory(int $claimId, ?string $oldStatus, string $newStatus, ?int $changedByUserId, ?string $reason = null): int;

    /** @return list<HistoryRow> Ordered by changed_at, then status_history_id ascending. */
    public function listStatusHistory(int $claimId, int $limit = 50, int $offset = 0): array;

    /**
     * @param array{claim_id:int,adjuster_user_id:int,assigned_by_user_id:int,assignment_note?:?string} $assignment
     * @return int Generated assignment ID.
     */
    public function createAssignment(array $assignment): int;

    /** Close only the specified active assignment. False if missing/already closed. */
    public function closeAssignment(int $claimId, int $assignmentId): bool;

    /** @return AssignmentRow|null */
    public function findActiveAssignment(int $claimId): ?array;

    /** @return list<AssignmentRow> Newest first. */
    public function listAssignments(int $claimId, int $limit = 50, int $offset = 0): array;

    /**
     * Caller must lock the claim and determine the next assessment version in the transaction.
     * @param array{claim_id:int,assignment_id:int,assessor_user_id:int,assessment_version:int,findings:string,recommended_decision:string,recommended_amount:?string} $assessment
     * @return int Generated assessment ID.
     */
    public function insertAssessment(array $assessment): int;

    /** @return AssessmentRow|null Highest assessment_version across all assignments. */
    public function findLatestAssessment(int $claimId): ?array;
}
