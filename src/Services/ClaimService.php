<?php

declare(strict_types=1);

namespace ClaimShield\Services;

use ClaimShield\Audit\AuditContextInterface;
use ClaimShield\Repositories\ClaimRepositoryInterface;
use ClaimShield\Repositories\PolicyRepositoryInterface;
use ClaimShield\Repositories\TransactionManagerInterface;
use DomainException;
use RuntimeException;
use Throwable;

final class ClaimService
{
    public function __construct(
        private readonly ClaimSubmissionPreparer $preparer,
        private readonly ClaimRepositoryInterface $claims,
        private readonly PolicyRepositoryInterface $policies,
        private readonly TransactionManagerInterface $transactions,
        private readonly AuditContextInterface $audit
    ) {
    }

    /**
     * @param array{id:int,role:string}|null $actor
     * @param array<string,mixed> $input
     * @return int Newly created claim ID
     */
    public function submit(?array $actor, array $input): int
    {
        // Validates identity, input and client-controlled field allowlist.
        $submission = $this->preparer->prepare($actor, $input);

        if ($actor === null) {
            throw new RuntimeException('Authentication required.');
        }

        $actorId = $actor['id'];

        $this->transactions->begin();

        try {
            // Critical write guard: the authenticated actor must be
            // bound to the same audited database connection.
            $attributedUserId = $this->audit->requireAttribution();

            if ($attributedUserId !== $actorId) {
                throw new RuntimeException('Audit identity mismatch.');
            }

            // Scoped lookup: never trust customer_id from the request.
            $policy = $this->policies->findByIdForCustomer(
                $submission['policy_id'],
                $actorId,
                true
            );

            if (
                $policy === null
                || $policy['customer_user_id'] !== $actorId
                || $policy['policy_id'] !== $submission['policy_id']
            ) {
                throw new \ClaimShield\Security\PolicyAccessDenied('Policy unavailable.');
            }

            if ($policy['policy_status'] !== 'active') {
                throw new DomainException('Policy is not active.');
            }

            $incidentDate = $submission['incident_date'];

            if (
                $incidentDate < $policy['effective_date']
                || $incidentDate > $policy['expiry_date']
            ) {
                throw new DomainException(
                    'Incident date is outside policy coverage.'
                );
            }

            // Generate identifiers server-side, never from client input.
            $claimNumber = 'CLM-' . strtoupper(
                bin2hex(random_bytes(16))
            );

            $claimId = $this->claims->create([
                'claim_number' => $claimNumber,
                'policy_id' => $policy['policy_id'],
                'customer_id' => $policy['customer_id'],
                'incident_date' => $incidentDate,
                'claim_type' => $submission['claim_type'],
                'description' => $submission['description'],
                'claimed_amount' => $submission['claimed_amount'],
                'currency_code' => $policy['currency_code'],
            ]);

            if ($claimId <= 0) {
                throw new RuntimeException('Claim creation failed.');
            }

            // Initial history must be inserted in the same transaction.
            $historyId = $this->claims->appendStatusHistory(
                $claimId,
                null,
                'SUBMITTED',
                $actorId,
                'Customer submitted insurance claim.'
            );

            if ($historyId <= 0) {
                throw new RuntimeException('Claim history creation failed.');
            }

            $this->transactions->commit();

            return $claimId;
        } catch (Throwable $exception) {
            $this->transactions->rollback();
            throw $exception;
        }
    }
}
