<?php

declare(strict_types=1);

namespace ClaimShield\Services;

use ClaimShield\Validation\ClaimInputValidator;
use InvalidArgumentException;
use RuntimeException;

final class ClaimSubmissionPreparer
{
    public function __construct(
        private readonly ClaimInputValidator $validator
    ) {
    }

    /**
     * Validate and normalize an untrusted customer submission.
     *
     * This does NOT authorize the selected policy, create a claim,
     * or perform any database writes.
     *
     * @param array{id: int, role: string}|null $actor
     * @param array<string, mixed> $input
     * @return array{
     *     policy_id: int,
     *     incident_date: string,
     *     claim_type: string,
     *     description: string,
     *     claimed_amount: string
     * }
     */
    public function prepare(?array $actor, array $input): array
    {
        if (
            $actor === null
            || !isset($actor['id'], $actor['role'])
            || !is_int($actor['id'])
            || $actor['id'] <= 0
            || $actor['role'] !== 'CUSTOMER'
        ) {
            throw new RuntimeException(
                'Only authenticated customers may submit claims.'
            );
        }

        $errors = $this->validator->validateSubmission($input);

        if ($errors !== []) {
            throw new InvalidArgumentException(
                'Invalid claim submission: '
                . implode(', ', array_keys($errors))
            );
        }

        // Explicit allowlist: never forward client-controlled customer_id,
        // status_id, claim_number, row_version, or actor attribution.
        return [
            'policy_id' => (int) $input['policy_id'],
            'incident_date' => $input['incident_date'],
            'claim_type' => trim($input['claim_type']),
            'description' => trim($input['description']),
            'claimed_amount' => $input['claimed_amount'],
        ];
    }
}
