<?php

declare(strict_types=1);

namespace ClaimShield\Validation;

use DateTimeImmutable;

final class ClaimInputValidator
{
    /**
     * @param array<string, mixed> $input
     * @return array<string, string> Field names mapped to error messages
     */
    public function validateSubmission(array $input): array
    {
        $errors = [];

        $policyId = $input['policy_id'] ?? null;

        if (!$this->isValidPolicyId($policyId)) {
            $errors['policy_id'] = 'A valid policy is required.';
        }

        $incidentDate = $input['incident_date'] ?? null;

        if (
            !is_string($incidentDate)
            || preg_match(
                '/^\d{4}-\d{2}-\d{2}$/D',
                $incidentDate
            ) !== 1
        ) {
            $errors['incident_date'] =
                'A valid incident date is required.';
        } else {
            $date = DateTimeImmutable::createFromFormat(
                '!Y-m-d',
                $incidentDate
            );

            if (
                $date === false
                || $date->format('Y-m-d') !== $incidentDate
                || $date > new DateTimeImmutable('today')
            ) {
                $errors['incident_date'] =
                    'Invalid incident date.';
            }
        }

        $claimType = $input['claim_type'] ?? null;

        if (
            !is_string($claimType)
            || trim($claimType) === ''
            || mb_strlen(trim($claimType)) > 60
        ) {
            $errors['claim_type'] =
                'Claim type must contain 1–60 characters.';
        }

        $description = $input['description'] ?? null;

        if (
            !is_string($description)
            || trim($description) === ''
            || mb_strlen(trim($description)) > 5000
        ) {
            $errors['description'] =
                'Description must contain 1–5000 characters.';
        }

        $amount = $input['claimed_amount'] ?? null;

        if (
            !is_string($amount)
            || preg_match(
                '/^(?:0|[1-9][0-9]{0,10})(?:\.[0-9]{1,2})?$/D',
                $amount
            ) !== 1
        ) {
            $errors['claimed_amount'] =
                'Amount must be nonnegative with at most two decimals.';
        }

        return $errors;
    }

    private function isValidPolicyId(mixed $value): bool
    {
        if (is_int($value)) {
            return $value > 0;
        }

        if (
            !is_string($value)
            || preg_match('/^[1-9][0-9]*$/D', $value) !== 1
        ) {
            return false;
        }

        return filter_var(
            $value,
            FILTER_VALIDATE_INT,
            [
                'options' => [
                    'min_range' => 1,
                    'max_range' => PHP_INT_MAX,
                ],
            ]
        ) !== false;
    }
}
