<?php

declare(strict_types=1);

namespace ClaimShield\Security;

final class ClaimWorkflowPolicy
{
    private const TRANSITIONS = [
        'SUBMITTED' => ['UNDER_REVIEW'],
        'UNDER_REVIEW' => ['RECOMMENDED'],
        'RECOMMENDED' => ['APPROVED', 'REJECTED'],
        'APPROVED' => [],
        'REJECTED' => [],
    ];

    public function canTransition(
        string $currentStatus,
        string $nextStatus
    ): bool {
        if (!isset(self::TRANSITIONS[$currentStatus])) {
            return false;
        }

        return in_array(
            $nextStatus,
            self::TRANSITIONS[$currentStatus],
            true
        );
    }

    public function isTerminal(string $status): bool
    {
        return $status === 'APPROVED'
            || $status === 'REJECTED';
    }

    public function canAppendAssessment(string $status): bool
    {
        return $status === 'UNDER_REVIEW'
            || $status === 'RECOMMENDED';
    }
}
