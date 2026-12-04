<?php

declare(strict_types=1);

namespace ClaimShield\Tests\Unit;

use ClaimShield\Security\ClaimWorkflowPolicy;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class ClaimWorkflowPolicyTest extends TestCase
{
    private ClaimWorkflowPolicy $policy;

    protected function setUp(): void
    {
        $this->policy = new ClaimWorkflowPolicy();
    }

    public static function transitionCases(): array
    {
        return [
            'submitted to review' =>
                ['SUBMITTED', 'UNDER_REVIEW', true],

            'review to recommended' =>
                ['UNDER_REVIEW', 'RECOMMENDED', true],

            'recommended to approved' =>
                ['RECOMMENDED', 'APPROVED', true],

            'recommended to rejected' =>
                ['RECOMMENDED', 'REJECTED', true],

            'submitted cannot skip to recommended' =>
                ['SUBMITTED', 'RECOMMENDED', false],

            'submitted cannot skip to approved' =>
                ['SUBMITTED', 'APPROVED', false],

            'review cannot directly approve' =>
                ['UNDER_REVIEW', 'APPROVED', false],

            'review cannot directly reject' =>
                ['UNDER_REVIEW', 'REJECTED', false],

            'recommended cannot return to review' =>
                ['RECOMMENDED', 'UNDER_REVIEW', false],

            'approved cannot reopen' =>
                ['APPROVED', 'UNDER_REVIEW', false],

            'rejected cannot reopen' =>
                ['REJECTED', 'SUBMITTED', false],

            'approved cannot become rejected' =>
                ['APPROVED', 'REJECTED', false],

            'rejected cannot become approved' =>
                ['REJECTED', 'APPROVED', false],

            'same status submitted' =>
                ['SUBMITTED', 'SUBMITTED', false],

            'same status recommended' =>
                ['RECOMMENDED', 'RECOMMENDED', false],

            'unknown current status' =>
                ['UNKNOWN', 'APPROVED', false],

            'unknown destination status' =>
                ['SUBMITTED', 'UNKNOWN', false],

            'lowercase status denied' =>
                ['submitted', 'UNDER_REVIEW', false],
        ];
    }

    #[DataProvider('transitionCases')]
    public function testStatusTransition(
        string $current,
        string $next,
        bool $expected
    ): void {
        self::assertSame(
            $expected,
            $this->policy->canTransition($current, $next)
        );
    }

    public static function terminalCases(): array
    {
        return [
            'submitted is not terminal' => ['SUBMITTED', false],
            'review is not terminal' => ['UNDER_REVIEW', false],
            'recommended is not terminal' => ['RECOMMENDED', false],
            'approved is terminal' => ['APPROVED', true],
            'rejected is terminal' => ['REJECTED', true],
            'unknown is not terminal' => ['UNKNOWN', false],
        ];
    }

    #[DataProvider('terminalCases')]
    public function testTerminalStatus(
        string $status,
        bool $expected
    ): void {
        self::assertSame(
            $expected,
            $this->policy->isTerminal($status)
        );
    }

    public static function assessmentCases(): array
    {
        return [
            'submitted cannot append assessment' =>
                ['SUBMITTED', false],

            'review permits assessment' =>
                ['UNDER_REVIEW', true],

            'recommended permits corrected assessment' =>
                ['RECOMMENDED', true],

            'approved cannot append assessment' =>
                ['APPROVED', false],

            'rejected cannot append assessment' =>
                ['REJECTED', false],

            'unknown status denied' =>
                ['UNKNOWN', false],
        ];
    }

    #[DataProvider('assessmentCases')]
    public function testAssessmentEligibility(
        string $status,
        bool $expected
    ): void {
        self::assertSame(
            $expected,
            $this->policy->canAppendAssessment($status)
        );
    }
}
