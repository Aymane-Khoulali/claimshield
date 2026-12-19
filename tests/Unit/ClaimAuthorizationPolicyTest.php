<?php

declare(strict_types=1);

namespace ClaimShield\Tests\Unit;

use ClaimShield\Security\ClaimAuthorizationPolicy;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class ClaimAuthorizationPolicyTest extends TestCase
{
    private ClaimAuthorizationPolicy $policy;

    protected function setUp(): void
    {
        $this->policy = new ClaimAuthorizationPolicy();
    }

    public static function viewCases(): array
    {
        return [
            'customer owns claim' => [11, 'CUSTOMER', 11, null, true],
            'customer does not own claim' => [11, 'CUSTOMER', 12, null, false],
            'customer ownership missing' => [11, 'CUSTOMER', null, null, false],
            'adjuster assigned' => [21, 'ADJUSTER', 11, 21, true],
            'adjuster not assigned' => [21, 'ADJUSTER', 11, 22, false],
            'adjuster assignment missing' => [21, 'ADJUSTER', 11, null, false],
            'manager can view' => [31, 'MANAGER', 11, null, true],
            'admin cannot view' => [41, 'ADMIN', 11, 41, false],
            'unknown role denied' => [11, 'UNKNOWN', 11, 11, false],
            'invalid actor denied' => [0, 'MANAGER', 11, 21, false],
            'negative actor denied' => [-1, 'MANAGER', 11, 21, false],
        ];
    }

    #[DataProvider('viewCases')]
    public function testViewAuthorization(
        int $actor,
        string $role,
        ?int $owner,
        ?int $adjuster,
        bool $expected
    ): void {
        self::assertSame(
            $expected,
            $this->policy->canViewClaim(
                $actor,
                $role,
                $owner,
                $adjuster
            )
        );
    }

    public static function submissionCases(): array
    {
        return [
            'customer owns policy' => [11, 'CUSTOMER', 11, true],
            'customer does not own policy' => [11, 'CUSTOMER', 12, false],
            'missing policy owner' => [11, 'CUSTOMER', null, false],
            'adjuster denied' => [21, 'ADJUSTER', 21, false],
            'manager denied' => [31, 'MANAGER', 31, false],
            'admin denied' => [41, 'ADMIN', 41, false],
            'invalid user denied' => [0, 'CUSTOMER', 0, false],
            'unknown role denied' => [11, 'UNKNOWN', 11, false],
        ];
    }

    #[DataProvider('submissionCases')]
    public function testSubmissionAuthorization(
        int $actor,
        string $role,
        ?int $policyOwner,
        bool $expected
    ): void {
        self::assertSame(
            $expected,
            $this->policy->canSubmitClaim(
                $actor,
                $role,
                $policyOwner
            )
        );
    }

    public static function assessmentCases(): array
    {
        return [
            'assigned adjuster' => [21, 'ADJUSTER', 21, true],
            'different adjuster' => [21, 'ADJUSTER', 22, false],
            'unassigned adjuster' => [21, 'ADJUSTER', null, false],
            'customer denied' => [11, 'CUSTOMER', 11, false],
            'manager denied' => [31, 'MANAGER', 31, false],
            'admin denied' => [41, 'ADMIN', 41, false],
            'invalid actor denied' => [0, 'ADJUSTER', 0, false],
            'unknown role denied' => [21, 'UNKNOWN', 21, false],
        ];
    }

    #[DataProvider('assessmentCases')]
    public function testAssessmentAuthorization(
        int $actor,
        string $role,
        ?int $activeAdjuster,
        bool $expected
    ): void {
        self::assertSame(
            $expected,
            $this->policy->canAssessClaim(
                $actor,
                $role,
                $activeAdjuster
            )
        );
    }

    public function testOnlyManagerCanAssignOrDecide(): void
    {
        foreach (['CUSTOMER', 'ADJUSTER', 'ADMIN', 'UNKNOWN'] as $role) {
            self::assertFalse($this->policy->canAssignAdjuster(31, $role));
            self::assertFalse($this->policy->canDecideClaim(31, $role));
        }

        self::assertTrue(
            $this->policy->canAssignAdjuster(31, 'MANAGER')
        );
        self::assertTrue(
            $this->policy->canDecideClaim(31, 'MANAGER')
        );

        self::assertFalse(
            $this->policy->canAssignAdjuster(0, 'MANAGER')
        );
        self::assertFalse(
            $this->policy->canDecideClaim(0, 'MANAGER')
        );
    }
}
