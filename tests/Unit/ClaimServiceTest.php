<?php

declare(strict_types=1);

namespace ClaimShield\Tests\Unit;

use ClaimShield\Audit\AuditContextInterface;
use ClaimShield\Repositories\ClaimRepositoryInterface;
use ClaimShield\Repositories\PolicyRepositoryInterface;
use ClaimShield\Repositories\TransactionManagerInterface;
use ClaimShield\Services\ClaimService;
use ClaimShield\Services\ClaimSubmissionPreparer;
use ClaimShield\Validation\ClaimInputValidator;
use DomainException;
use PHPUnit\Framework\TestCase;
use RuntimeException;

final class ClaimServiceTest extends TestCase
{
    private ClaimRepositoryInterface $claims;
    private PolicyRepositoryInterface $policies;
    private TransactionManagerInterface $transactions;
    private AuditContextInterface $audit;
    private ClaimService $service;

    protected function setUp(): void
    {
        $this->claims = $this->createMock(
            ClaimRepositoryInterface::class
        );

        $this->policies = $this->createMock(
            PolicyRepositoryInterface::class
        );

        $this->transactions = $this->createMock(
            TransactionManagerInterface::class
        );

        $this->audit = $this->createMock(
            AuditContextInterface::class
        );

        $this->service = new ClaimService(
            new ClaimSubmissionPreparer(new ClaimInputValidator()),
            $this->claims,
            $this->policies,
            $this->transactions,
            $this->audit
        );
    }

    private static function input(): array
    {
        return [
            'policy_id' => '201',
            'incident_date' => '2026-01-15',
            'claim_type' => 'Water damage',
            'description' => 'Fictional household leak.',
            'claimed_amount' => '1800.00',
        ];
    }

    private static function policy(): array
    {
        return [
            'policy_id' => 201,
            'customer_id' => 101,
            'customer_user_id' => 11,
            'policy_status' => 'active',
            'effective_date' => '2025-01-01',
            'expiry_date' => '2026-12-31',
            'currency_code' => 'USD',
        ];
    }

    public function testSuccessfulSubmissionCommitsClaimAndHistory(): void
    {
        $this->transactions->expects(self::once())
            ->method('begin');

        $this->transactions->expects(self::once())
            ->method('commit');

        $this->transactions->expects(self::never())
            ->method('rollback');

        $this->audit->expects(self::once())
            ->method('requireAttribution')
            ->willReturn(11);

        $this->policies->expects(self::once())
            ->method('findByIdForCustomer')
            ->with(201, 11, true)
            ->willReturn(self::policy());

        $this->claims->expects(self::once())
            ->method('create')
            ->with(self::callback(
                static fn (array $claim): bool =>
                    $claim['policy_id'] === 201
                    && $claim['customer_id'] === 101
                    && $claim['currency_code'] === 'USD'
                    && $claim['claimed_amount'] === '1800.00'
                    && str_starts_with($claim['claim_number'], 'CLM-')
                    && !array_key_exists('status_id', $claim)
            ))
            ->willReturn(306);

        $this->claims->expects(self::once())
            ->method('appendStatusHistory')
            ->with(
                306,
                null,
                'SUBMITTED',
                11,
                'Customer submitted insurance claim.'
            )
            ->willReturn(7017);

        self::assertSame(
            306,
            $this->service->submit(
                ['id' => 11, 'role' => 'CUSTOMER'],
                self::input()
            )
        );
    }

    public function testOtherCustomersPolicyIsRejectedAndRolledBack(): void
    {
        $this->transactions->expects(self::once())
            ->method('begin');

        $this->transactions->expects(self::once())
            ->method('rollback');

        $this->transactions->expects(self::never())
            ->method('commit');

        $this->audit->expects(self::once())
            ->method('requireAttribution')
            ->willReturn(11);

        $this->policies->expects(self::once())
            ->method('findByIdForCustomer')
            ->willReturn(null);

        $this->claims->expects(self::never())
            ->method('create');

        $this->expectException(DomainException::class);

        $this->service->submit(
            ['id' => 11, 'role' => 'CUSTOMER'],
            self::input()
        );
    }

    public function testAuditIdentityMismatchPreventsWrites(): void
    {
        $this->transactions->expects(self::once())
            ->method('begin');

        $this->transactions->expects(self::once())
            ->method('rollback');

        $this->transactions->expects(self::never())
            ->method('commit');

        $this->audit->expects(self::once())
            ->method('requireAttribution')
            ->willReturn(41);

        $this->policies->expects(self::never())
            ->method('findByIdForCustomer');

        $this->claims->expects(self::never())
            ->method('create');

        $this->expectException(RuntimeException::class);

        $this->service->submit(
            ['id' => 11, 'role' => 'CUSTOMER'],
            self::input()
        );
    }

    public function testInactivePolicyCannotBeUsed(): void
    {
        $this->transactions->expects(self::once())
            ->method('rollback');

        $this->audit->expects(self::once())
            ->method('requireAttribution')
            ->willReturn(11);

        $policy = self::policy();
        $policy['policy_status'] = 'expired';

        $this->policies->expects(self::once())
            ->method('findByIdForCustomer')
            ->willReturn($policy);

        $this->claims->expects(self::never())
            ->method('create');

        $this->expectException(DomainException::class);

        $this->service->submit(
            ['id' => 11, 'role' => 'CUSTOMER'],
            self::input()
        );
    }

    public function testInvalidSubmissionDoesNotStartTransaction(): void
    {
        $this->transactions->expects(self::never())
            ->method('begin');

        $this->audit->expects(self::never())
            ->method('requireAttribution');

        $this->policies->expects(self::never())
            ->method('findByIdForCustomer');

        $this->claims->expects(self::never())
            ->method('create');

        $input = self::input();
        $input['policy_id'] = '0';

        $this->expectException(\InvalidArgumentException::class);

        $this->service->submit(
            ['id' => 11, 'role' => 'CUSTOMER'],
            $input
        );
    }
}
