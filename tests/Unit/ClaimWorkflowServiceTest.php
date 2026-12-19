<?php

declare(strict_types=1);

namespace ClaimShield\Tests\Unit;

use ClaimShield\Audit\AuditContextInterface;
use ClaimShield\Repositories\AccountRepositoryInterface;
use ClaimShield\Repositories\ClaimRepositoryInterface;
use ClaimShield\Repositories\TransactionManagerInterface;
use ClaimShield\Security\ClaimAccessDenied;
use ClaimShield\Services\ClaimWorkflowService;
use DomainException;
use PHPUnit\Framework\TestCase;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;

#[AllowMockObjectsWithoutExpectations]
final class ClaimWorkflowServiceTest extends TestCase
{
    private ClaimRepositoryInterface $claims;
    private AccountRepositoryInterface $accounts;
    private TransactionManagerInterface $transactions;
    private AuditContextInterface $audit;
    private ClaimWorkflowService $service;

    protected function setUp(): void
    {
        $this->claims = $this->createMock(ClaimRepositoryInterface::class);
        $this->accounts = $this->createMock(AccountRepositoryInterface::class);
        $this->transactions = $this->createMock(TransactionManagerInterface::class);
        $this->audit = $this->createMock(AuditContextInterface::class);
        $this->service = new ClaimWorkflowService($this->claims, $this->accounts, $this->transactions, $this->audit);
    }

    private function claim(string $status = 'UNDER_REVIEW'): array
    {
        return ['id' => 301, 'customer_user_id' => 11, 'assigned_adjuster_id' => 21,
            'active_assignment_id' => 501, 'row_version' => 2, 'status' => $status, 'claimed_amount' => '1800.00'];
    }

    private function prepareMutation(array $actor, array $claim): void
    {
        $this->audit->expects(self::once())->method('requireAttribution')->willReturn($actor['id']);
        $this->accounts->method('lockAccount')->willReturnCallback(
            static fn (int $id): array => ['status' => 'active', 'role' => $id === $actor['id'] ? $actor['role'] : 'ADJUSTER']
        );
        $this->claims->expects(self::once())->method('findById')->with(301, true)->willReturn($claim);
        $this->transactions->expects(self::once())->method('begin');
    }

    public function testCustomerListsOnlyOwnClaims(): void
    {
        $this->claims->expects(self::once())->method('listClaims')->with(['customer_user_id' => 11], 25, 25)->willReturn([]);
        self::assertSame([], $this->service->list(['id' => 11, 'role' => 'CUSTOMER'], 25));
    }

    public function testAdjusterListsOnlyAssignedClaims(): void
    {
        $this->claims->expects(self::once())->method('listClaims')->with(['adjuster_user_id' => 21], 25, 0)->willReturn([]);
        self::assertSame([], $this->service->list(['id' => 21, 'role' => 'ADJUSTER'], 0));
    }

    public function testAdministratorCannotListClaims(): void
    {
        $this->claims->expects(self::never())->method('listClaims');
        $this->expectException(ClaimAccessDenied::class);
        $this->service->list(['id' => 41, 'role' => 'ADMIN'], 0);
    }

    public function testCrossCustomerDetailDoesNotReadHistory(): void
    {
        $this->claims->method('findById')->willReturn($this->claim());
        $this->claims->expects(self::never())->method('listStatusHistory');
        $this->transactions->expects(self::once())->method('rollback');
        $this->expectException(ClaimAccessDenied::class);
        $this->service->detail(['id' => 12, 'role' => 'CUSTOMER'], 301);
    }

    public function testReassignmentResetsRecommendationAndAppendsHistory(): void
    {
        $actor = ['id' => 31, 'role' => 'MANAGER'];
        $this->prepareMutation($actor, $this->claim('RECOMMENDED'));
        $this->claims->expects(self::once())->method('closeAssignment')->with(301, 501)->willReturn(true);
        $this->claims->expects(self::once())->method('createAssignment')->with([
            'claim_id' => 301, 'adjuster_user_id' => 22, 'assigned_by_user_id' => 31,
        ])->willReturn(502);
        $this->claims->expects(self::once())->method('updateStatus')->with(301, 'RECOMMENDED', 'UNDER_REVIEW', 2)->willReturn(true);
        $this->claims->expects(self::once())->method('appendStatusHistory')->willReturn(1);
        $this->transactions->expects(self::once())->method('commit');
        $this->service->mutate($actor, 301, 2, 'assign', ['adjuster_id' => '22']);
    }

    public function testAssessmentCorrectionCreatesNewVersion(): void
    {
        $actor = ['id' => 21, 'role' => 'ADJUSTER'];
        $this->prepareMutation($actor, $this->claim('RECOMMENDED'));
        $this->claims->method('findLatestAssessment')->willReturn(['assessment_version' => 3]);
        $this->claims->expects(self::once())->method('insertAssessment')->with([
            'claim_id' => 301, 'assignment_id' => 501, 'assessor_user_id' => 21,
            'assessment_version' => 4, 'findings' => 'Inspection', 'recommended_decision' => 'APPROVE',
            'recommended_amount' => '100.00',
        ])->willReturn(4);
        $this->claims->expects(self::once())->method('updateStatus')->with(301, 'RECOMMENDED', 'RECOMMENDED', 2)->willReturn(true);
        $this->claims->expects(self::once())->method('appendStatusHistory')->willReturn(1);
        $this->transactions->expects(self::once())->method('commit');
        $this->service->mutate($actor, 301, 2, 'assess', ['findings' => 'Inspection', 'recommendation' => 'APPROVE', 'recommended_amount' => '100.00']);
    }

    public function testManagerDecisionClosesAssignment(): void
    {
        $actor = ['id' => 31, 'role' => 'MANAGER'];
        $this->prepareMutation($actor, $this->claim('RECOMMENDED'));
        $this->claims->method('findLatestAssessment')->willReturn(['assignment_id' => 501]);
        $this->claims->expects(self::once())->method('closeAssignment')->with(301, 501)->willReturn(true);
        $this->claims->expects(self::once())->method('updateStatus')->with(301, 'RECOMMENDED', 'APPROVED', 2)->willReturn(true);
        $this->claims->expects(self::once())->method('appendStatusHistory')->willReturn(1);
        $this->transactions->expects(self::once())->method('commit');
        $this->service->mutate($actor, 301, 2, 'decide', ['decision' => 'APPROVED']);
    }

    public function testOutdatedAssessmentCannotFinalizeClaim(): void
    {
        $actor = ['id' => 31, 'role' => 'MANAGER'];
        $this->prepareMutation($actor, $this->claim('RECOMMENDED'));
        $this->claims->method('findLatestAssessment')->willReturn(['assignment_id' => 499]);
        $this->claims->expects(self::never())->method('updateStatus');
        $this->transactions->expects(self::once())->method('rollback');
        $this->expectException(DomainException::class);
        $this->service->mutate($actor, 301, 2, 'decide', ['decision' => 'APPROVED']);
    }

    public function testStaleVersionDoesNotMutate(): void
    {
        $actor = ['id' => 31, 'role' => 'MANAGER'];
        $this->prepareMutation($actor, $this->claim());
        $this->claims->expects(self::never())->method('createAssignment');
        $this->transactions->expects(self::once())->method('rollback');
        $this->expectException(DomainException::class);
        $this->service->mutate($actor, 301, 1, 'assign', ['adjuster_id' => '22']);
    }

    public function testAdjusterCannotDecideEvenOwnClaim(): void
    {
        $this->transactions->expects(self::never())->method('begin');
        $this->expectException(ClaimAccessDenied::class);
        $this->service->mutate(['id' => 21, 'role' => 'ADJUSTER'], 301, 2, 'decide', ['decision' => 'APPROVED']);
    }

    public function testTerminalClaimCannotBeReassigned(): void
    {
        $actor = ['id' => 31, 'role' => 'MANAGER'];
        $this->prepareMutation($actor, $this->claim('APPROVED'));
        $this->claims->expects(self::never())->method('createAssignment');
        $this->transactions->expects(self::once())->method('rollback');
        $this->expectException(DomainException::class);
        $this->service->mutate($actor, 301, 2, 'assign', ['adjuster_id' => '22']);
    }
}
