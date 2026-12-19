<?php

declare(strict_types=1);

namespace ClaimShield\Tests\Unit;

use ClaimShield\Audit\AuditContextInterface;
use ClaimShield\Repositories\AccountRepositoryInterface;
use ClaimShield\Repositories\TransactionManagerInterface;
use ClaimShield\Security\ClaimAccessDenied;
use ClaimShield\Services\AccountManagementService;
use DomainException;
use PHPUnit\Framework\TestCase;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;

#[AllowMockObjectsWithoutExpectations]
final class AccountManagementServiceTest extends TestCase
{
    private AccountRepositoryInterface $accounts;
    private TransactionManagerInterface $transactions;
    private AuditContextInterface $audit;
    private AccountManagementService $service;

    protected function setUp(): void
    {
        $this->accounts = $this->createMock(AccountRepositoryInterface::class);
        $this->transactions = $this->createMock(TransactionManagerInterface::class);
        $this->audit = $this->createMock(AuditContextInterface::class);
        $this->service = new AccountManagementService($this->accounts, $this->transactions, $this->audit);
    }

    public function testStaffCreationHashesPasswordAndAssignsRole(): void
    {
        $this->audit->method('requireAttribution')->willReturn(41);
        $this->accounts->method('lockAccount')->willReturn(['status' => 'active', 'role' => 'ADMIN']);
        $this->accounts->expects(self::once())->method('createAccount')->with(
            'new@example.invalid', self::callback(static fn ($hash) => password_verify('Synthetic-Password-1', $hash)), 'active'
        )->willReturn(71);
        $this->accounts->expects(self::once())->method('changeRole')->with(71, 'ADJUSTER', 41);
        $this->transactions->expects(self::once())->method('commit');
        self::assertSame(71, $this->service->create(['id' => 41, 'role' => 'ADMIN'], [
            'email' => 'new@example.invalid', 'password' => 'Synthetic-Password-1', 'role' => 'ADJUSTER',
        ]));
    }

    public function testManagerCannotModifyAccounts(): void
    {
        $this->transactions->expects(self::never())->method('begin');
        $this->expectException(ClaimAccessDenied::class);
        $this->service->update(['id' => 31, 'role' => 'MANAGER'], 21, ['role' => 'ADMIN', 'status' => 'active']);
    }

    public function testAdministratorCannotModifyTheirOwnRole(): void
    {
        $this->transactions->expects(self::never())->method('begin');
        $this->expectException(ClaimAccessDenied::class);
        $this->service->update(['id' => 41, 'role' => 'ADMIN'], 41, ['role' => 'CUSTOMER', 'status' => 'disabled']);
    }

    public function testRoleAndStatusChangeAreAtomic(): void
    {
        $this->audit->method('requireAttribution')->willReturn(41);
        $this->accounts->method('lockAccount')->willReturnMap([
            [41, ['status' => 'active', 'role' => 'ADMIN']],
            [21, ['status' => 'active', 'role' => 'ADJUSTER']],
        ]);
        $this->accounts->expects(self::once())->method('hasOpenAssignments')->with(21)->willReturn(false);
        $this->accounts->expects(self::once())->method('changeRole')->with(21, 'MANAGER', 41);
        $this->accounts->expects(self::once())->method('changeStatus')->with(21, 'disabled');
        $this->transactions->expects(self::once())->method('commit');
        $this->service->update(['id' => 41, 'role' => 'ADMIN'], 21, ['role' => 'MANAGER', 'status' => 'disabled']);
    }

    public function testAdjusterWithOpenClaimsCannotBeDisabled(): void
    {
        $this->audit->method('requireAttribution')->willReturn(41);
        $this->accounts->method('lockAccount')->willReturnMap([
            [41, ['status' => 'active', 'role' => 'ADMIN']],
            [21, ['status' => 'active', 'role' => 'ADJUSTER']],
        ]);
        $this->accounts->expects(self::once())->method('hasOpenAssignments')->with(21)->willReturn(true);
        $this->accounts->expects(self::never())->method('changeStatus');
        $this->transactions->expects(self::once())->method('rollback');
        $this->expectException(DomainException::class);
        $this->service->update(['id' => 41, 'role' => 'ADMIN'], 21, ['role' => 'ADJUSTER', 'status' => 'disabled']);
    }
}
