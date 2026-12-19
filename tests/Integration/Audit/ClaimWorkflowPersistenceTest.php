<?php

declare(strict_types=1);

namespace ClaimShield\Tests\Integration\Audit;

use ClaimShield\Audit\MySqlAuditContext;
use ClaimShield\Audit\RequestContext;
use ClaimShield\Repositories\MySqlAccountRepository;
use ClaimShield\Repositories\MySqlClaimRepository;
use ClaimShield\Repositories\MySqlPolicyRepository;
use ClaimShield\Repositories\MySqlTransactionManager;
use ClaimShield\Security\ClaimAccessDenied;
use ClaimShield\Services\ClaimService;
use ClaimShield\Services\ClaimSubmissionPreparer;
use ClaimShield\Services\ClaimWorkflowService;
use ClaimShield\Validation\ClaimInputValidator;

final class ClaimWorkflowPersistenceTest extends AuditIntegrationTestCase
{
    public function testCompleteWorkflowAndAuditAttribution(): void
    {
        $audit = new MySqlAuditContext($this->app);
        $claims = new MySqlClaimRepository($this->app);
        $transactions = new MySqlTransactionManager($this->app);
        $workflow = new ClaimWorkflowService($claims, new MySqlAccountRepository($this->app), $transactions, $audit);
        $submission = new ClaimService(
            new ClaimSubmissionPreparer(new ClaimInputValidator()), $claims,
            new MySqlPolicyRepository($this->app), $transactions, $audit
        );
        $customer = ['id' => 11, 'role' => 'CUSTOMER'];
        $manager = ['id' => 31, 'role' => 'MANAGER'];
        $adjuster = ['id' => 21, 'role' => 'ADJUSTER'];
        $replacement = ['id' => 22, 'role' => 'ADJUSTER'];
        try {
            $audit->beginRequest(RequestContext::forCli());
            $audit->bindAuthenticatedUser($customer);
            $id = $submission->submit($customer, [
                'policy_id' => '201', 'incident_date' => '2026-11-02',
                'claim_type' => 'Workflow test', 'description' => 'Synthetic integration claim.',
                'claimed_amount' => '125.50',
            ]);
            self::assertSame('SUBMITTED', $claims->findById($id)['status']);
            self::assertSame(11, (int) $this->latestAudit('claims', $id)['actor_user_id']);

            $audit->beginRequest(RequestContext::forCli());
            $audit->bindAuthenticatedUser($manager);
            $workflow->mutate($manager, $id, 1, 'assign', ['adjuster_id' => '21']);
            self::assertSame('UNDER_REVIEW', $claims->findById($id)['status']);
            self::assertSame(21, $claims->findById($id)['assigned_adjuster_id']);
            $assignment = $claims->findActiveAssignment($id);
            try {
                $workflow->mutate($manager, $id, 2, 'assign', ['adjuster_id' => '41']);
                self::fail('Non-adjuster assignment was accepted.');
            } catch (\DomainException) {
                self::assertFalse($this->app->inTransaction());
            }
            self::assertSame($assignment, $claims->findActiveAssignment($id));
            self::assertSame(2, $claims->findById($id)['row_version']);
            self::assertCount(2, $claims->listStatusHistory($id, 100));

            $audit->beginRequest(RequestContext::forCli());
            $audit->bindAuthenticatedUser($adjuster);
            $workflow->mutate($adjuster, $id, 2, 'assess', [
                'findings' => 'Initial fictional assessment.', 'recommendation' => 'APPROVE', 'recommended_amount' => '100.00',
            ]);
            self::assertSame('RECOMMENDED', $claims->findById($id)['status']);

            $audit->beginRequest(RequestContext::forCli());
            $audit->bindAuthenticatedUser($manager);
            $workflow->mutate($manager, $id, 3, 'assign', ['adjuster_id' => '22']);
            self::assertSame('UNDER_REVIEW', $claims->findById($id)['status']);
            try {
                $workflow->detail($adjuster, $id);
                self::fail('Previous adjuster retained access.');
            } catch (ClaimAccessDenied) {
                self::assertFalse($this->app->inTransaction());
            }

            $audit->beginRequest(RequestContext::forCli());
            $audit->bindAuthenticatedUser($replacement);
            $workflow->mutate($replacement, $id, 4, 'assess', [
                'findings' => 'Replacement assessment.', 'recommendation' => 'APPROVE', 'recommended_amount' => '90.00',
            ]);
            self::assertSame(2, $claims->findLatestAssessment($id)['assessment_version']);

            $audit->beginRequest(RequestContext::forCli());
            $audit->bindAuthenticatedUser($manager);
            $workflow->mutate($manager, $id, 5, 'decide', ['decision' => 'APPROVED']);
            self::assertSame('APPROVED', $claims->findById($id)['status']);
            self::assertNull($claims->findActiveAssignment($id));
            $lastAudit = $this->latestAudit('claims', $id);
            self::assertSame(31, (int) $lastAudit['actor_user_id']);

            $audit->beginRequest(RequestContext::forCli());
            $audit->bindAuthenticatedUser($customer);
            $customerView = $workflow->detail($customer, $id);
            self::assertSame('APPROVED', $customerView['claim']['status']);
            self::assertNull($customerView['assessment']);
            self::assertCount(6, $customerView['history']);
        } finally {
            $transactions->rollback();
            $audit->clear();
        }
    }
}
