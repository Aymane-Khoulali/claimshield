<?php

declare(strict_types=1);

namespace ClaimShield\Services;

use ClaimShield\Audit\AuditContextInterface;
use ClaimShield\Repositories\ClaimRepositoryInterface;
use ClaimShield\Repositories\AccountRepositoryInterface;
use ClaimShield\Repositories\TransactionManagerInterface;
use ClaimShield\Security\ClaimAccessDenied;
use ClaimShield\Security\ClaimAuthorizationPolicy;
use ClaimShield\Security\ClaimWorkflowPolicy;
use DomainException;
use Throwable;

final class ClaimWorkflowService
{
    public function __construct(
        private readonly ClaimRepositoryInterface $claims,
        private readonly AccountRepositoryInterface $accounts,
        private readonly TransactionManagerInterface $transactions,
        private readonly AuditContextInterface $audit,
        private readonly ClaimAuthorizationPolicy $authorization = new ClaimAuthorizationPolicy(),
        private readonly ClaimWorkflowPolicy $workflow = new ClaimWorkflowPolicy()
    ) {}

    public function list(array $actor, int $offset): array
    {
        $filters = match ($actor['role']) {
            'CUSTOMER' => ['customer_user_id' => $actor['id']],
            'ADJUSTER' => ['adjuster_user_id' => $actor['id']],
            'MANAGER' => [],
            default => throw new ClaimAccessDenied(),
        };
        return $this->claims->listClaims($filters, 25, $offset);
    }

    public function detail(array $actor, int $id): array
    {
        $this->transactions->begin();
        try {
            $claim = $this->claims->findById($id, true);
            $this->authorizeView($actor, $claim);
            $result = [
                'claim' => $claim,
                'history' => $this->claims->listStatusHistory($id, 100),
                'assessment' => $actor['role'] === 'CUSTOMER' ? null : $this->claims->findLatestAssessment($id),
            ];
            $this->transactions->commit();
            return $result;
        } catch (Throwable $error) {
            $this->transactions->rollback();
            throw $error;
        }
    }

    public function mutate(array $actor, int $id, int $version, string $action, array $input): void
    {
        if (($action === 'assess' && $actor['role'] !== 'ADJUSTER')
            || (in_array($action, ['assign', 'decide'], true) && $actor['role'] !== 'MANAGER')) {
            throw new ClaimAccessDenied();
        }
        $this->transactions->begin();
        try {
            if ($this->audit->requireAttribution() !== $actor['id']) {
                throw new \RuntimeException('Audit identity mismatch.');
            }
            $account = $this->accounts->lockAccount($actor['id']);
            if ($account === null || $account['status'] !== 'active' || $account['role'] !== $actor['role']) {
                throw new ClaimAccessDenied();
            }
            $claim = $this->claims->findById($id, true);
            $this->authorizeView($actor, $claim);
            if ($claim['row_version'] !== $version || $this->workflow->isTerminal($claim['status'])) {
                throw new DomainException('Claim changed or finalized.');
            }
            [$next, $reason] = match ($action) {
                'assign' => $this->assign($actor, $claim, $input),
                'assess' => $this->assess($actor, $claim, $input),
                'decide' => $this->decide($actor, $claim, $input),
                default => throw new DomainException('Unknown action.'),
            };
            if (!$this->claims->updateStatus($id, $claim['status'], $next, $version)) {
                throw new DomainException('Claim changed.');
            }
            $this->claims->appendStatusHistory($id, $claim['status'], $next, $actor['id'], $reason);
            $this->transactions->commit();
        } catch (Throwable $error) {
            $this->transactions->rollback();
            throw $error;
        }
    }

    private function authorizeView(array $actor, ?array $claim): void
    {
        if ($claim === null || !$this->authorization->canViewClaim(
            $actor['id'], $actor['role'], $claim['customer_user_id'], $claim['assigned_adjuster_id']
        )) {
            throw new ClaimAccessDenied();
        }
    }

    private function assign(array $actor, array $claim, array $input): array
    {
        if (!$this->authorization->canAssignAdjuster($actor['id'], $actor['role'])) {
            throw new ClaimAccessDenied();
        }
        $id = filter_var($input['adjuster_id'] ?? null, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
        $adjuster = $id === false ? null : $this->accounts->lockAccount($id);
        if ($adjuster === null || $adjuster['status'] !== 'active' || $adjuster['role'] !== 'ADJUSTER'
            || $claim['assigned_adjuster_id'] === $id) {
            throw new DomainException('Select another active adjuster.');
        }
        if ($claim['active_assignment_id'] !== null
            && !$this->claims->closeAssignment($claim['id'], $claim['active_assignment_id'])) {
            throw new DomainException('Assignment changed.');
        }
        $this->claims->createAssignment([
            'claim_id' => $claim['id'],
            'adjuster_user_id' => $id,
            'assigned_by_user_id' => $actor['id'],
        ]);
        return ['UNDER_REVIEW', 'Manager assigned claim for review.'];
    }

    private function assess(array $actor, array $claim, array $input): array
    {
        if (!$this->authorization->canAssessClaim($actor['id'], $actor['role'], $claim['assigned_adjuster_id'])) {
            throw new ClaimAccessDenied();
        }
        $findings = $input['findings'] ?? null;
        $decision = $input['recommendation'] ?? null;
        $amount = $input['recommended_amount'] ?? '';
        if (!$this->workflow->canAppendAssessment($claim['status'])
            || !is_string($findings) || trim($findings) === '' || mb_strlen($findings) > 5000
            || !in_array($decision, ['APPROVE', 'REJECT'], true)
            || !is_string($amount)
            || ($decision === 'APPROVE' && (!preg_match('/^(?:0|[1-9][0-9]{0,10})(?:\.[0-9]{1,2})?$/D', $amount)
                || (float) $amount > (float) $claim['claimed_amount']))
            || ($decision === 'REJECT' && $amount !== '')) {
            throw new DomainException('Invalid assessment.');
        }
        $previous = $this->claims->findLatestAssessment($claim['id']);
        $this->claims->insertAssessment([
            'claim_id' => $claim['id'],
            'assignment_id' => $claim['active_assignment_id'],
            'assessor_user_id' => $actor['id'],
            'assessment_version' => ($previous['assessment_version'] ?? 0) + 1,
            'findings' => trim($findings),
            'recommended_decision' => $decision,
            'recommended_amount' => $decision === 'APPROVE' ? $amount : null,
        ]);
        return ['RECOMMENDED', 'Adjuster recorded assessment.'];
    }

    private function decide(array $actor, array $claim, array $input): array
    {
        if (!$this->authorization->canDecideClaim($actor['id'], $actor['role'])) {
            throw new ClaimAccessDenied();
        }
        $decision = $input['decision'] ?? null;
        $assessment = $this->claims->findLatestAssessment($claim['id']);
        if (!is_string($decision) || !$this->workflow->canTransition($claim['status'], $decision)
            || $assessment === null || $assessment['assignment_id'] !== $claim['active_assignment_id']) {
            throw new DomainException('Current assessment required.');
        }
        if (!$this->claims->closeAssignment($claim['id'], $claim['active_assignment_id'])) {
            throw new DomainException('Assignment changed.');
        }
        return [$decision, 'Manager finalized claim decision.'];
    }
}
