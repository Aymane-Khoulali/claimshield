<?php

declare(strict_types=1);

namespace ClaimShield\Controllers;

use ClaimShield\Audit\AuditRequestScope;
use ClaimShield\Audit\SecurityEvent;
use ClaimShield\Repositories\MySqlAccountRepository;
use ClaimShield\Repositories\MySqlPolicyRepository;
use ClaimShield\Security\ClaimAccessDenied;
use ClaimShield\Security\CsrfToken;
use ClaimShield\Services\ClaimWorkflowService;
use ClaimShield\Services\ClaimDocumentService;
use ClaimShield\Views\Portal;
use DomainException;
use Throwable;

final class ClaimWorkflowController
{
    public function __construct(
        private readonly AuditRequestScope $scope,
        private readonly ClaimWorkflowService $service,
        private readonly MySqlAccountRepository $accounts,
        private readonly MySqlPolicyRepository $policies,
        private readonly ClaimDocumentService $documents
    ) {}

    private function actor(array $roles, ?int $id = null): ?array
    {
        $status = $this->scope->roleChecker('claim', $id)->check($roles);
        if ($status !== 200) {
            Portal::error($status, 'Access denied.');
            return null;
        }
        return $this->scope->authentication()->currentUser();
    }

    public function index(array $query): void
    {
        $actor = $this->actor(['CUSTOMER', 'ADJUSTER', 'MANAGER']);
        if ($actor === null) {
            return;
        }
        $offset = max(0, min(1000000, filter_var($query['offset'] ?? 0, FILTER_VALIDATE_INT) ?: 0));
        $claims = $this->service->list($actor, $offset);
        Portal::start($actor['role'] === 'CUSTOMER' ? 'My claims' : ($actor['role'] === 'ADJUSTER' ? 'Assigned claims' : 'Claims workspace'), $actor, '/claims', 'Review claim references, incident details and current status.');
        if ($actor['role'] === 'CUSTOMER') {
            echo '<div class="toolbar"><a class="button" href="/claims/new">+ Submit a claim</a><a class="button secondary" href="/policies">My policies</a></div>';
        }
        echo '<div class="table-card"><div class="panel-head"><h2>Claims</h2><span class="muted">' . count($claims) . ' on this page</span></div><div class="scroll"><table class="claims-table"><thead><tr><th>Reference</th><th>Incident</th><th>Amount</th><th>Status</th><th>Details</th></tr></thead><tbody>';
        foreach ($claims as $claim) {
            echo '<tr><td><a href="/claims/detail?id=' . (int) $claim['id'] . '">' . Portal::escape($claim['claim_number'])
                . '</a><span class="cell-sub">' . Portal::escape($claim['claim_type']) . '</span></td><td>' . Portal::escape($claim['incident_date']) . '</td><td>'
                . Portal::escape($claim['claimed_amount'] . ' ' . $claim['currency_code']) . '</td><td>'
                . Portal::badge($claim['status']) . '</td><td><a href="/claims/detail?id=' . (int) $claim['id'] . '">Open →</a></td></tr>';
        }
        echo '</tbody></table></div>';
        if (!$claims) {
            echo '<p class="empty">No claims found.</p>';
        }
        echo '</div>';
        Portal::pagination('/claims', $offset, count($claims), 25);
        Portal::end();
    }

    public function policies(array $query): void
    {
        $actor = $this->actor(['CUSTOMER']);
        if ($actor === null) {
            return;
        }
        $offset = max(0, min(1000000, filter_var($query['offset'] ?? 0, FILTER_VALIDATE_INT) ?: 0));
        $policies = $this->policies->listForCustomer($actor['id'], 25, $offset);
        Portal::start('My policies', $actor, '/policies', 'Review your insurance coverage and policy eligibility.');
        echo '<div class="toolbar"><a class="button" href="/claims/new">+ Submit claim</a></div><div class="table-card"><div class="scroll"><table><thead><tr><th>Policy ID</th><th>Reference</th><th>Status</th><th>Coverage</th><th>Valid until</th></tr></thead><tbody>';
        foreach ($policies as $policy) {
            echo '<tr>';
            foreach (['policy_id', 'policy_number', 'policy_status', 'coverage_limit', 'expiry_date'] as $field) {
                echo '<td>' . ($field === 'policy_status' ? Portal::badge($policy[$field]) : Portal::escape($policy[$field])) . '</td>';
            }
            echo '</tr>';
        }
        echo '</tbody></table></div>';
        if (!$policies) { echo '<p class="empty">No policies found.</p>'; }
        echo '</div>';
        Portal::pagination('/policies', $offset, count($policies), 25);
        Portal::end();
    }

    public function detail(array $query): void
    {
        $id = filter_var($query['id'] ?? null, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
        $actor = $this->actor(['CUSTOMER', 'ADJUSTER', 'MANAGER'], $id ?: null);
        if ($actor === null) {
            return;
        }
        if ($id === false) {
            Portal::error(400, 'Invalid claim reference.');
            return;
        }
        try {
            $data = $this->service->detail($actor, $id);
            $documents = $this->documents->listAuthorized($actor, $id);
        } catch (ClaimAccessDenied) {
            $this->denied($actor, $id);
            return;
        }
        $this->scope->events()->record(SecurityEvent::sensitiveRecordViewed($actor['id'], 'claim', $id), $this->scope->request());
        $claim = $data['claim'];
        Portal::start('Claim ' . $claim['claim_number'], $actor, '/claims', 'Claim details, workflow history and supporting evidence.');
        echo '<div class="toolbar"><a href="/claims">← All claims</a>' . Portal::badge($claim['status']) . '</div><section><h2>Claim overview</h2><dl class="detail-overview">';
        foreach (['status', 'incident_date', 'claim_type', 'claimed_amount', 'currency_code'] as $field) {
            echo '<div><dt>' . Portal::escape(ucwords(str_replace('_', ' ', $field))) . '</dt><dd>'
                . ($field === 'status' ? Portal::badge($claim[$field]) : Portal::escape($claim[$field])) . '</dd></div>';
        }
        echo '</dl><div class="detail-desc"><h3>Incident description</h3><p>' . Portal::escape($claim['description']) . '</p></div></section>';
        echo '<section><h2>Status history</h2><div class="scroll"><table><thead><tr><th>Status</th><th>Date (UTC)</th><th>Reason</th></tr></thead><tbody>';
        foreach ($data['history'] as $history) {
            echo '<tr><td>' . Portal::badge($history['new_status']) . '</td><td>' . Portal::escape($history['changed_at'])
                . '</td><td>' . Portal::escape($history['change_reason']) . '</td></tr>';
        }
        echo '</tbody></table></div></section>';
        if ($data['assessment'] !== null) {
            $assessment = $data['assessment'];
            echo '<section><h2>Latest assessment</h2><p>Version ' . (int) $assessment['assessment_version']
                . ' · ' . Portal::escape($assessment['recommended_decision']) . '</p><p>'
                . Portal::escape($assessment['findings']) . '</p><p>Recommended amount '
                . Portal::escape($assessment['recommended_amount']) . '</p></section>';
        }
        echo '<section><h2>Supporting documents</h2><div class="documents">';
        if (!$documents) { echo '<p class="muted">No supporting documents uploaded.</p>'; }
        foreach ($documents as $document) {
            echo '<div class="document"><a href="/claims/document?id=' . $id . '&amp;document_id=' . (int) $document['document_id'] . '">'
                . Portal::escape($document['original_filename']) . '</a><span class="muted">Download</span></div>';
        }
        echo '</div>';
        if ($actor['role'] === 'CUSTOMER' && !in_array($claim['status'], ['APPROVED', 'REJECTED'], true)) {
            echo '<form method="post" enctype="multipart/form-data" action="/claims/document">' . Portal::csrf()
                . '<input type="hidden" name="id" value="' . $id . '"><label>Upload evidence (PDF, JPEG, PNG, up to 5 MB)'
                . '<input type="file" name="document" accept=".pdf,.jpeg,.jpg,.png" required></label><button>Upload evidence</button></form>';
        }
        echo '</section>';
        $this->actions($actor, $claim, $data['assessment']);
        Portal::end();
    }

    private function actions(array $actor, array $claim, ?array $assessment): void
    {
        if (in_array($claim['status'], ['APPROVED', 'REJECTED'], true)) {
            return;
        }
        $form = '<form method="post" action="/claims/action">' . Portal::csrf()
            . '<input type="hidden" name="id" value="' . (int) $claim['id'] . '">'
            . '<input type="hidden" name="version" value="' . (int) $claim['row_version'] . '">';
        if ($actor['role'] === 'MANAGER') {
            echo '<section><h2>Assign or reassign</h2>' . $form . '<label>Adjuster ID <input name="adjuster_id" type="number" min="1" required list="adjusters"></label><datalist id="adjusters">';
            foreach ($this->accounts->listAccounts('ADJUSTER', 100) as $adjuster) {
                echo '<option value="' . (int) $adjuster['id'] . '">' . Portal::escape($adjuster['email']) . '</option>';
            }
            echo '</datalist><button name="action" value="assign">Assign claim</button></form></section>';
            if ($claim['status'] === 'RECOMMENDED' && $assessment !== null && $assessment['assignment_id'] === $claim['active_assignment_id']) {
                echo '<section><h2>Final decision</h2>' . $form
                    . '<label>Decision <select name="decision"><option>APPROVED</option><option>REJECTED</option></select></label>'
                    . '<button name="action" value="decide">Finalize decision</button></form></section>';
            }
        }
        if ($actor['role'] === 'ADJUSTER' && in_array($claim['status'], ['UNDER_REVIEW', 'RECOMMENDED'], true)) {
            echo '<section><h2>Record assessment</h2>' . $form
                . '<label>Findings<textarea name="findings" required maxlength="5000"></textarea></label>'
                . '<label>Recommendation<select name="recommendation"><option>APPROVE</option><option>REJECT</option></select></label>'
                . '<label>Recommended amount (leave blank for rejection)<input name="recommended_amount" type="number" min="0" step="0.01"></label>'
                . '<button name="action" value="assess">Save assessment</button></form></section>';
        }
    }

    public function mutate(array $input): void
    {
        $id = filter_var($input['id'] ?? null, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
        $version = filter_var($input['version'] ?? null, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
        $actor = $this->actor(['MANAGER', 'ADJUSTER'], $id ?: null);
        if ($actor === null) {
            return;
        }
        if (!CsrfToken::validate($input['csrf_token'] ?? null)) {
            $this->scope->events()->record(SecurityEvent::csrfFailure($actor['id']), $this->scope->request());
            Portal::error(403, 'Invalid CSRF token.');
            return;
        }
        if (!$id || !$version || !is_string($input['action'] ?? null)) {
            Portal::error(400, 'Invalid request.');
            return;
        }
        try {
            $this->service->mutate($actor, $id, $version, $input['action'], $input);
        } catch (ClaimAccessDenied) {
            $this->denied($actor, $id);
            return;
        } catch (DomainException) {
            $this->scope->events()->record(SecurityEvent::invalidWorkflowAction($actor['id'], $id, 'INVALID_WORKFLOW'), $this->scope->request());
            Portal::error(409, 'Invalid or outdated claim action. Review the current claim and try again.');
            return;
        } catch (Throwable $error) {
            error_log('Claim workflow error: ' . get_class($error));
            Portal::error(500, 'Unable to save claim action.');
            return;
        }
        CsrfToken::rotate();
        header('Location: /claims/detail?id=' . $id, true, 303);
    }

    private function denied(array $actor, int $id): void
    {
        $this->scope->events()->record(SecurityEvent::accessDenied($actor['id'], 'claim', $id, 'RESOURCE_NOT_PERMITTED'), $this->scope->request());
        Portal::error(403, 'Access denied.');
    }
}
