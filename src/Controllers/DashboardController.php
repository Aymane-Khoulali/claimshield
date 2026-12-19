<?php

declare(strict_types=1);

namespace ClaimShield\Controllers;

use ClaimShield\Middleware\RoleCheckerInterface;
use ClaimShield\Services\AuthenticationService;
use ClaimShield\Views\Portal;

final class DashboardController
{
    public function __construct(
        private readonly AuthenticationService $auth,
        private readonly RoleCheckerInterface $roles,
        private readonly ?\Closure $claimList = null
    ) {
    }

    public function show(): void
    {
        $status = $this->roles->check([
            'CUSTOMER',
            'ADJUSTER',
            'MANAGER',
            'ADMIN',
        ]);

        if ($status !== 200) {
            http_response_code($status);
            header('Content-Type: text/plain; charset=UTF-8');

            echo $status === 401
                ? '401 Unauthorized'
                : '403 Forbidden';

            return;
        }

        $user = $this->auth->currentUser();

        if ($user === null) {
            http_response_code(401);
            header('Content-Type: text/plain; charset=UTF-8');
            echo '401 Unauthorized';
            return;
        }

        $role = $user['role'];
        [$heading, $description, $primary, $primaryLabel, $links] = match ($role) {
            'CUSTOMER' => ['Your insurance workspace', 'View your policies, submit an insurance claim and track its progress.', '/claims/new', 'Submit claim', [
                ['/policies', 'My policies', 'Review coverage and policy eligibility.'], ['/claims', 'My claims', 'Follow submitted claims and decisions.'], ['/claims/new', 'New claim', 'Record an incident under an eligible policy.']]],
            'ADJUSTER' => ['Your assessment workspace', 'Review assigned claims, inspect supporting evidence and record recommendations.', '/claims', 'View assigned claims', [
                ['/claims', 'Assigned claims', 'Open your assigned cases and record assessments.']]],
            'MANAGER' => ['Claims operations', 'Review the claims portfolio, assign adjusters and make final decisions.', '/claims', 'Open claims workspace', [
                ['/claims', 'Claims workspace', 'Review the portfolio, assignments and decisions.']]],
            'ADMIN' => ['Security administration', 'Manage user access and investigate security events. Claims remain outside the administrator role.', '/admin/security-monitor', 'Open security monitor', [
                ['/admin/users', 'User administration', 'Create staff accounts and manage roles and status.'], ['/admin/security-monitor', 'Security events', 'Review recorded events, severity and outcomes.']]],
        };
        header('Cache-Control: no-store');
        Portal::start('ClaimShield Dashboard', $user, '/dashboard', 'Overview of your authorized workspace.');
        echo '<section class="dashboard-hero"><div><div class="eyebrow">' . Portal::escape($role) . ' WORKSPACE</div><h2>'
            . Portal::escape($heading) . '</h2><p>' . Portal::escape($description) . '</p></div><a class="button light" href="' . $primary . '">' . $primaryLabel . ' →</a></section>';
        if (count($links) > 1 || $this->claimList === null) {
            echo '<div class="tile-grid">';
            foreach ($links as [$url, $label, $detail]) {
                echo '<a class="tile" href="' . $url . '"><h3>' . $label . '</h3><p>' . $detail . '</p><span class="tile-action">Open →</span></a>';
            }
            echo '</div>';
        }
        if ($role !== 'ADMIN' && $this->claimList !== null) {
            $claims = ($this->claimList)($user);
            $counts = ['SUBMITTED' => 0, 'UNDER_REVIEW' => 0, 'RECOMMENDED' => 0, 'APPROVED' => 0, 'REJECTED' => 0];
            foreach ($claims as $claim) {
                if (isset($counts[$claim['status']])) {
                    $counts[$claim['status']]++;
                }
            }
            echo '<div class="panel-head"><h2>Claim status breakdown</h2><span class="muted">Latest ' . count($claims) . ' accessible claims (up to 25)</span></div><div class="tile-grid status-grid">';
            foreach ($counts as $status => $count) {
                echo '<div class="tile">' . Portal::badge($status) . '<div class="metric">' . $count . '</div></div>';
            }
            echo '</div>';
            echo '<section class="panel"><div class="panel-head"><h2>Recent claims</h2><a href="/claims">View all →</a></div>';
            if (!$claims) {
                echo '<p class="empty">No claims in your workspace yet.</p>';
            } else {
                echo '<div class="scroll"><table><thead><tr><th>Reference</th><th>Claim type</th><th>Amount</th><th>Status</th></tr></thead><tbody>';
                foreach (array_slice($claims, 0, 5) as $claim) {
                    echo '<tr><td><a href="/claims/detail?id=' . (int) $claim['id'] . '">' . Portal::escape($claim['claim_number']) . '</a></td><td>'
                        . Portal::escape($claim['claim_type']) . '</td><td>' . Portal::escape($claim['claimed_amount'] . ' ' . $claim['currency_code'])
                        . '</td><td>' . Portal::badge($claim['status']) . '</td></tr>';
                }
                echo '</tbody></table></div>';
            }
            echo '</section>';
        }
        Portal::end();
    }
}
