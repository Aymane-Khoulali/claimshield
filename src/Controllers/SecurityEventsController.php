<?php

declare(strict_types=1);

namespace ClaimShield\Controllers;

use ClaimShield\Monitoring\SecurityEventFilter;
use ClaimShield\Monitoring\SecurityMonitoringService;
use InvalidArgumentException;
use ClaimShield\Services\AuthenticationService;
use ClaimShield\Views\Portal;

/**
 * GET /admin/security-events — read-only JSON backend for the ADMIN security dashboard.
 * The HTML dashboard UI can be built on top of this endpoint.
 */
final class SecurityEventsController
{
    public function __construct(
        private readonly SecurityMonitoringService $monitoring
    ) {
    }

    /** @param array<string, mixed> $query usually $_GET */
    public function index(array $query): void
    {
        header('Cache-Control: no-store');

        try {
            $filter = SecurityEventFilter::fromQuery($query);
        } catch (InvalidArgumentException) {
            // Role check first: non-administrators get 401/403, never the validation message.
            $status = $this->monitoring->checkAccess();
            $this->respond(
                $status === 200 ? 400 : $status,
                ['error' => $status === 200 ? 'Invalid filter.' : ($status === 401 ? 'Authentication required.' : 'Forbidden.')]
            );
            return;
        }

        $result = $this->monitoring->listEvents($filter);
        $status = $result['status'];

        if ($status !== 200) {
            $this->respond($status, ['error' => match ($status) {
                401 => 'Authentication required.',
                403 => 'Forbidden.',
                default => 'Security monitoring is temporarily unavailable.',
            }]);
            return;
        }

        unset($result['status']);
        $this->respond(200, $result);
    }

    /** HTML monitoring workspace; uses the same fail-closed read and audit path as JSON. */
    public function page(array $query, AuthenticationService $auth): void
    {
        header('Cache-Control: no-store');
        try {
            $filter = SecurityEventFilter::fromQuery($query);
        } catch (InvalidArgumentException) {
            $status = $this->monitoring->checkAccess();
            Portal::error($status === 200 ? 400 : $status, $status === 200 ? 'Invalid filter.' : 'Access denied.');
            return;
        }
        $result = $this->monitoring->listEvents($filter);
        if ($result['status'] !== 200) {
            Portal::error($result['status'], $result['status'] === 503 ? 'Security monitoring is temporarily unavailable.' : 'Access denied.');
            return;
        }
        $actor = $auth->currentUser();
        if ($actor === null || $actor['role'] !== 'ADMIN') {
            Portal::error(401, 'Authentication required.');
            return;
        }
        Portal::start('Security events', $actor, '/admin/security-monitor', 'Review recorded activity, investigate incidents and filter security telemetry.');
        $summary = $result['summary'];
        $sum = max(1, array_sum($summary));
        echo '<div class="tile-grid">';
        foreach (SecurityEventFilter::SEVERITIES as $severity) {
            $count = (int) ($summary[$severity] ?? 0);
            $tone = match ($severity) { 'CRITICAL' => 'red', 'HIGH', 'WARNING' => 'amber', default => '' };
            echo '<div class="tile"><div class="metric-label">' . Portal::badge($severity) . '</div><div class="metric">' . $count
                . '</div><p>Events in date range</p><div class="severity-bar ' . $tone . '"><span style="width:' . round($count / $sum * 100) . '%"></span></div></div>';
        }
        echo '</div><section><div class="panel-head"><h2>Filter activity</h2><a href="/admin/security-monitor">Reset filters</a></div>'
            . '<form method="get" action="/admin/security-monitor" class="filter-grid">';
        foreach (['from' => 'From (UTC)', 'to' => 'To (UTC)'] as $name => $label) {
            $date = $name === 'from' ? $filter->from : $filter->to;
            echo '<label>' . $label . '<input type="date" name="' . $name . '" value="' . $date->format('Y-m-d') . '"></label>';
        }
        foreach (['severity' => ['Severity', SecurityEventFilter::SEVERITIES, $filter->severity],
            'category' => ['Category', SecurityEventFilter::CATEGORIES, $filter->category],
            'event_type' => ['Event type', SecurityEventFilter::EVENT_TYPES, $filter->eventType]] as $name => [$label, $options, $selected]) {
            echo '<label>' . $label . '<select name="' . $name . '"><option value="">All</option>';
            foreach ($options as $option) {
                echo '<option value="' . Portal::escape($option) . '"' . ($option === $selected ? ' selected' : '') . '>' . Portal::escape(str_replace('_', ' ', $option)) . '</option>';
            }
            echo '</select></label>';
        }
        echo '<button type="submit">Apply filters</button></form></section><div class="table-card"><div class="panel-head"><h2>Event log</h2><span class="muted">'
            . (int) $result['total'] . ' matching events</span></div><div class="scroll"><table><thead><tr><th>Event / time (UTC)</th><th>Severity</th><th>Outcome</th><th>Actor</th><th>Source</th><th>Details</th></tr></thead><tbody>';
        foreach ($result['events'] as $event) {
            $e = [Portal::class, 'escape'];
            echo '<tr><td><strong>' . $e($event['event_type']) . '</strong><span class="cell-sub">#' . (int) $event['event_id'] . ' · ' . $e($event['occurred_at'])
                . '</span></td><td>' . Portal::badge($event['severity']) . '</td><td>' . Portal::badge($event['outcome']) . '</td><td>'
                . $e($event['user_role_code'] ?? 'Anonymous') . '<span class="cell-sub">ID ' . $e($event['user_id'] ?? '—') . '</span></td><td>'
                . $e($event['source']) . '<span class="cell-sub">' . $e($event['source_ip'] ?? '—') . '</span></td><td><details><summary>Inspect</summary><dl class="event-detail">';
            foreach (['category', 'reason_code', 'target_user_id', 'resource_type', 'resource_id', 'http_status', 'request_method', 'request_path', 'request_id'] as $key) {
                echo '<dt>' . $e(str_replace('_', ' ', $key)) . '</dt><dd>' . $e($event[$key] ?? '—') . '</dd>';
            }
            echo '</dl></details></td></tr>';
        }
        echo '</tbody></table></div>';
        if (!$result['events']) {
            echo '<p class="empty">No security events match this filter.</p>';
        }
        echo '</div><nav class="pagination" aria-label="Event log pagination"><span>Page ' . $filter->page . '</span>';
        $params = ['from' => $filter->from->format('Y-m-d'), 'to' => $filter->to->format('Y-m-d'), 'severity' => $filter->severity,
            'category' => $filter->category, 'event_type' => $filter->eventType, 'limit' => $filter->limit];
        foreach (['Previous' => $filter->page - 1, 'Next' => $filter->page + 1] as $label => $page) {
            if ($page >= 1 && $page <= SecurityEventFilter::MAX_PAGE && ($label === 'Previous' || $filter->page * $filter->limit < $result['total'])) {
                echo '<a class="button secondary" href="/admin/security-monitor?' . Portal::escape(http_build_query($params + ['page' => $page])) . '">' . $label . '</a>';
            }
        }
        echo '</nav>';
        Portal::end();
    }

    /** @param array<string, mixed> $body */
    private function respond(int $status, array $body): void
    {
        http_response_code($status);
        header('Content-Type: application/json; charset=UTF-8');

        echo json_encode($body, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_HEX_TAG | JSON_HEX_AMP);
    }
}
