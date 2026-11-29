<?php

declare(strict_types=1);

namespace ClaimShield\Controllers;

use ClaimShield\Monitoring\SecurityEventFilter;
use ClaimShield\Monitoring\SecurityMonitoringService;
use InvalidArgumentException;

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

    /** @param array<string, mixed> $body */
    private function respond(int $status, array $body): void
    {
        http_response_code($status);
        header('Content-Type: application/json; charset=UTF-8');

        echo json_encode($body, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_HEX_TAG | JSON_HEX_AMP);
    }
}
