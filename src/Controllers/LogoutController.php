<?php

declare(strict_types=1);

namespace ClaimShield\Controllers;

use ClaimShield\Audit\AuditContextInterface;
use ClaimShield\Audit\NullAuditContext;
use ClaimShield\Audit\NullSecurityEventRecorder;
use ClaimShield\Audit\RequestContext;
use ClaimShield\Audit\SecurityEvent;
use ClaimShield\Audit\SecurityEventRecorderInterface;
use ClaimShield\Security\CsrfToken;
use ClaimShield\Services\AuthenticationService;

final class LogoutController
{
    private readonly SecurityEventRecorderInterface $events;
    private readonly RequestContext $request;
    private readonly AuditContextInterface $auditContext;

    public function __construct(
        private readonly AuthenticationService $auth,
        ?SecurityEventRecorderInterface $events = null,
        ?RequestContext $request = null,
        ?AuditContextInterface $auditContext = null
    ) {
        $this->events = $events ?? new NullSecurityEventRecorder();
        $this->request = $request ?? RequestContext::forCli();
        $this->auditContext = $auditContext ?? new NullAuditContext();
    }

    public function submit(array $input): void
    {
        if (!CsrfToken::validate($input['csrf_token'] ?? null)) {
            // I6: CSRF failure, attributed to the session user when there is one.
            $this->events->record(
                SecurityEvent::csrfFailure($this->auth->currentUser()['id'] ?? null),
                $this->request
            );

            http_response_code(403);
            header('Content-Type: text/plain; charset=UTF-8');
            header('Cache-Control: no-store');

            echo '403 Forbidden';
            return;
        }

        $user = $this->auth->currentUser();

        if ($user === null) {
            $this->events->record(SecurityEvent::unauthenticatedAccess('page'), $this->request);

            http_response_code(401);
            header('Content-Type: text/plain; charset=UTF-8');
            header('Cache-Control: no-store');

            echo '401 Unauthorized';
            return;
        }

        // Record while the user is still known, then clear the context before the session ends.
        $this->events->record(SecurityEvent::logout($user['id']), $this->request);
        $this->auditContext->clear();

        $this->auth->logout();

        header('Location: /login', true, 303);
        header('Cache-Control: no-store');
    }
}
