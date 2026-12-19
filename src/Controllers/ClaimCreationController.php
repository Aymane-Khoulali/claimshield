<?php

declare(strict_types=1);

namespace ClaimShield\Controllers;

use ClaimShield\Middleware\RoleCheckerInterface;
use ClaimShield\Audit\SecurityEvent;
use ClaimShield\Audit\SecurityEventRecorderInterface;
use ClaimShield\Audit\RequestContext;
use ClaimShield\Security\CsrfToken;
use ClaimShield\Services\AuthenticationService;
use ClaimShield\Services\ClaimService;
use DomainException;
use InvalidArgumentException;
use Throwable;

final class ClaimCreationController
{
    public function __construct(
        private readonly RoleCheckerInterface $roles,
        private readonly AuthenticationService $auth,
        private readonly ClaimService $claims,
        private readonly ?SecurityEventRecorderInterface $events = null,
        private readonly ?RequestContext $request = null
    ) {}

    public function submit(array $input): void
    {
        $status = $this->roles->check(['CUSTOMER']);

        if ($status !== 200) {
            http_response_code($status);
            header('Content-Type: text/plain; charset=UTF-8');
            echo $status === 401 ? '401 Unauthorized' : '403 Forbidden';
            return;
        }

        if (!CsrfToken::validate($input['csrf_token'] ?? null)) {
            $user = $this->auth->currentUser();
            if ($this->events !== null && $this->request !== null) {
                $this->events->record(SecurityEvent::csrfFailure($user['id'] ?? null), $this->request);
            }
            http_response_code(403);
            header('Content-Type: text/plain; charset=UTF-8');
            echo 'Invalid CSRF token.';
            return;
        }

        $actor = $this->auth->currentUser();

        if ($actor === null || ($actor['role'] ?? null) !== 'CUSTOMER') {
            http_response_code(403);
            header('Content-Type: text/plain; charset=UTF-8');
            echo 'Access denied.';
            return;
        }

        try {
            $claimId = $this->claims->submit($actor, $input);
        } catch (\ClaimShield\Security\PolicyAccessDenied) {
            if ($this->events !== null && $this->request !== null) {
                $this->events->record(SecurityEvent::accessDenied($actor['id'], 'policy', null, 'RESOURCE_NOT_PERMITTED'), $this->request);
            }
            http_response_code(403);
            header('Content-Type: text/plain; charset=UTF-8');
            echo 'Access denied.';
            return;
        } catch (InvalidArgumentException | DomainException) {
            http_response_code(422);
            header('Content-Type: text/plain; charset=UTF-8');
            echo 'Claim submission rejected. Check your details and policy eligibility.';
            return;
        } catch (Throwable $exception) {
            error_log('Claim submission error: ' . get_class($exception));
            http_response_code(500);
            header('Content-Type: text/plain; charset=UTF-8');
            echo 'Unable to submit claim. Please try again later.';
            return;
        }

        CsrfToken::rotate();

        http_response_code(201);
        header('Content-Type: text/html; charset=UTF-8');
        header('Cache-Control: no-store');

        $id = (int) $claimId;

        echo '<!DOCTYPE html><html lang="en"><head>'
            . '<meta charset="UTF-8">'
            . '<meta name="viewport" content="width=device-width, initial-scale=1">'
            . '<title>Claim Submitted | ClaimShield</title>'
            . '</head><body>'
            . '<main style="font-family:system-ui;max-width:600px;margin:5rem auto;padding:2rem">'
            . '<h1>Claim submitted successfully</h1>'
            . '<p>Your claim has been recorded and is awaiting review.</p>'
            . '<p>Claim reference ID: <strong>' . $id . '</strong></p>'
            . '<a href="/claims/detail?id=' . $id . '">View claim</a> · <a href="/dashboard">Return to dashboard</a>'
            . '</main></body></html>';
    }
}
