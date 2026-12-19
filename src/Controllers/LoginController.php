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
use ClaimShield\Security\LoginThrottle;
use ClaimShield\Services\AuthenticationService;

final class LoginController
{
    private readonly SecurityEventRecorderInterface $events;
    private readonly RequestContext $request;
    private readonly AuditContextInterface $auditContext;

    /**
     * Audit dependencies are optional so existing tests keep working;
     * public/index.php always provides the real ones (fail-open telemetry).
     */
    public function __construct(
        private readonly AuthenticationService $auth,
        ?SecurityEventRecorderInterface $events = null,
        ?RequestContext $request = null,
        ?AuditContextInterface $auditContext = null,
        private readonly ?LoginThrottle $throttle = null
    ) {
        $this->events = $events ?? new NullSecurityEventRecorder();
        $this->request = $request ?? RequestContext::forCli();
        $this->auditContext = $auditContext ?? new NullAuditContext();
    }

    public function show(): void
    {
        if ($this->auth->currentUser() !== null) {
            header('Location: /dashboard', true, 303);
            return;
        }

        $this->render();
    }

    public function submit(array $input): void
    {
        if (!CsrfToken::validate($input['csrf_token'] ?? null)) {
            // I3: anonymous CSRF failure (no credentials are recorded).
            $this->events->record(SecurityEvent::csrfFailure(null), $this->request);

            http_response_code(403);
            header('Content-Type: text/plain; charset=UTF-8');
            echo '403 Forbidden';
            return;
        }

        $email = $input['email'] ?? null;
        $password = $input['password'] ?? null;

        if (!is_string($email) || !is_string($password)) {
            // I4: generic failure; the identifier is hashed by the database, never logged by PHP.
            $this->events->record(
                SecurityEvent::loginFailure(is_string($email) ? $email : null),
                $this->request
            );
            $this->render('Invalid email or password.');
            return;
        }

        if ($this->throttle !== null && !$this->throttle->reserve($email, $this->request->sourceIp())) {
            $this->events->record(SecurityEvent::loginBlocked($email), $this->request);
            http_response_code(429);
            header('Retry-After: 600');
            $this->render('Too many login attempts. Try again later.');
            return;
        }

        if (!$this->auth->login($email, $password)) {
            $this->events->record(SecurityEvent::loginFailure($email), $this->request);
            $this->render('Invalid email or password.');
            return;
        }

        CsrfToken::rotate();

        // I5: the session is now validated; record the success and bind the actor.
        $user = $this->auth->currentUser();

        if ($user !== null) {
            $this->events->record(SecurityEvent::loginSuccess($user['id'], $email), $this->request);
            $this->auditContext->bindAuthenticatedUser($user);
        }

        header('Location: /dashboard', true, 303);
    }

    private function render(?string $error = null): void
    {
        header('Content-Type: text/html; charset=UTF-8');
        header('Cache-Control: no-store');

        $csrf = htmlspecialchars(
            CsrfToken::generate(),
            ENT_QUOTES,
            'UTF-8'
        );

        $errorHtml = $error !== null
            ? '<p role="alert" class="error">' .
                htmlspecialchars($error, ENT_QUOTES, 'UTF-8') .
                '</p>'
            : '';

        echo <<<HTML
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Login | ClaimShield</title>
    <style>
        body {
            font-family: system-ui, sans-serif;
            background: #f4f6fa;
            color: #172033;
            display: grid;
            place-items: center;
            min-height: 100vh;
            margin: 0;
        }
        main {
            background: white;
            padding: 2rem;
            border: 1px solid #e2e8f0;
            border-radius: 12px;
            width: min(360px, 90vw);
        }
        label {
            display: block;
            margin-top: 1rem;
        }
        input {
            box-sizing: border-box;
            width: 100%;
            padding: .7rem;
            margin-top: .3rem;
        }
        button {
            width: 100%;
            margin-top: 1.5rem;
            padding: .8rem;
            cursor: pointer;
        }
        .error {
            color: #b91c1c;
        }
    </style>
</head>
<body>
<main>
    <h1>ClaimShield</h1>
    <p>Sign in to your account</p>
    {$errorHtml}
    <form method="post" action="/login">
        <input type="hidden" name="csrf_token" value="{$csrf}">
        <label for="email">Email</label>
        <input id="email" name="email" type="email"
               autocomplete="username" required maxlength="254">
        <label for="password">Password</label>
        <input id="password" name="password" type="password"
               autocomplete="current-password" required>
        <button type="submit">Sign in</button>
    </form>
</main>
</body>
</html>
HTML;
    }
}
