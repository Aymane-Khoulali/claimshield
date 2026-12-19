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
use ClaimShield\Views\Portal;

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

        Portal::head('Sign in');
        echo '<body class="login-page"><aside class="login-side">' . Portal::brand()
            . '<div><h2>Secure claims. Clear decisions.</h2><p>Access the ClaimShield workspace for your account.</p></div>'
            . '<span class="side-foot">Role-based access · Audited activity</span></aside>';
        echo <<<HTML
<main class="login-content"><div class="login-box">
    <a class="back-link" href="/">← Back to home</a>
    <h1>Welcome back</h1>
    <p>Sign in to your ClaimShield account.</p>
    {$errorHtml}
    <form method="post" action="/login">
        <input type="hidden" name="csrf_token" value="{$csrf}">
        <label for="email">Email address</label>
        <input id="email" name="email" type="email" placeholder="you@example.com" autocomplete="username" required maxlength="254">
        <label for="password">Password</label>
        <input id="password" name="password" type="password" placeholder="Enter your password" autocomplete="current-password" required>
        <button type="submit">Sign in →</button>
    </form>
    <p class="form-note">Access is restricted to authorized accounts.</p>
</div></main></body></html>
HTML;
    }
}
