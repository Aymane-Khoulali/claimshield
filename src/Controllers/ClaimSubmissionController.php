<?php

declare(strict_types=1);

namespace ClaimShield\Controllers;

use ClaimShield\Middleware\RoleCheckerInterface;
use ClaimShield\Security\CsrfToken;
use ClaimShield\Services\AuthenticationService;
use ClaimShield\Views\Portal;

final class ClaimSubmissionController
{
    public function __construct(
        private readonly RoleCheckerInterface $roles,
        private readonly ?AuthenticationService $auth = null
    ) {
    }

    public function show(): void
    {
        $status = $this->roles->check(['CUSTOMER']);

        if ($status !== 200) {
            http_response_code($status);
            header('Content-Type: text/plain; charset=UTF-8');

            echo $status === 401
                ? '401 Unauthorized'
                : '403 Forbidden';

            return;
        }

        $csrf = htmlspecialchars(
            CsrfToken::generate(),
            ENT_QUOTES,
            'UTF-8'
        );

        header('Content-Type: text/html; charset=UTF-8');
        header('Cache-Control: no-store');

        Portal::start('Submit an insurance claim', $this->auth?->currentUser(), '/claims/new', 'Provide the incident and policy details to start a claim.');
        echo '<div class="form-max"><p class="notice">Only active policies belonging to your account are eligible. <a href="/policies">View my policies →</a></p><section><h2>Claim details</h2>';
        echo <<<HTML
    <form method="post" action="/claims">
        <input type="hidden" name="csrf_token" value="{$csrf}">

        <div class="form-grid"><div>
        <label for="policy_id">Policy ID</label>
        <input
            id="policy_id"
            name="policy_id"
            type="number"
            min="1"
            required
        >

        </div><div>
        <label for="incident_date">Incident date</label>
        <input
            id="incident_date"
            name="incident_date"
            type="date"
            required
        >

        </div><div class="wide">
        <label for="claim_type">Claim type</label>
        <input
            id="claim_type"
            name="claim_type"
            maxlength="60"
            required
        >

        </div><div class="wide">
        <label for="description">Description</label>
        <textarea
            id="description"
            name="description"
            maxlength="5000"
            required
        ></textarea>

        </div><div>
        <label for="claimed_amount">Claimed amount</label>
        <input
            id="claimed_amount"
            name="claimed_amount"
            type="number"
            min="0"
            step="0.01"
            required
        >

        </div></div>
        <button type="submit">
            Submit claim
        </button>
    </form></section></div>
HTML;
        Portal::end();
    }
}
