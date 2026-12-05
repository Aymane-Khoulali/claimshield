<?php

declare(strict_types=1);

namespace ClaimShield\Controllers;

use ClaimShield\Middleware\RoleCheckerInterface;
use ClaimShield\Security\CsrfToken;

final class ClaimSubmissionController
{
    public function __construct(
        private readonly RoleCheckerInterface $roles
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

        echo <<<HTML
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Submit Claim | ClaimShield</title>
    <style>
        body {
            font-family: system-ui, sans-serif;
            background: #f4f6fa;
            color: #172033;
            margin: 0;
            padding: 2rem 1rem;
        }
        main {
            max-width: 600px;
            margin: auto;
            background: white;
            padding: 2rem;
            border-radius: 12px;
            border: 1px solid #e2e8f0;
        }
        label {
            display: block;
            font-weight: 600;
            margin-top: 1.2rem;
        }
        input, textarea {
            box-sizing: border-box;
            width: 100%;
            padding: .75rem;
            margin-top: .4rem;
            border: 1px solid #cbd5e1;
            border-radius: 6px;
            font: inherit;
        }
        textarea {
            min-height: 120px;
        }
        button {
            margin-top: 1.5rem;
            padding: .8rem 1.2rem;
            border: 0;
            border-radius: 6px;
            background: #172033;
            color: white;
            font: inherit;
        }
        button:disabled {
            opacity: .5;
            cursor: not-allowed;
        }
        .notice {
            background: #f1f5f9;
            padding: 1rem;
            border-radius: 6px;
        }
        a { color: #1d4ed8; }
    </style>
</head>
<body>
<main>
    <a href="/dashboard">Back to dashboard</a>

    <h1>Submit an insurance claim</h1>

    <p class="notice">
        Claim submission is being connected to the secure
        database workflow. The form is currently a preview.
    </p>

    <form method="post" action="/claims">
        <input type="hidden" name="csrf_token" value="{$csrf}">

        <label for="policy_id">Policy ID</label>
        <input
            id="policy_id"
            name="policy_id"
            type="number"
            min="1"
            required
        >

        <label for="incident_date">Incident date</label>
        <input
            id="incident_date"
            name="incident_date"
            type="date"
            required
        >

        <label for="claim_type">Claim type</label>
        <input
            id="claim_type"
            name="claim_type"
            maxlength="60"
            required
        >

        <label for="description">Description</label>
        <textarea
            id="description"
            name="description"
            maxlength="5000"
            required
        ></textarea>

        <label for="claimed_amount">Claimed amount</label>
        <input
            id="claimed_amount"
            name="claimed_amount"
            type="number"
            min="0"
            step="0.01"
            required
        >

        <button type="submit" disabled>
            Submit claim — coming soon
        </button>
    </form>
</main>
</body>
</html>
HTML;
    }
}
