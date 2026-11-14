<?php

declare(strict_types=1);

require_once dirname(__DIR__) . '/src/bootstrap.php';

use ClaimShield\Config\Env;
use ClaimShield\Services\SessionManager;

SessionManager::start();
$appName = Env::get('APP_NAME', 'ClaimShield');

header('Content-Type: text/html; charset=UTF-8');
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header('Referrer-Policy: no-referrer');

?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title><?= htmlspecialchars($appName, ENT_QUOTES, 'UTF-8') ?></title>
    <style>
        body {
            font-family: system-ui, sans-serif;
            margin: 0;
            min-height: 100vh;
            display: grid;
            place-items: center;
            background: #f4f6fa;
            color: #172033;
        }
        main {
            padding: 2.5rem;
            background: white;
            border: 1px solid #e2e8f0;
            border-radius: 12px;
            text-align: center;
            max-width: 440px;
        }
        p { color: #64748b; }
    </style>
</head>
<body>
    <main>
        <h1><?= htmlspecialchars($appName, ENT_QUOTES, 'UTF-8') ?></h1>
        <p>Secure Insurance Claims Management System</p>
        <p>Application foundation initialized successfully.</p>
    </main>
</body>
</html>
