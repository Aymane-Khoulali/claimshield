<?php

declare(strict_types=1);

use ClaimShield\Config\Env;

require_once dirname(__DIR__) . '/vendor/autoload.php';

Env::load(dirname(__DIR__));

$appEnvironment = Env::get('APP_ENV', 'production');
$debug = Env::get('APP_DEBUG', 'false') === 'true';

if ($appEnvironment === 'production') {
    $debug = false;
}

ini_set('display_errors', $debug ? '1' : '0');
ini_set('log_errors', '1');

error_reporting(E_ALL);

date_default_timezone_set('UTC');
