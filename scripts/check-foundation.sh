#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

echo "Checking Composer configuration..."
composer validate --no-check-publish

echo "Checking PHP syntax..."
find public src tests -type f -name '*.php' -print0 |
  xargs -0 -n1 php -l

echo "Checking PSR-4 autoloading..."
php -r '
require "vendor/autoload.php";

if (!class_exists("ClaimShield\\Config\\Env")) {
    exit(1);
}

if (!class_exists("ClaimShield\\Config\\Database")) {
    exit(1);
}

echo "Autoloading OK\n";
'

echo "Checking environment bootstrap..."
php -r '
require "src/bootstrap.php";

if (ClaimShield\Config\Env::required("APP_NAME") !== "ClaimShield") {
    exit(1);
}

echo "Bootstrap OK\n";
'

echo "All ClaimShield foundation checks passed!"
