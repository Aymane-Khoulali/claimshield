#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
: "${DEMO_CONFIG:?Path to the private demo.env file required}"
source "$DEMO_CONFIG"
[[ "$DB_NAME" =~ ^[A-Za-z0-9_]+_test$ ]]
cd "$ROOT"
exec php -d variables_order=EGPCS -S "127.0.0.1:${PORT:-8099}" -t public public/index.php
