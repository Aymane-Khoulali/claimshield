#!/usr/bin/env bash
# ClaimShield | Phase 3 | Disposable MySQL database for the PHP audit integration tests.
#
# Builds TEST_DB (default claimshield_phase3_test, must end with _test) from:
#   database/schema.sql + seeds.sql + audit_schema.sql + audit_triggers.sql
#   + audit_app_grants.sql + audit_monitor_grants.sql
# then grants TEST-ONLY privileges on that database only.
#
# Accounts are NOT created here and no password is passed on a command line.
# Provision them beforehand (strong generated secrets, never committed):
#   claimshield_audit_owner@localhost   ACCOUNT LOCK (audit definer)
#   claimshield_app@localhost           PHP business account
#   claimshield_monitor@localhost       read-only dashboard account
#   claimshield_investigator@localhost  test-only reader used by assertions
#
# Usage (repository root, Linux/macOS or Git Bash):
#   ADMIN_CNF=~/.claimshield-admin.cnf bash scripts/setup-audit-integration-db.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MYSQL="${MYSQL:-mysql}"
TEST_DB="${TEST_DB:-claimshield_phase3_test}"
: "${ADMIN_CNF:?Set ADMIN_CNF to a private option file with an administrative account}"

if [[ ! "$TEST_DB" =~ ^[A-Za-z0-9_]+_test$ ]]; then
    echo "ERROR: TEST_DB must be a disposable database name ending with _test." >&2
    exit 2
fi

admin() { "$MYSQL" --defaults-extra-file="$ADMIN_CNF" --default-character-set=utf8mb4 "$@"; }

for account in claimshield_app claimshield_monitor claimshield_investigator; do
    if ! admin -N -B -e "SELECT 1 FROM mysql.user WHERE User = '$account' AND Host = 'localhost'" | grep -qx 1; then
        echo "ERROR: $account@localhost must be provisioned before running this script." >&2
        exit 2
    fi
done
if ! admin -N -B -e "SELECT 1 FROM mysql.user WHERE User = 'claimshield_audit_owner' AND Host = 'localhost' AND account_locked = 'Y'" | grep -qx 1; then
    echo "ERROR: claimshield_audit_owner@localhost must exist and be ACCOUNT LOCKED." >&2
    exit 2
fi

admin -e "DROP DATABASE IF EXISTS \`$TEST_DB\`; CREATE DATABASE \`$TEST_DB\` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;"
for file in schema.sql seeds.sql audit/audit_schema.sql audit/audit_triggers.sql audit/audit_app_grants.sql audit/audit_monitor_grants.sql; do
    admin "$TEST_DB" < "$ROOT/database/$file"
done

# Test-only business privileges for the PHP account (the production grants belong to the DB privileges work).
admin "$TEST_DB" -e "
    GRANT SELECT ON users TO 'claimshield_app'@'localhost';
    GRANT SELECT ON roles TO 'claimshield_app'@'localhost';
    GRANT SELECT ON user_roles TO 'claimshield_app'@'localhost';
    GRANT SELECT, UPDATE ON customers TO 'claimshield_app'@'localhost';
    GRANT SELECT, UPDATE ON claims TO 'claimshield_app'@'localhost';
    GRANT SELECT ON claim_statuses TO 'claimshield_app'@'localhost';"

# Test-only investigator: reads the audit tables to verify what PHP produced.
admin "$TEST_DB" -e "
    GRANT SELECT ON audit_logs TO 'claimshield_investigator'@'localhost';
    GRANT SELECT ON security_events TO 'claimshield_investigator'@'localhost';
    GRANT SELECT ON claims TO 'claimshield_investigator'@'localhost';
    GRANT SELECT ON customers TO 'claimshield_investigator'@'localhost';"

echo "Disposable audit integration database ready: $TEST_DB"
admin -N -B -e "SHOW GRANTS FOR 'claimshield_monitor'@'localhost'"
