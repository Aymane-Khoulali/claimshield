#!/usr/bin/env bash
# Run only on a freshly provisioned disposable verification database, not the jury database.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
: "${ADMIN_CNF:?}" "${DEMO_CONFIG:?}" "${INVESTIGATOR_CNF:?}"
source "$DEMO_CONFIG"
[[ "$DB_NAME" =~ ^[a-zA-Z0-9_]+_test$ && "$DB_NAME" != claimshield_jury_demo_test ]]
export CLAIMSHIELD_IT_DB_NAME="$DB_NAME" CLAIMSHIELD_TEST_DB_NAME="$DB_NAME"
export CLAIMSHIELD_IT_APP_PASSWORD="$DB_PASSWORD" CLAIMSHIELD_IT_MONITOR_PASSWORD="$MONITOR_DB_PASSWORD"
export CLAIMSHIELD_IT_INVESTIGATOR_PASSWORD="$(python3 - "$INVESTIGATOR_CNF" <<'PY'
import configparser,sys
c=configparser.ConfigParser(interpolation=None)
c.read(sys.argv[1])
print(c["client"]["password"].strip('"'))
PY
)"
export CLAIMSHIELD_TEST_FIXTURE_PASSWORD="$CLAIMSHIELD_DEMO_PASSWORD"
id="$(openssl rand -hex 5)"
export CLAIMSHIELD_TEST_DB_USER="cs_auth_$id" CLAIMSHIELD_TEST_DB_PASSWORD="A!a1$(openssl rand -hex 24)"
role="cs_auth_role_$id"
mysql_admin() { mysql --defaults-extra-file="$ADMIN_CNF" "$@"; }
mysql_admin <<SQL
CREATE ROLE '$role';
CREATE USER '$CLAIMSHIELD_TEST_DB_USER'@'127.0.0.1' IDENTIFIED BY '$CLAIMSHIELD_TEST_DB_PASSWORD';
GRANT SELECT ON \`$DB_NAME\`.users TO '$role';
GRANT SELECT ON \`$DB_NAME\`.roles TO '$role';
GRANT SELECT ON \`$DB_NAME\`.user_roles TO '$role';
GRANT '$role' TO '$CLAIMSHIELD_TEST_DB_USER'@'127.0.0.1';
SET DEFAULT ROLE '$role' TO '$CLAIMSHIELD_TEST_DB_USER'@'127.0.0.1';
SQL
trap 'mysql_admin -e "ALTER USER '\''$CLAIMSHIELD_TEST_DB_USER'\''@'\''127.0.0.1'\'' ACCOUNT LOCK;" >/dev/null' EXIT
cd "$ROOT"
php vendor/bin/phpunit --no-progress
