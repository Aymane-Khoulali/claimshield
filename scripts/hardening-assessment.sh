#!/usr/bin/env bash
# Read-only assessment of the actual lab environment. No global MySQL changes.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
: "${ADMIN_CNF:?}"
: "${DEMO_CONFIG:?Private demo configuration required}"
source "$DEMO_CONFIG"
[[ "$DB_NAME" =~ ^[A-Za-z0-9_]+_test$ ]]
mysql_admin() { mysql --defaults-extra-file="$ADMIN_CNF" -N -B "$@"; }
echo "== MySQL baseline / post-hardening environment =="
mysql_admin -e "
SELECT VERSION();
SHOW VARIABLES WHERE Variable_name IN ('bind_address','require_secure_transport','tls_version','local_infile','secure_file_priv','general_log','slow_query_log','log_error','log_bin','binlog_expire_logs_seconds','default_table_encryption','max_connections','mysqlx_bind_address','mysqlx_port','validate_password.policy');
SELECT 'anonymous accounts',COUNT(*) FROM mysql.user WHERE User='';
SELECT 'wildcard accounts',COUNT(*) FROM mysql.user WHERE Host='%' AND account_locked='N';
SELECT 'default test database',COUNT(*) FROM information_schema.schemata WHERE schema_name='test';
SELECT User,Host,account_locked,IF(authentication_string='', 'empty', 'set') FROM mysql.user WHERE User IN ('root','claimshield_app','claimshield_monitor','claimshield_audit_owner','claimshield_investigator');
"
echo "== Effective scoped grants =="
mysql_admin -e "SHOW GRANTS FOR 'claimshield_app'@'localhost'; SHOW GRANTS FOR 'claimshield_monitor'@'localhost';" | grep -E "USAGE ON|\`$DB_NAME\`\."
echo "== PHP encrypted channel verification =="
cd "$ROOT"
php -d variables_order=EGPCS -r 'require "src/bootstrap.php"; foreach ([\ClaimShield\Config\Database::connect(),\ClaimShield\Config\MonitoringDatabase::connect()] as $pdo) { $row=$pdo->query("SHOW SESSION STATUS LIKE \"Ssl_cipher\"")->fetch(PDO::FETCH_NUM); if (!$row[1]) exit(1); echo "TLS cipher: ",$row[1],PHP_EOL; }'
echo "== Private file permissions =="
python3 - "$DEMO_CONFIG" "$DOCUMENT_STORAGE_DIR" <<'PY'
from pathlib import Path
import stat,sys
for name in sys.argv[1:]:
    p=Path(name)
    mode=stat.S_IMODE(p.stat().st_mode)
    print(f"{p.name}: {mode:04o}")
    if mode & 0o077:
        raise SystemExit("Private configuration or upload directory permissions too broad.")
PY
if command -v brew >/dev/null; then
    echo "== Installed package and locally known updates =="
    HOMEBREW_NO_AUTO_UPDATE=1 brew list --versions mysql@8.4
    HOMEBREW_NO_AUTO_UPDATE=1 brew outdated --json=v2 mysql@8.4 || true
fi
