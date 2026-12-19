#!/usr/bin/env bash
# Builds a fresh fictional demo database and a private, shell-readable configuration.
set -euo pipefail
umask 077
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
: "${ADMIN_CNF:?Private administrative MySQL option file required}"
: "${TEST_DB:?New disposable database ending in _test required}"
: "${CLAIMSHIELD_IT_APP_PASSWORD:?Private app password required}"
: "${CLAIMSHIELD_IT_MONITOR_PASSWORD:?Private monitor password required}"
: "${CLAIMSHIELD_IT_INVESTIGATOR_PASSWORD:?Private investigator password required}"
: "${DB_TLS_CA:?MySQL CA certificate path required}"
[[ "$TEST_DB" =~ ^[a-zA-Z0-9_]+_test$ ]]
[[ -r "$DB_TLS_CA" ]]
export TEST_DB ADMIN_CNF
# Existing account passwords are never reset. New installations receive supplied private credentials.
python3 - <<'PY'
import os, secrets, subprocess
def literal(value):
    return "'" + value.replace("\\", "\\\\").replace("'", "''") + "'"
accounts = [
    ("claimshield_app", os.environ["CLAIMSHIELD_IT_APP_PASSWORD"], ""),
    ("claimshield_monitor", os.environ["CLAIMSHIELD_IT_MONITOR_PASSWORD"], ""),
    ("claimshield_investigator", os.environ["CLAIMSHIELD_IT_INVESTIGATOR_PASSWORD"], ""),
    ("claimshield_audit_owner", "A!a1" + secrets.token_hex(24), " ACCOUNT LOCK"),
]
sql = "\n".join(f"CREATE USER IF NOT EXISTS '{user}'@'localhost' IDENTIFIED BY {literal(password)}{suffix};" for user, password, suffix in accounts)
subprocess.run(["mysql", "--defaults-extra-file=" + os.environ["ADMIN_CNF"]], input=sql, text=True, check=True)
PY
AUDIT_TEST_PRIVILEGES="${AUDIT_TEST_PRIVILEGES:-false}" bash "$ROOT/scripts/setup-audit-integration-db.sh"
export DEMO_DIR="${DEMO_DIR:-$ROOT/storage/demo/$TEST_DB}"
[[ ! -e "$DEMO_DIR" ]]
mkdir -p "$DEMO_DIR/documents"
chmod 700 "$DEMO_DIR" "$DEMO_DIR/documents"
python3 - <<'PY'
import os, pathlib, secrets, subprocess, shlex, base64
root = pathlib.Path(os.environ["DEMO_DIR"])
fixture = "A!a1" + secrets.token_urlsafe(22)
hash_value = subprocess.check_output(["php", "-r", "echo password_hash(stream_get_contents(STDIN), PASSWORD_DEFAULT);"], input=fixture.encode()).decode()
subprocess.run(["mysql", "--defaults-extra-file=" + os.environ["ADMIN_CNF"], os.environ["TEST_DB"]],
    input=f"UPDATE users SET password_hash='{hash_value}' WHERE user_id IN (11,12,21,22,31,41,51,61);", text=True, check=True)
config = {
    "APP_NAME": "ClaimShield", "APP_ENV": "development", "APP_DEBUG": "false",
    "DB_HOST": "127.0.0.1", "DB_PORT": "3306", "DB_NAME": os.environ["TEST_DB"],
    "DB_USER": "claimshield_app", "DB_PASSWORD": os.environ["CLAIMSHIELD_IT_APP_PASSWORD"],
    "MONITOR_DB_USER": "claimshield_monitor", "MONITOR_DB_PASSWORD": os.environ["CLAIMSHIELD_IT_MONITOR_PASSWORD"],
    "DB_REQUIRE_TLS": "true", "DB_TLS_CA": os.environ["DB_TLS_CA"],
    "DB_TLS_VERIFY": os.environ.get("DB_TLS_VERIFY", "false"),
    "DOCUMENT_ENCRYPTION_KEY": base64.b64encode(secrets.token_bytes(32)).decode(),
    "DOCUMENT_STORAGE_DIR": str(root / "documents"),
    "CLAIMSHIELD_DEMO_PASSWORD": fixture,
}
with (root / "demo.env").open("x") as f:
    for key, value in config.items():
        f.write(f"export {key}={shlex.quote(value)}\n")
(root / "demo.env").chmod(0o600)
(root / "backup.key").write_text(secrets.token_hex(32))
(root / "backup.key").chmod(0o600)
(root / "investigator.cnf").write_text('[client]\nuser=claimshield_investigator\nhost=127.0.0.1\npassword="' + os.environ["CLAIMSHIELD_IT_INVESTIGATOR_PASSWORD"].replace('\\', '\\\\').replace('"', '\\"') + '"\n')
(root / "investigator.cnf").chmod(0o600)
print(f"Private demo configuration and keys created at {root}.")
PY
