#!/usr/bin/env bash
# Isolated and encrypted logical-backup drill. The restore target must be new.
set -euo pipefail
umask 077
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
: "${ADMIN_CNF:?Private MySQL administrative option file required}"
: "${BACKUP_KEY:?Private encryption passphrase file required}"
: "${SOURCE_DB:?Isolated source database required}"
: "${RESTORE_DB:?New isolated restore database required}"
if [[ ! "$SOURCE_DB" =~ ^[a-zA-Z0-9_]+_test$ || ! "$RESTORE_DB" =~ ^[a-zA-Z0-9_]+_test$ || "$SOURCE_DB" == "$RESTORE_DB" ]]; then
    echo 'Source and restore must be distinct test databases.' >&2
    exit 2
fi
mysql_admin() { mysql --defaults-extra-file="$ADMIN_CNF" "$@"; }
if [[ "$(mysql_admin -N -B -e "SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = '$RESTORE_DB'")" != 0 ]]; then
    echo 'Restore database already exists.' >&2
    exit 2
fi
output="$ROOT/storage/backups/$(date -u +%Y%m%dT%H%M%SZ)-$$"
mkdir -p "$output"

# No --databases or USE statement: the destination is explicit during restore.
mysql_admin -N -B "$SOURCE_DB" < "$ROOT/scripts/verify-restore.sql" | sed "s/$SOURCE_DB/<database>/g" > "$output/source.txt"
mysqldump --defaults-extra-file="$ADMIN_CNF" --single-transaction --skip-lock-tables \
    --routines --triggers --events --no-tablespaces --set-gtid-purged=OFF "$SOURCE_DB" |
    gzip | openssl enc -aes-256-cbc -pbkdf2 -salt -pass "file:$BACKUP_KEY" > "$output/backup.sql.gz.enc"
(
    cd "$output"
    shasum -a 256 backup.sql.gz.enc > backup.sha256
    shasum -a 256 -c backup.sha256
)
mysql_admin -e "CREATE DATABASE \`$RESTORE_DB\` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci"
openssl enc -d -aes-256-cbc -pbkdf2 -pass "file:$BACKUP_KEY" -in "$output/backup.sql.gz.enc" |
    gzip -dc | mysql_admin "$RESTORE_DB"
# Simulate loss of one existing claim status-history record in the new restore target.
before="$(mysql_admin -N -B "$RESTORE_DB" -e 'SELECT COUNT(*) FROM claim_status_history')"
if [[ "$before" -lt 1 ]]; then echo 'No recovery fixture exists.' >&2; exit 2; fi
mysql_admin "$RESTORE_DB" -e 'DELETE FROM claim_status_history ORDER BY status_history_id LIMIT 1'
after="$(mysql_admin -N -B "$RESTORE_DB" -e 'SELECT COUNT(*) FROM claim_status_history')"
[[ "$after" -eq "$((before - 1))" ]]
echo "Simulated loss in restore target: $before -> $after status history records." | tee "$output/loss.txt"
openssl enc -d -aes-256-cbc -pbkdf2 -pass "file:$BACKUP_KEY" -in "$output/backup.sql.gz.enc" |
    gzip -dc | mysql_admin "$RESTORE_DB"
mysql_admin -N -B "$RESTORE_DB" < "$ROOT/scripts/verify-restore.sql" | sed "s/$RESTORE_DB/<database>/g" > "$output/restored.txt"
diff -u "$output/source.txt" "$output/restored.txt" > "$output/comparison.txt"
python3 "$ROOT/scripts/verify-audit-restore.py" "$ADMIN_CNF" "$SOURCE_DB" "$RESTORE_DB" | tee -a "$output/comparison.txt"

# Logical dumps do not include database-account grants. Reinstall the application's
# scoped grants and locked audit definer privileges on the new database only.
grep -h '^GRANT ' "$ROOT/database/audit/audit_schema.sql" "$ROOT/database/audit/audit_triggers.sql" "$ROOT/database/audit/login_throttle.sql" |
    mysql_admin "$RESTORE_DB"
for file in audit_app_grants.sql audit_monitor_grants.sql workflow_app_grants.sql; do
    mysql_admin "$RESTORE_DB" < "$ROOT/database/audit/$file"
done
mysql_admin -N -B "$RESTORE_DB" -e 'SELECT COUNT(*) FROM v_security_dashboard' > "$output/dashboard-count.txt"
if [[ -n "${DOCUMENT_SOURCE_DIR:-}" || -n "${DOCUMENT_RESTORE_DIR:-}" ]]; then
    : "${DOCUMENT_SOURCE_DIR:?}" "${DOCUMENT_RESTORE_DIR:?}"
    [[ -d "$DOCUMENT_SOURCE_DIR" && ! -e "$DOCUMENT_RESTORE_DIR" ]]
    python3 "$ROOT/scripts/document-backup.py" "$ADMIN_CNF" "$SOURCE_DB" "$DOCUMENT_SOURCE_DIR" "$DOCUMENT_RESTORE_DIR" "$output" "$BACKUP_KEY"
fi
echo "Logical backup and restore verified in $RESTORE_DB; evidence: $output"
