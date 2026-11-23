#!/usr/bin/env bash
# ClaimShield | Phase 2B | Audit logging test suite (MySQL 8.4)
#
# Builds a DISPOSABLE database, loads Asaad's schema.sql + seeds.sql, installs the audit layer,
# then checks that authorized actions produce the expected audit records and that the audit tables
# are protected. Prints one PASS/FAIL line per check and exits non-zero if any check fails.
#
# Usage (from the repository root, Linux/macOS or Git Bash on Windows):
#   ADMIN_CNF=~/.claimshield-admin.cnf APP_CNF=~/.claimshield-app.cnf \
#     bash database/audit/tests/run_audit_tests.sh | tee evidence/phase2b/audit-test-run.log
#
#   ADMIN_CNF     option file with an administrative account, e.g.
#                   [client]
#                   user=root
#                   password=...
#                   host=localhost
#   APP_CNF       private MySQL option file for a separately provisioned
#                 claimshield_app test account (permissions: chmod 600).
#   TEST_DB       optional, default claimshield_audit_test (must end with _test; it is DROPPED and recreated)
#   MYSQL         optional, path to the mysql client (default: mysql)
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
MYSQL="${MYSQL:-mysql}"
TEST_DB="${TEST_DB:-claimshield_audit_test}"
: "${ADMIN_CNF:?Set ADMIN_CNF to an option file with admin credentials}"
: "${APP_CNF:?Set APP_CNF to the private claimshield_app option file}"

case "$TEST_DB" in *_test) ;; *) echo "Refusing: TEST_DB must end with _test" >&2; exit 2 ;; esac

if [ ! -f "$APP_CNF" ] || [ ! -r "$APP_CNF" ]; then
    echo "ERROR: APP_CNF must reference a readable private MySQL option file." >&2
    exit 2
fi

# Validate the disposable database name before using it in SQL.
if [[ ! "$TEST_DB" =~ ^[A-Za-z0-9_]+_test$ ]]; then
    echo "ERROR: Invalid disposable test database name." >&2
    exit 2
fi

# Check account provisioning before dropping the test database.
if ! "$MYSQL" --defaults-extra-file="$ADMIN_CNF" -N -B \
    -e "SELECT 1 FROM mysql.user WHERE User = 'claimshield_app' AND Host = 'localhost'" \
    2>/dev/null | grep -qx '1'; then
    echo "ERROR: claimshield_app@localhost must exist before running tests." >&2
    exit 2
fi

# Verify the audit definer exists and cannot authenticate.
# Perform this check before dropping the disposable test database.
if ! "$MYSQL" --defaults-extra-file="$ADMIN_CNF" -N -B \
    -e "SELECT 1 FROM mysql.user
        WHERE User = 'claimshield_audit_owner'
          AND Host = 'localhost'
          AND account_locked = 'Y'" \
    2>/dev/null | grep -qx '1'; then
    echo "ERROR: claimshield_audit_owner@localhost must exist and be ACCOUNT LOCKED." >&2
    exit 2
fi

PASS=0; FAIL=0
admin()      { "$MYSQL" --defaults-extra-file="$ADMIN_CNF" --default-character-set=utf8mb4 -N -B "$TEST_DB" -e "$1" 2>&1; }
admin_file() { "$MYSQL" --defaults-extra-file="$ADMIN_CNF" --default-character-set=utf8mb4 "$TEST_DB" < "$1"; }
app()        { "$MYSQL" --defaults-extra-file="$APP_CNF"   --default-character-set=utf8mb4 -N -B "$TEST_DB" -e "$1" 2>&1; }
check() {   # check <id> <description> <expected> <actual>
    if [ "$3" == "$4" ]; then PASS=$((PASS+1)); echo "PASS  $1  $2";
    else FAIL=$((FAIL+1)); echo "FAIL  $1  $2"; echo "      expected: $3"; echo "      actual:   $4"; fi
}
check_error() {   # check_error <id> <description> <error code> <output>
    if echo "$4" | grep -q "ERROR $3"; then PASS=$((PASS+1)); echo "PASS  $1  $2 (ERROR $3)";
    else FAIL=$((FAIL+1)); echo "FAIL  $1  $2"; echo "      expected: ERROR $3"; echo "      actual:   $4"; fi
}
last_audit() { admin "SELECT $1 FROM audit_logs ORDER BY audit_id DESC LIMIT 1"; }
last_event() { admin "SELECT $1 FROM security_events ORDER BY event_id DESC LIMIT 1"; }
CTX() { echo "CALL sp_audit_set_context($1, 'req-test-$2', '10.10.0.$1');"; }

echo "== ClaimShield audit test run: $(date -u '+%Y-%m-%d %H:%M:%S') UTC"
echo "== Server: $("$MYSQL" --defaults-extra-file="$ADMIN_CNF" -N -B -e 'SELECT VERSION()')  Database: $TEST_DB"
echo

# ---------------------------------------------------------------------------
echo "-- Setup (Asaad's Phase 2A schema + seeds, then the audit layer)"
"$MYSQL" --defaults-extra-file="$ADMIN_CNF" -e "DROP DATABASE IF EXISTS \`$TEST_DB\`; CREATE DATABASE \`$TEST_DB\` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;" || exit 1
admin_file "$ROOT/database/schema.sql"                        || { echo "schema.sql failed"; exit 1; }
admin_file "$ROOT/database/seeds.sql"                         || { echo "seeds.sql failed"; exit 1; }
admin_file "$ROOT/database/audit/audit_schema.sql" >/dev/null || { echo "audit_schema.sql failed"; exit 1; }
admin_file "$ROOT/database/audit/audit_triggers.sql"          || { echo "audit_triggers.sql failed"; exit 1; }
# Test-only application account must be provisioned separately.
# Never place credentials in SQL passed through mysql -e.
# Test account credentials are loaded from the private APP_CNF option file.
# Grant permissions only on the disposable test database.
admin "GRANT SELECT, INSERT, UPDATE ON users TO 'claimshield_app'@'localhost';
       GRANT SELECT ON roles TO 'claimshield_app'@'localhost';
       GRANT SELECT, INSERT, UPDATE ON user_roles TO 'claimshield_app'@'localhost';
       GRANT SELECT, INSERT, UPDATE ON customers TO 'claimshield_app'@'localhost';
       GRANT SELECT ON policies TO 'claimshield_app'@'localhost';
       GRANT SELECT ON claim_statuses TO 'claimshield_app'@'localhost';
       GRANT SELECT, INSERT, UPDATE ON claims TO 'claimshield_app'@'localhost';
       GRANT SELECT, INSERT, UPDATE ON claim_assignments TO 'claimshield_app'@'localhost';
       GRANT SELECT, INSERT, UPDATE ON claim_assessments TO 'claimshield_app'@'localhost';
       GRANT SELECT, INSERT, UPDATE, DELETE ON claim_documents TO 'claimshield_app'@'localhost';" >/dev/null

if ! app "SELECT 1;" >/dev/null 2>&1; then
    echo "ERROR: claimshield_app cannot connect to the test database." >&2
    exit 1
fi

admin_file "$ROOT/database/audit/audit_app_grants.sql"        || { echo "audit_app_grants.sql failed"; exit 1; }
check S01 "seeds loaded before the audit layer: audit tables start empty" "0" "$(admin "SELECT (SELECT COUNT(*) FROM audit_logs) + (SELECT COUNT(*) FROM security_events)")"
check S02 "34 triggers installed" "34" "$(admin "SELECT COUNT(*) FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA = DATABASE()")"
echo
# Seed actors: 11 Alice (CUSTOMER, customer 101), 21 Jordan (ADJUSTER, assigned to claim 302),
#              31 Morgan (MANAGER), 41 Taylor (ADMIN), 61 Avery (pending, no role)

# ---------------------------------------------------------------------------
echo "-- A. Authorized actions produce the expected business audit records"

OUT=$(app "$(CTX 11 a01) INSERT INTO claims (claim_number, policy_id, customer_id, status_id, incident_date, submitted_at, claim_type, description, claimed_amount, currency_code)
           VALUES ('CLM-TEST-AUDIT-1', 201, 101, 1, '2026-11-20', UTC_TIMESTAMP(6), 'Water damage', 'Synthetic claim: fictional kitchen leak.', 2500.00, 'USD');
           SELECT LAST_INSERT_ID() = (SELECT MAX(claim_id) FROM claims);")
check A01 "customer claim submission: LAST_INSERT_ID() still returns the new claim id" "1" "$OUT"
NEWCLAIM=$(admin "SELECT claim_id FROM claims WHERE claim_number = 'CLM-TEST-AUDIT-1'")
check A02 "CLAIM_CREATED row with verified actor, role and context" \
      "CLAIM_CREATED	INSERT	claims	$NEWCLAIM	11	CUSTOMER	TRUSTED	req-test-a01	10.10.0.11" \
      "$(last_audit "event_type, operation, table_name, claim_id, actor_user_id, actor_role_code, context_status, request_id, source_ip")"
check A03 "claim description redacted (listed, value not stored)" '["description"]	0	2500.00' \
      "$(last_audit "redacted_fields, JSON_CONTAINS_PATH(new_values, 'one', '$.description'), JSON_EXTRACT(new_values, '$.claimed_amount')")"

app "$(CTX 31 a04) UPDATE claims SET status_id = 2, row_version = row_version + 1 WHERE claim_id = 301;" >/dev/null
check A04 "manager status change -> CLAIM_STATUS_CHANGED with old/new status codes" \
      'CLAIM_STATUS_CHANGED	31	MANAGER	["status_id"]	"SUBMITTED"	"UNDER_REVIEW"' \
      "$(last_audit "event_type, actor_user_id, actor_role_code, changed_fields, JSON_EXTRACT(old_values,'$.status_code'), JSON_EXTRACT(new_values,'$.status_code')")"

BEFORE=$(admin "SELECT COUNT(*) FROM audit_logs")
app "$(CTX 31 a05) UPDATE claims SET row_version = row_version + 1 WHERE claim_id = 301;" >/dev/null
check A05 "technical-only update (row_version) creates no audit row" "$BEFORE" "$(admin "SELECT COUNT(*) FROM audit_logs")"

app "$(CTX 21 a06) INSERT INTO claim_assessments (claim_id, assignment_id, assessor_user_id, assessment_version, findings, recommended_decision, recommended_amount)
     VALUES (302, 501, 21, 1, 'Synthetic findings: inspected the fictional window.', 'APPROVE', 45000.00);" >/dev/null
check A06 "adjuster assessment -> ASSESSMENT_RECORDED, findings redacted, claimed amount captured" \
      'ASSESSMENT_RECORDED	21	ADJUSTER	["findings"]	45000.00	2500.00' \
      "$(last_audit "event_type, actor_user_id, actor_role_code, redacted_fields, JSON_EXTRACT(new_values,'$.recommended_amount'), JSON_EXTRACT(new_values,'$.claim_claimed_amount')")"

app "$(CTX 21 a07) UPDATE claim_assessments SET recommended_amount = 60000.00 WHERE claim_id = 302 AND assessment_version = 1;" >/dev/null
check A07 "assessment modification -> ASSESSMENT_MODIFIED audit row" "ASSESSMENT_MODIFIED	[\"recommended_amount\"]" "$(last_audit "event_type, changed_fields")"
check A08 "... and a HIGH DATA_INTEGRITY security event linked to it" \
      "DATABASE	ASSESSMENT_MODIFIED	DATA_INTEGRITY	HIGH	DETECTED	21	1" \
      "$(last_event "source, event_type, category, severity, outcome, user_id, related_audit_id = (SELECT MAX(audit_id) FROM audit_logs)")"

app "$(CTX 11 a09) UPDATE customers SET phone = '+15550100777' WHERE customer_id = 101;" >/dev/null
check A09 "customer phone change: field listed and redacted, no values stored" \
      'CUSTOMER_UPDATED	["phone"]	["phone"]	1	1' \
      "$(last_audit "event_type, changed_fields, redacted_fields, old_values IS NULL, new_values IS NULL")"
check A10 "phone number appears nowhere in the audit tables" "0" \
      "$(admin "SELECT COUNT(*) FROM audit_logs WHERE CONCAT_WS(' ', old_values, new_values) LIKE '%5550100777%'")"

app "$(CTX 11 a11) UPDATE users SET password_hash = '\$2y\$12\$TESTONLYnewHASHforAUDITtestsXXXXXXXXXXXXXXXXXXXXXXXXXX' WHERE user_id = 11;" >/dev/null
check A11 "password change -> PASSWORD_CHANGED, password_hash redacted" 'PASSWORD_CHANGED	["password_hash"]	["password_hash"]	1' \
      "$(last_audit "event_type, changed_fields, redacted_fields, new_values IS NULL")"
check A12 "no password hash (\$2y\$) stored anywhere in audit_logs or security_events" "0" \
      "$(admin "SELECT (SELECT COUNT(*) FROM audit_logs WHERE CONCAT_WS(' ', old_values, new_values) LIKE '%\$2y\$%')
                     + (SELECT COUNT(*) FROM security_events WHERE CAST(details AS CHAR) LIKE '%\$2y\$%')")"
check A13 "... and a PASSWORD_CHANGED security event for the account" "PASSWORD_CHANGED	WARNING	11	11" \
      "$(last_event "event_type, severity, user_id, target_user_id")"

app "$(CTX 41 a14) INSERT INTO users (email, password_hash, account_status) VALUES ('new.admin.test@example.invalid', '\$2y\$12\$TESTONLYfakeHASH', 'pending');" >/dev/null
check A14 "admin creates a user -> USER_CREATED, e-mail and hash redacted" 'USER_CREATED	41	ADMIN	["email", "password_hash"]' \
      "$(last_audit "event_type, actor_user_id, actor_role_code, redacted_fields")"

app "$(CTX 41 a15) INSERT INTO user_roles (user_id, role_id, assigned_by_user_id, assigned_at) VALUES (61, 2, 41, UTC_TIMESTAMP(6));" >/dev/null
check A15 "admin assigns ADJUSTER role -> ROLE_ASSIGNED audit row with role code" '"ADJUSTER"	41' \
      "$(last_audit "JSON_EXTRACT(new_values,'$.role_code'), actor_user_id")"
check A16 "... and a HIGH ACCOUNT_ADMIN security event" "ROLE_ASSIGNED	ACCOUNT_ADMIN	HIGH	41	61" \
      "$(last_event "event_type, category, severity, user_id, target_user_id")"

NEWUSER=$(admin "SELECT user_id FROM users WHERE email = 'new.admin.test@example.invalid'")
app "$(CTX 41 a17) INSERT INTO user_roles (user_id, role_id, assigned_by_user_id, assigned_at) VALUES ($NEWUSER, 4, 41, UTC_TIMESTAMP(6));" >/dev/null
check A17 "ADMIN role assignment is CRITICAL" "ROLE_ASSIGNED	CRITICAL" "$(last_event "event_type, severity")"

app "$(CTX 41 a18) UPDATE user_roles SET revoked_at = UTC_TIMESTAMP(6) WHERE user_id = 61 AND revoked_at IS NULL;" >/dev/null
check A18 "role revocation -> ROLE_REVOKED audit + security event" "ROLE_REVOKED	ROLE_REVOKED" \
      "$(admin "SELECT (SELECT event_type FROM audit_logs ORDER BY audit_id DESC LIMIT 1), (SELECT event_type FROM security_events ORDER BY event_id DESC LIMIT 1)")"

app "$(CTX 41 a19) UPDATE users SET account_status = 'locked' WHERE user_id = 22;" >/dev/null
check A19 "account lock by admin -> ACCOUNT_STATUS_CHANGED with old/new status" "ACCOUNT_STATUS_CHANGED	HIGH	\"active\"	\"locked\"" \
      "$(last_event "event_type, severity, JSON_EXTRACT(details,'$.old_status'), JSON_EXTRACT(details,'$.new_status')")"

app "$(CTX 11 a20) INSERT INTO claim_documents (claim_id, uploaded_by_user_id, storage_key, original_filename, detected_mime_type, file_size_bytes, sha256_hash, uploaded_at)
     VALUES ($NEWCLAIM, 11, 'demo/claims/test/opaque-audit01', 'alice-demo-kitchen.jpg', 'image/jpeg', 20480, SHA2('fictional-document-T', 256), UTC_TIMESTAMP(6));" >/dev/null
check A20 "document upload -> DOCUMENT_UPLOADED, storage key and file name redacted" "DOCUMENT_UPLOADED	$NEWCLAIM	[\"storage_key\", \"original_filename\"]	0" \
      "$(last_audit "event_type, claim_id, redacted_fields, JSON_CONTAINS_PATH(new_values,'one','$.original_filename')")"
app "$(CTX 11 a21) UPDATE claim_documents SET deleted_at = UTC_TIMESTAMP(6) WHERE storage_key = 'demo/claims/test/opaque-audit01';" >/dev/null
check A21 "soft delete -> DOCUMENT_DELETED" "DOCUMENT_DELETED" "$(last_audit event_type)"
app "$(CTX 31 a22) DELETE FROM claim_documents WHERE storage_key = 'demo/claims/test/opaque-audit01';" >/dev/null
check A22 "hard delete -> DOCUMENT_PURGED audit row and RECORD_HARD_DELETED event" "DOCUMENT_PURGED	RECORD_HARD_DELETED	HIGH" \
      "$(admin "SELECT (SELECT event_type FROM audit_logs ORDER BY audit_id DESC LIMIT 1), (SELECT event_type FROM security_events ORDER BY event_id DESC LIMIT 1), (SELECT severity FROM security_events ORDER BY event_id DESC LIMIT 1)")"
echo

# ---------------------------------------------------------------------------
echo "-- B. Context trust: identity is only taken from the application account"

admin "SET @cs_audit_user_id = 31; UPDATE claims SET status_id = 4 WHERE claim_id = 302;" >/dev/null
check B01 "admin console change with forged context -> UNTRUSTED, no actor, claimed id kept" \
      "UNTRUSTED	NULL	31" \
      "$(last_audit "context_status, IFNULL(actor_user_id,'NULL'), claimed_actor_user_id")"
check B02 "... and a HIGH DATA_CHANGE_WITHOUT_APP_CONTEXT event" "DATA_CHANGE_WITHOUT_APP_CONTEXT	HIGH	CONTEXT_UNTRUSTED" \
      "$(last_event "event_type, severity, reason_code")"

app "CALL sp_audit_set_context(999, 'req-test-b03', '10.10.0.99'); UPDATE claims SET claim_type = 'Water leak' WHERE claim_id = 301;" >/dev/null
check B03 "application context with unknown user -> INVALID + WARNING event" "INVALID	999	DATA_CHANGE_WITHOUT_APP_CONTEXT	WARNING" \
      "$(admin "SELECT a.context_status, a.claimed_actor_user_id, s.event_type, s.severity
                  FROM (SELECT * FROM audit_logs ORDER BY audit_id DESC LIMIT 1) a
                  JOIN security_events s ON s.related_audit_id = a.audit_id")"

app "CALL sp_audit_clear_context(); UPDATE claims SET claim_type = 'Water damage' WHERE claim_id = 301;" >/dev/null
check B04 "no context (e.g. forgotten sp_audit_set_context) -> MISSING" "MISSING" "$(last_audit context_status)"
echo

# ---------------------------------------------------------------------------
echo "-- C. Application security events (sp_record_security_event)"

for i in 1 2 3 4 5 6; do
  app "CALL sp_record_security_event('LOGIN_FAILURE', NULL, NULL, '  Alice.Customer@Example.INVALID ', NULL, NULL, 'BAD_PASSWORD', 401, 'POST', '/login', '10.66.0.66', 'curl/8.0', 'req-test-c01-$i', NULL);" >/dev/null
done
app "CALL sp_record_security_event('LOGIN_SUCCESS', 11, NULL, 'alice.customer@example.invalid', NULL, NULL, NULL, 302, 'POST', '/login', '10.66.0.66', 'curl/8.0', 'req-test-c01-ok', NULL);" >/dev/null
for who in bob.customer@example.invalid ghost.one@example.invalid; do
  app "CALL sp_record_security_event('LOGIN_FAILURE', NULL, NULL, '$who', NULL, NULL, 'BAD_PASSWORD', 401, 'POST', '/login', '10.66.0.66', 'curl/8.0', NULL, NULL);" >/dev/null
done
check C01 "login failures recorded with AUTHENTICATION/WARNING/FAILURE" "8	AUTHENTICATION	WARNING	FAILURE" \
      "$(admin "SELECT COUNT(*), MIN(category), MIN(severity), MIN(outcome) FROM security_events WHERE event_type = 'LOGIN_FAILURE'")"
check C02 "identifier normalized and stored only as SHA-256" "6" \
      "$(admin "SELECT COUNT(*) FROM security_events WHERE event_type = 'LOGIN_FAILURE' AND attempted_identifier_hash = SHA2('alice.customer@example.invalid', 256)")"
check C03 "raw login identifiers stored nowhere" "0" \
      "$(admin "SELECT COUNT(*) FROM security_events WHERE CONCAT_WS(' ', request_path, user_agent, details, reason_code) LIKE '%example.invalid%'")"

app "CALL sp_record_security_event('ACCESS_DENIED', 11, NULL, NULL, 'claim', 303, 'NOT_OWNER', 403, 'GET', '/claims/303?token=abc123#top', '10.10.0.11', NULL, 'req-test-c04', JSON_OBJECT('password', 'oops'));" >/dev/null
check C04 "query string removed from request_path, secret-looking details redacted" '/claims/303	{"details_redacted": true}	CUSTOMER	WARNING	DENIED' \
      "$(last_event "request_path, details, user_role_code, severity, outcome")"

app "CALL sp_record_security_event('ACCESS_DENIED', 41, NULL, NULL, 'claim', 302, 'ROLE_NOT_PERMITTED', 403, 'GET', '/claims/302', '10.10.0.41', NULL, 'req-test-c05', NULL);" >/dev/null
check C05 "ADMIN denied on claim data is escalated to HIGH" "ADMIN	HIGH" "$(last_event "user_role_code, severity")"

for i in 1 2 3; do
  app "CALL sp_record_security_event('ACCESS_DENIED', 21, NULL, NULL, 'claim', 303, 'NOT_ASSIGNED', 403, 'GET', '/claims/303', '10.10.0.21', NULL, NULL, JSON_OBJECT('attempt', $i));" >/dev/null
done
check C06 "adjuster denials on a claim reassigned to someone else are recorded" "3" \
      "$(admin "SELECT COUNT(*) FROM security_events WHERE user_id = 21 AND reason_code = 'NOT_ASSIGNED'")"

OUT=$(app "CALL sp_record_security_event('ROLE_ASSIGNED', 41, 11, NULL, 'role', 4, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL);")
check_error C07 "application cannot forge database-only events (ROLE_ASSIGNED)" 1644 "$OUT"
OUT=$(app "CALL sp_record_security_event('MADE_UP_EVENT', NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL);")
check_error C08 "unknown event types are rejected" 1644 "$OUT"

app "CALL sp_record_security_event('LOGIN_FAILURE', 424242, NULL, 'ghost.two@example.invalid', NULL, NULL, 'BAD_PASSWORD', 401, 'POST', '/login', '10.66.0.67', NULL, NULL, NULL);" >/dev/null
check C09 "unknown user id is not stored as a reference (no FK error)" "NULL" "$(last_event "IFNULL(user_id, 'NULL')")"
echo

# ---------------------------------------------------------------------------
echo "-- D. Aborted transactions"
A_BEFORE=$(admin "SELECT COUNT(*) FROM audit_logs"); S_BEFORE=$(admin "SELECT COUNT(*) FROM security_events")
app "$(CTX 21 d01) START TRANSACTION;
     UPDATE claims SET status_id = 4 WHERE claim_id = 301;
     ROLLBACK;
     CALL sp_record_security_event('INVALID_WORKFLOW_ACTION', 21, NULL, NULL, 'claim', 301, 'ROLE_CANNOT_DECIDE', 403, 'POST', '/claims/301/approve', '10.10.0.21', NULL, 'req-test-d01', NULL);" >/dev/null
check D01 "rolled-back change leaves no audit row (the change never happened)" "$A_BEFORE" "$(admin "SELECT COUNT(*) FROM audit_logs")"
check D02 "security event written after ROLLBACK is kept" "$((S_BEFORE+1))	INVALID_WORKFLOW_ACTION" \
      "$(admin "SELECT COUNT(*), (SELECT event_type FROM security_events ORDER BY event_id DESC LIMIT 1) FROM security_events")"
S_BEFORE=$(admin "SELECT COUNT(*) FROM security_events")
app "START TRANSACTION;
     CALL sp_record_security_event('ACCESS_DENIED', 21, NULL, NULL, 'claim', 303, 'NOT_ASSIGNED', 403, 'GET', '/claims/303', '10.10.0.21', NULL, 'req-test-d03', NULL);
     ROLLBACK;" >/dev/null
check D03 "security event written INSIDE a rolled-back transaction is lost (why PHP must log after ROLLBACK)" "$S_BEFORE" \
      "$(admin "SELECT COUNT(*) FROM security_events")"
echo

# ---------------------------------------------------------------------------
echo "-- E. Protection of the audit tables"
check_error E01 "app cannot INSERT into audit_logs"         1142 "$(app "INSERT INTO audit_logs (occurred_at, event_type, operation, table_name, context_status, db_account, connection_id) VALUES (NOW(), 'CLAIM_UPDATED', 'UPDATE', 'claims', 'TRUSTED', 'x', 1);")"
check_error E02 "app cannot INSERT into security_events"    1142 "$(app "INSERT INTO security_events (occurred_at, source, event_type, category, severity, outcome, db_account) VALUES (NOW(), 'APPLICATION', 'LOGOUT', 'AUTHENTICATION', 'INFO', 'SUCCESS', 'x');")"
check_error E03 "app cannot UPDATE audit_logs"              1142 "$(app "UPDATE audit_logs SET actor_user_id = NULL;")"
check_error E04 "app cannot DELETE from security_events"    1142 "$(app "DELETE FROM security_events;")"
check_error E05 "app cannot TRUNCATE audit_logs"            1142 "$(app "TRUNCATE TABLE audit_logs;")"
check_error E06 "app cannot read audit_logs directly"       1142 "$(app "SELECT COUNT(*) FROM audit_logs;")"
check_error E07 "app cannot call internal writer sp_audit_write" 1370 "$(app "CALL sp_audit_write('CLAIM_UPDATED','UPDATE','claims',1,1,NULL,NULL,NULL,NULL,@x);")"
check_error E08 "app cannot drop the audit triggers"        1142 "$(app "DROP TRIGGER trg_audit_claims_au;")"
check_error E09 "app cannot read administrator dashboard" 1142 "$(app "SELECT COUNT(*) FROM v_security_dashboard;")"
check_error E10 "even an administrator cannot UPDATE audit_logs"              1644 "$(admin "UPDATE audit_logs SET actor_user_id = NULL WHERE audit_id = 1;")"
check_error E11 "even an administrator cannot DELETE recent audit_logs rows"  1644 "$(admin "DELETE FROM audit_logs WHERE audit_id = 1;")"
check_error E12 "even an administrator cannot DELETE recent security_events"  1644 "$(admin "DELETE FROM security_events WHERE event_id = 1;")"
check E13 "app account holds no table privilege on audit_logs/security_events" "0" \
      "$(admin "SELECT COUNT(*) FROM information_schema.TABLE_PRIVILEGES WHERE GRANTEE = \"'claimshield_app'@'localhost'\" AND TABLE_SCHEMA = DATABASE() AND TABLE_NAME IN ('audit_logs','security_events')")"
echo

# ---------------------------------------------------------------------------
echo "-- F. Investigation queries"
"$MYSQL" --defaults-extra-file="$ADMIN_CNF" --default-character-set=utf8mb4 -t "$TEST_DB" \
    < "$ROOT/database/audit/investigation_queries.sql" > "${TMPDIR:-/tmp}/cs_invest_out.txt" 2>&1
RC=$?
check F00 "investigation_queries.sql runs without error" "0" "$RC"
section() { awk -v s="$1" '/\| Q[0-9]/{on = index($0, s) > 0} on' "${TMPDIR:-/tmp}/cs_invest_out.txt"; }
check F01 "Q01 detects brute force on Alice's identifier" "1" "$(section 'Q01 ' | grep -c 'unknown:')"
check F02 "Q02 detects spraying from 10.66.0.66" "1" "$(section 'Q02 ' | grep -c '10.66.0.66')"
check F03 "Q03 flags Alice's success after 6 failures" "1" "$(section 'Q03 ' | grep -c '10.66.0.66')"
check F05 "Q05 flags the adjuster's repeated denials" "1" "$(section 'Q05 ' | grep -cE '\|\s+21 \| ADJUSTER')"
check F06 "Q06 lists the ADMIN's attempt on claim data" "1" "$(section 'Q06 ' | grep -c 'ROLE_NOT_PERMITTED')"
check F07 "Q07 lists the 3 attempts on a claim not assigned to the adjuster" "3" "$(section 'Q07 ' | grep -c 'NOT_ASSIGNED')"
check F09 "Q09 lists 3 role changes" "3" "$(section 'Q09 ' | grep -cE 'ROLE_(ASSIGNED|REVOKED)')"
check F10 "Q10 flags the ADMIN-role assignment" "1" "$(section 'Q10 ' | grep -c 'CRITICAL')"
check F12b "Q12b flags the assessment far above the claimed amount" "2" "$(section 'Q12b' | grep -cE '45000.00|60000.00')"
check F12c "Q12c flags the approval made outside the app (no manager actor)" "1" "$(section 'Q12c' | grep -c '| APPROVED ')"
check F12d "Q12d lists the modified assessment and the hard delete" "2" "$(section 'Q12d' | grep -cE 'ASSESSMENT_MODIFIED|RECORD_HARD_DELETED')"
check F14 "Q14 lists the 3 changes without trusted context" "3" "$(section 'Q14' | grep -cE 'UNTRUSTED|INVALID|MISSING')"
OUT=$( { echo "SET @investigate_user_id = 21;"; sed -n '/^SET @now/,/^SET @investigate_to/p' "$ROOT/database/audit/investigation_queries.sql" | grep -v investigate_user_id; sed -n '/^SELECT .Q16/,$p' "$ROOT/database/audit/investigation_queries.sql"; } \
      | "$MYSQL" --defaults-extra-file="$ADMIN_CNF" -N -B "$TEST_DB" 2>&1 | grep -c -E 'audit_logs|security_events')
check F16 "Q16 timeline for adjuster 21 merges both tables (5 events + 2 audit rows)" "7" "$OUT"
echo

echo "== Investigation query output"
cat "${TMPDIR:-/tmp}/cs_invest_out.txt"
echo
echo "== RESULT: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
