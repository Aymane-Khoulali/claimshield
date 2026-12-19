#!/usr/bin/env bash
# ClaimShield | Phase 3 | End-to-end HTTP smoke test of the audit integration (disposable database only).
#
# Exercises the real front controller: login failure/success, 401/403, admin monitoring, logout,
# then lists the security events produced for this run (investigator account, read-only).
#
# Requires a running app (e.g. `php -S 127.0.0.1:8099 -t public`) whose .env points to the
# disposable database built by scripts/setup-audit-integration-db.sh, and fictional accounts
# whose test passwords you set yourself in that database. Secrets come from the environment only:
#   BASE_URL            default http://127.0.0.1:8099
#   ADMIN_EMAIL / ADMIN_PASSWORD        an ADMIN fixture account
#   CUSTOMER_EMAIL / CUSTOMER_PASSWORD  a CUSTOMER fixture account
#   INVESTIGATOR_CNF    private option file for claimshield_investigator (chmod 600)
#   TEST_DB             default claimshield_phase3_test
set -uo pipefail

BASE_URL="${BASE_URL:-http://127.0.0.1:8099}"
TEST_DB="${TEST_DB:-claimshield_phase3_test}"
MYSQL="${MYSQL:-mysql}"
: "${ADMIN_EMAIL:?}" "${ADMIN_PASSWORD:?}" "${CUSTOMER_EMAIL:?}" "${CUSTOMER_PASSWORD:?}" "${INVESTIGATOR_CNF:?}"

JAR="$(mktemp)"; trap 'rm -f "$JAR"' EXIT
PASS=0; FAIL=0
START="$("$MYSQL" --defaults-extra-file="$INVESTIGATOR_CNF" -N -B "$TEST_DB" -e 'SELECT COALESCE(MAX(event_id), 0) FROM security_events')"

code()  { curl -s -o /dev/null -w '%{http_code}' -b "$JAR" -c "$JAR" "$@"; }
csrf()  { curl -s -b "$JAR" -c "$JAR" "$BASE_URL$1" | tr -d '\n' | grep -o 'name="csrf_token"[[:space:]]*value="[a-f0-9]\{64\}"' | grep -o '[a-f0-9]\{64\}' | head -1; }
check() { if [ "$2" == "$3" ]; then PASS=$((PASS+1)); echo "PASS  $1 ($3)"; else FAIL=$((FAIL+1)); echo "FAIL  $1 expected $2, got $3"; fi; }
fresh() { : > "$JAR"; }

echo "== HTTP audit smoke test: $(date -u '+%Y-%m-%d %H:%M:%S') UTC against $BASE_URL"

fresh
check "H01 anonymous GET /dashboard"                 401 "$(code "$BASE_URL/dashboard")"
check "H02 anonymous GET /admin/security-events"     401 "$(code "$BASE_URL/admin/security-events")"
check "H03 POST /login with forged CSRF token"       403 "$(code -X POST --data-urlencode "csrf_token=$(printf 'a%.0s' {1..64})" --data-urlencode "email=$CUSTOMER_EMAIL" --data-urlencode "password=x" "$BASE_URL/login")"
TOKEN="$(csrf /login)"
check "H04 POST /login wrong password (generic page)" 200 "$(code -X POST --data-urlencode "csrf_token=$TOKEN" --data-urlencode "email=$CUSTOMER_EMAIL" --data-urlencode "password=wrong-password" "$BASE_URL/login")"
TOKEN="$(csrf /login)"
check "H05 POST /login customer"                     303 "$(code -X POST --data-urlencode "csrf_token=$TOKEN" --data-urlencode "email=$CUSTOMER_EMAIL" --data-urlencode "password=$CUSTOMER_PASSWORD" "$BASE_URL/login")"
check "H06 customer GET /admin/security-events"      403 "$(code "$BASE_URL/admin/security-events")"
check "H07 customer GET /admin/security-events?severity=bad" 403 "$(code "$BASE_URL/admin/security-events?severity=bad")"
TOKEN="$(csrf /dashboard)"
check "H08 POST /logout customer"                    303 "$(code -X POST --data-urlencode "csrf_token=$TOKEN" "$BASE_URL/logout")"

fresh
TOKEN="$(csrf /login)"
check "H09 POST /login admin"                        303 "$(code -X POST --data-urlencode "csrf_token=$TOKEN" --data-urlencode "email=$ADMIN_EMAIL" --data-urlencode "password=$ADMIN_PASSWORD" "$BASE_URL/login")"
check "H10 admin GET /admin/security-events"         200 "$(code "$BASE_URL/admin/security-events?severity=WARNING&limit=5")"
check "H11 admin GET /admin/security-events?severity=bad" 400 "$(code "$BASE_URL/admin/security-events?severity=bad")"
BODY="$(curl -s -b "$JAR" "$BASE_URL/admin/security-events?limit=100")"
check "H12 dashboard JSON exposes no identifier hash, user agent or details" 0 \
      "$(echo "$BODY" | grep -c -E 'attempted_identifier_hash|user_agent|"details"|example\.invalid')"
TOKEN="$(csrf /dashboard)"
check "H13 POST /logout admin"                       303 "$(code -X POST --data-urlencode "csrf_token=$TOKEN" "$BASE_URL/logout")"

echo
echo "== Security events recorded during this run (investigator view)"
"$MYSQL" --defaults-extra-file="$INVESTIGATOR_CNF" -t "$TEST_DB" -e "
    SELECT event_id, event_type, severity, outcome, user_id, user_role_code AS role,
           resource_type, reason_code, http_status, request_path,
           IF(attempted_identifier_hash IS NULL, '', 'sha256') AS identifier
      FROM security_events WHERE event_id > $START ORDER BY event_id"

EXPECTED="UNAUTHENTICATED_ACCESS UNAUTHENTICATED_ACCESS CSRF_VALIDATION_FAILED LOGIN_FAILURE LOGIN_SUCCESS ACCESS_DENIED ACCESS_DENIED LOGOUT LOGIN_SUCCESS SECURITY_DASHBOARD_VIEWED SECURITY_DASHBOARD_VIEWED LOGOUT"
ACTUAL="$("$MYSQL" --defaults-extra-file="$INVESTIGATOR_CNF" -N -B "$TEST_DB" -e "SELECT GROUP_CONCAT(event_type ORDER BY event_id SEPARATOR ' ') FROM security_events WHERE event_id > $START")"
check "H14 expected security event sequence" "$EXPECTED" "$ACTUAL"
check "H15 raw e-mail stored nowhere" 0 "$("$MYSQL" --defaults-extra-file="$INVESTIGATOR_CNF" -N -B "$TEST_DB" -e "
    SELECT COUNT(*) FROM security_events WHERE event_id > $START
       AND CONCAT_WS(' ', request_path, user_agent, details, reason_code) LIKE '%example.invalid%'")"
echo
echo "== RESULT: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
