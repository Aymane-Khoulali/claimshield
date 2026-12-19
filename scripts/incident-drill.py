"""Isolated HTTP security incident and evidence-based investigation."""
import http.cookiejar
import os
import pathlib
import re
import secrets
import subprocess
import urllib.error
import urllib.parse
import urllib.request

database = os.environ["DB_NAME"]
if not re.fullmatch(r"[A-Za-z0-9_]+_test", database):
    raise SystemExit("Incident requires a disposable database.")
claim = int(os.environ["INCIDENT_CLAIM_ID"])
base = os.environ.get("BASE_URL", "http://127.0.0.1:18300")
if urllib.parse.urlsplit(base).hostname != "127.0.0.1":
    raise SystemExit("Incident HTTP target must be loopback.")
password = os.environ["CLAIMSHIELD_DEMO_PASSWORD"]
admin_options = os.environ["ADMIN_CNF"]
investigator_options = os.environ["INVESTIGATOR_CNF"]


def sql(query, options=investigator_options):
    return subprocess.check_output(
        ["mysql", f"--defaults-extra-file={options}", "-N", "-B", database, "-e", query],
        text=True,
    ).strip()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def session():
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()), NoRedirect())


def request(client, path, expected, data=None):
    body = urllib.parse.urlencode(data).encode() if data is not None else None
    try:
        response = client.open(urllib.request.Request(base + path, body), timeout=10)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        content = response.read().decode(errors="replace")
        if response.code != expected:
            raise RuntimeError(f"{path}: expected {expected}, got {response.code}")
    return content


def token(client, path):
    page = request(client, path, 200)
    match = re.search(r'name="csrf_token"\s+value="([a-f0-9]{64})"', page)
    if not match:
        raise RuntimeError("Missing CSRF token.")
    return match.group(1)


def login(client, email, secret, status):
    request(client, "/login", status,
            {"csrf_token": token(client, "/login"), "email": email, "password": secret})


start_event = int(sql("SELECT COALESCE(MAX(event_id),0) FROM security_events"))
start_audit = int(sql("SELECT COALESCE(MAX(audit_id),0) FROM audit_logs"))
original = sql(f"SELECT claimed_amount FROM claims WHERE claim_id={claim}")
if not re.fullmatch(r"\d+\.\d{2}", original):
    raise SystemExit("Synthetic claim missing.")

admin = session()
login(admin, "taylor.admin@example.invalid", password, 303)
email = "incident-" + secrets.token_hex(5) + "@example.invalid"
secret = "A!a1" + secrets.token_urlsafe(20)
request(admin, "/admin/users/create", 303,
        {"csrf_token": token(admin, "/admin/users"), "email": email, "password": secret, "role": "ADJUSTER"})
actor = int(sql(f"SELECT user_id FROM users WHERE email='{email}'", admin_options))
suspect = session()
for _ in range(3):
    login(suspect, email, "Incorrect-Password!", 200)
login(suspect, email, secret, 303)
for _ in range(3):
    request(suspect, f"/claims/detail?id={claim}", 403)
request(suspect, "/admin/users", 403)
request(suspect, "/claims/action", 403,
        {"csrf_token": token(suspect, "/dashboard"), "id": claim, "version": 1, "action": "decide", "decision": "APPROVED"})
print("PASS simulated compromise: three login failures, successful login, five unauthorized requests denied.")

# Privileged activity outside the application context, on this fictional claim only.
sql(f"UPDATE claims SET claimed_amount=claimed_amount+1 WHERE claim_id={claim}", admin_options)
try:
    assert sql(f"SELECT COUNT(*) FROM audit_logs WHERE audit_id>{start_audit} AND claim_id={claim} AND context_status<>'TRUSTED'") != "0"
    print("PASS direct privileged modification detected without trusted application context.")
finally:
    sql(f"UPDATE claims SET claimed_amount={original} WHERE claim_id={claim}", admin_options)
assert sql(f"SELECT claimed_amount FROM claims WHERE claim_id={claim}") == original
request(admin, "/admin/users", 303,
        {"csrf_token": token(admin, "/admin/users"), "id": actor, "role": "ADJUSTER", "status": "disabled"})
request(suspect, "/dashboard", 401)
login(session(), email, secret, 200)
login(session(), email, secret, 429)
print("PASS containment: disabled account, existing session invalidated, further login rate limited.")

# Evidence excludes raw credentials, login identifiers, user agents and details.
print("\nUTC timestamp | event | actor | resource | target | outcome")
print(sql(f"""
SELECT occurred_at,event_type,COALESCE(user_id,0),COALESCE(resource_type,''),COALESCE(resource_id,0),outcome
FROM security_events WHERE event_id>{start_event} ORDER BY occurred_at,event_id
"""))
print("\nUTC timestamp | audit ID | event | actor | claim | trust")
print(sql(f"""
SELECT occurred_at,audit_id,event_type,COALESCE(actor_user_id,0),COALESCE(claim_id,0),context_status
FROM audit_logs WHERE audit_id>{start_audit} ORDER BY occurred_at,audit_id
"""))
print(f"Incident scope: synthetic adjuster {actor}, claim {claim}; amount restored, unauthorized requests denied, account disabled.")
