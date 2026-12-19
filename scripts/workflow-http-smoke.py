"""Run a fictional customer-to-manager workflow against a disposable loopback demo."""
import http.cookiejar
import os
import re
import secrets
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser

base = os.environ.get("BASE_URL", "http://127.0.0.1:8099")
database = os.environ["DB_NAME"]
if urllib.parse.urlsplit(base).hostname != "127.0.0.1" or not re.fullmatch(r"[A-Za-z0-9_]+_test", database):
    raise SystemExit("A disposable loopback demo is required.")
password = os.environ["CLAIMSHIELD_DEMO_PASSWORD"]
options = os.environ["ADMIN_CNF"]


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Inputs(HTMLParser):
    def __init__(self, page):
        super().__init__()
        self.values = {}
        self.feed(page.decode())

    def handle_starttag(self, tag, attrs):
        if tag == "input":
            attrs = dict(attrs)
            if "name" in attrs and "value" in attrs:
                self.values[attrs["name"]] = attrs["value"]


def session():
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()), NoRedirect())


def sql(query):
    return subprocess.check_output(
        ["mysql", f"--defaults-extra-file={options}", "-N", "-B", database, "-e", query], text=True
    ).strip()


def call(client, path, status, label=None, data=None, document=None):
    headers = {}
    body = None
    if document is not None:
        boundary = secrets.token_hex(16)
        parts = []
        for key, value in data.items():
            parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{key}"\r\n\r\n{value}\r\n'.encode())
        parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="document"; filename="validation.pdf"\r\nContent-Type: application/pdf\r\n\r\n'.encode() + document + b'\r\n')
        parts.append(f'--{boundary}--\r\n'.encode())
        body = b"".join(parts)
        headers["Content-Type"] = "multipart/form-data; boundary=" + boundary
    elif data is not None:
        body = urllib.parse.urlencode(data).encode()
    try:
        response = client.open(urllib.request.Request(base + path, body, headers), timeout=10)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        payload = response.read()
        if response.code != status:
            raise RuntimeError(f"{label or path}: expected {status}, got {response.code}")
    if label:
        print(f"PASS {label}: {status}")
    return payload


def fields(client, path):
    return Inputs(call(client, path, 200)).values


def login(name):
    client = session()
    call(client, "/login", 303, f"login {name}", {
        "csrf_token": fields(client, "/login")["csrf_token"],
        "email": name + "@example.invalid", "password": password,
    })
    return client


def action(client, action_name, **data):
    f = fields(client, path)
    call(client, "/claims/action", 303, action_name, dict(data, csrf_token=f["csrf_token"], id=claim, version=f["version"], action=action_name))


call(session(), "/claims", 401, "anonymous claims denied")
alice = login("alice.customer")
bob = login("bob.customer")
manager = login("morgan.manager")
jordan = login("jordan.adjuster")
casey = login("casey.adjuster")
admin = login("taylor.admin")
call(alice, "/policies", 200, "customer policies")
result = call(alice, "/claims", 201, "submit claim", {
    "csrf_token": fields(alice, "/claims/new")["csrf_token"], "policy_id": 201,
    "incident_date": "2026-11-02", "claim_type": "Water damage",
    "description": "Workflow smoke synthetic claim <script>alert(1)</script>", "claimed_amount": "425.50",
})
claim = int(re.search(rb"/claims/detail\?id=(\d+)", result).group(1))
assert sql(f"SELECT COUNT(*) FROM claims WHERE claim_id={claim} AND description='Workflow smoke synthetic claim <script>alert(1)</script>'") == "1"
path = f"/claims/detail?id={claim}"
detail = call(alice, path, 200, "owner claim detail")
assert b"&lt;script&gt;alert(1)&lt;/script&gt;" in detail and b"<script>alert(1)</script>" not in detail
print("PASS untrusted claim description escaped")
call(bob, path, 403, "cross-customer claim denied")
call(jordan, path, 403, "unassigned adjuster denied")
call(admin, path, 403, "administrator claim denied")
pdf = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n"
call(alice, "/claims/document", 303, "upload evidence", {
    "csrf_token": fields(alice, path)["csrf_token"], "id": claim,
}, document=pdf)
doc = int(sql(f"SELECT MAX(document_id) FROM claim_documents WHERE claim_id={claim}"))
document_path = f"/claims/document?id={claim}&document_id={doc}"
assert call(alice, document_path, 200, "download own evidence") == pdf
call(bob, document_path, 403, "cross-customer document denied")
action(manager, "assign", adjuster_id=21)
call(jordan, path, 200, "assigned adjuster claim")
assert call(jordan, document_path, 200, "assigned adjuster document") == pdf
action(jordan, "assess", findings="Inspection completed", recommendation="APPROVE", recommended_amount="400.00")
action(manager, "assign", adjuster_id=22)
call(jordan, path, 403, "former adjuster claim denied")
call(jordan, document_path, 403, "former adjuster document denied")
action(casey, "assess", findings="Reinspection completed", recommendation="APPROVE", recommended_amount="390.00")
action(manager, "decide", decision="APPROVED")
assert b"APPROVED" in call(alice, path, 200, "customer sees final decision")
assert sql(f"SELECT s.status_code FROM claims c JOIN claim_statuses s ON s.status_id=c.status_id WHERE claim_id={claim}") == "APPROVED"
call(manager, "/admin/users", 403, "manager denied administration")
call(admin, "/admin/users", 200, "administrator account list")
email = "validation-" + secrets.token_hex(5) + "@example.invalid"
staff_password = "A!a1" + secrets.token_urlsafe(24)
call(admin, "/admin/users/create", 303, "administrator creates staff", {
    "csrf_token": fields(admin, "/admin/users")["csrf_token"], "email": email,
    "password": staff_password, "role": "ADJUSTER",
})
user = int(sql(f"SELECT user_id FROM users WHERE email='{email}'"))
staff = session()
call(staff, "/login", 303, "staff login before role change", {
    "csrf_token": fields(staff, "/login")["csrf_token"], "email": email, "password": staff_password,
})
call(admin, "/admin/users", 303, "administrator replaces active role", {
    "csrf_token": fields(admin, "/admin/users")["csrf_token"], "id": user, "role": "MANAGER", "status": "active",
})
call(staff, "/dashboard", 401, "previous role session invalidated")
call(admin, "/admin/users", 303, "administrator changes staff role and status", {
    "csrf_token": fields(admin, "/admin/users")["csrf_token"], "id": user, "role": "MANAGER", "status": "disabled",
})
call(admin, "/admin/security-events", 200, "administrator monitoring")
print(f"HTTP workflow verified: claim {claim}, document {doc}, account {user}.")
