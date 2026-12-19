import http.cookiejar, os, urllib.request, urllib.error, urllib.parse, re, json
# Run only on the disposable local verification deployment.
base = os.environ.get('BASE_URL', 'http://127.0.0.1:8099')
if urllib.parse.urlsplit(base).hostname != '127.0.0.1' or not re.fullmatch(r'[A-Za-z0-9_]+_test', os.environ['DB_NAME']):
    raise SystemExit('A disposable loopback demo is required.')
pw=os.environ['CLAIMSHIELD_DEMO_PASSWORD']
def client():return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
def req(c,path,expected=200,data=None):
    try:r=c.open(urllib.request.Request(base+path, None if data is None else urllib.parse.urlencode(data).encode()),timeout=10)
    except urllib.error.HTTPError as e:r=e
    with r:
        b=r.read().decode()
        assert r.status==expected,(path,r.status,expected)
        return b
def login(name):
    c=client()
    b=req(c,'/login')
    token=re.search(r'name="csrf_token" value="([^"]+)"',b)[1]
    b=req(c,'/login',data={'email':name+'@example.invalid','password':pw,'csrf_token':token})
    assert 'ClaimShield Dashboard' in b
    return c,b
assert 'text/css' in urllib.request.urlopen(base+'/assets/css/claimshield.css').headers['Content-Type']
assert 'Protection you can' in req(client(),'/')
req(client(),'/admin/security-monitor',401)
for name,role in [('alice.customer','CUSTOMER'),('jordan.adjuster','ADJUSTER'),('morgan.manager','MANAGER'),('taylor.admin','ADMIN')]:
    c,b=login(name)
    assert 'assets/css/claimshield.css' in b and role in b
    if role!='ADMIN':
        assert 'Recent claims' in b and 'Claim status breakdown' in b
        req(c,'/claims')
        req(c,'/admin/security-monitor',403)
        req(c,'/admin/security-monitor?severity=bogus',403)
    else:
        assert 'href="/admin/security-monitor"' in b and 'Recent claims' not in b
        req(c,'/admin/users')
        b=req(c,'/admin/security-monitor')
        assert 'Event log' in b and 'Inspect' in b
        b=req(c,'/admin/security-monitor?severity=WARNING')
        assert 'value="WARNING" selected' in b
        req(c,'/admin/security-monitor?severity=bogus',400)
        assert 'events' in json.loads(req(c,'/admin/security-events'))
    print('PASS role dashboard and permitted navigation:',role)
print('PASS public styles, role-specific dashboards, monitor filters, denied access and original JSON API')
