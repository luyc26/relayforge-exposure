import json, os, subprocess, sys, time, tempfile, signal
import urllib.request, urllib.error

PORT = int(os.environ.get("SMOKE_PORT", "18103"))
DB = os.path.join(tempfile.mkdtemp(), "state.db")
ROOT = os.path.dirname(__file__)

env = os.environ.copy()
env["EXPOSURE_DB"] = DB
env["STATE_PATH"] = DB
proc = subprocess.Popen(
    [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(PORT)],
    cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, text=True,
)

def req(method, path, body=None, token=None, headers=None):
    h = {}
    if token:
        h["Authorization"] = f"Bearer {token}"
    if headers:
        h.update(headers)
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        h["Content-Type"] = "application/json"
    r = urllib.request.Request(f"http://127.0.0.1:{PORT}{path}", data=data, headers=h, method=method)
    try:
        resp = urllib.request.urlopen(r, timeout=5)
        raw = resp.read()
        ct = resp.headers.get('content-type','')
        if 'application/json' in ct:
            return resp.status, (json.loads(raw) if raw else None), raw
        return resp.status, raw.decode('utf-8', errors='ignore'), raw
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            body = json.loads(raw.decode()) if raw else None
        except Exception:
            body = raw.decode('utf-8', errors='ignore')
        return e.code, body, raw

results = []
def ok(name, cond, detail=""):
    results.append((name, cond, detail))
    print(("PASS" if cond else "FAIL") + f" {name}" + (f" :: {detail}" if (not cond and detail) else ""), flush=True)

try:
    ready=False
    for i in range(120):
        try:
            s,b,_=req('GET','/health')
            if s==200:
                ready=True; break
        except Exception:
            time.sleep(0.1)
    ok('health', ready)
    if not ready:
        sys.exit(1)

    reset={"teams":[{"team_id":"t1","token":"tt1"}],"deployments":[{"deployment_id":"d1","team_id":"t1","criticality":3,"windows":[0,3]}],"feed_token":"feed","scanner_token":"scan","ops_token":"ops"}
    s,b,_=req('POST','/_test/reset', reset)
    ok('reset_204', s==204, (s,b))

    s,b,_=req('POST','/releases',{"ecosystem":"wren","package":"libz","version":"1.2.0","day":0}, token='feed', headers={'Idempotency-Key':'r1'})
    ok('release_libz_201', s==201, (s,b))
    s,b,_=req('POST','/releases',{"ecosystem":"wren","package":"app","version":"2.1.0","day":0,"requires":[{"package":"libz","range":{"introduced":"1.2.0","fixed":"2.0.0"}}]}, token='feed', headers={'Idempotency-Key':'r2'})
    ok('release_requires_accepted', s in (200,201), (s,b))
    ok('release_requires_echoed', isinstance(b, dict) and b.get('release',{}).get('requires') == [{"package":"libz","range":{"introduced":"1.2.0","fixed":"2.0.0"}}], b)
    s,b,_=req('POST','/releases',{"ecosystem":"wren","package":"bad","version":"1.0.0","day":0,"requires":[{"package":"bad","range":{"introduced":"1.0.0","fixed":"2.0.0"}}]}, token='feed', headers={'Idempotency-Key':'r3'})
    ok('self_require_422', s==422, (s,b))
    s,b,_=req('POST','/releases',{"ecosystem":"wren","package":"bad2","version":"1.0.0","day":0,"requires":[{"package":"libz","range":{"introduced":"1.0.0","fixed":"2.0.0"}},{"package":"libz","range":{"introduced":"1.0.0","fixed":"2.0.0"}}]}, token='feed', headers={'Idempotency-Key':'r4'})
    ok('duplicate_require_422', s==422, (s,b))

    s,b,_=req('POST','/deployments/d1/scans',{"day":0,"packages":[{"ecosystem":"wren","package":"libz","version":"1.2.0"},{"ecosystem":"wren","package":"app","version":"2.1.0"}]}, token='scan', headers={'Idempotency-Key':'s1'})
    ok('scan_accepted', s in (200,201), (s,b))
    s,b,_=req('POST','/advisories',{"advisory_id":"A1","ecosystem":"wren","package":"libz","ranges":[{"introduced":"1.0.0","fixed":"2.0.0"}],"severity":80,"likelihood":500,"day":0}, token='feed', headers={'Idempotency-Key':'a1'})
    ok('advisory_201', s==201, (s,b))
    s,b,_=req('GET','/exposures?deployment_id=d1', token='ops')
    ok('exposures_200', s==200 and isinstance(b, dict) and len(b.get('exposures',[]))==1, (s,b))
    exp = b['exposures'][0] if s==200 and isinstance(b,dict) and b.get('exposures') else {}
    ok('exposure_has_via', 'via' in exp and isinstance(exp['via'], list), exp)
    ok('exposure_via_app', exp.get('via') == ['app'], exp)

    s,b,_=req('GET','/exposures?deployment_id=d1&as_of=-1', token='ops')
    ok('exposures_as_of_neg_422', s==422, (s,b))
    s,b,_=req('GET','/summary?as_of=-1', token='ops')
    ok('summary_as_of_neg_422', s==422, (s,b))
    s,b,_=req('GET','/deployments/d1?as_of=-1', token='ops')
    ok('deployment_as_of_neg_422', s==422, (s,b))

    s,b,_=req('GET','/exposures?deployment_id=d1&as_of=0', token='ops')
    ok('exposures_as_of_0_200', s==200, (s,b))
    s,b,_=req('GET','/summary?as_of=0', token='ops')
    ok('summary_as_of_0_200', s==200 and isinstance(b,dict) and b.get('day')==0, (s,b))
    s,b,_=req('GET','/deployments/d1?as_of=0', token='tt1')
    ok('deployment_as_of_0_200', s==200, (s,b))

    s,b,_=req('GET','/dashboard')
    ok('dashboard_200', s==200 and 'data-testid="dashboard-open"' in str(b), s)

    passed=sum(1 for _,c,_ in results if c)
    total=len(results)
    print(f"RESULT {passed}/{total} passed", flush=True)
    sys.exit(0 if passed==total else 2)
finally:
    proc.send_signal(signal.SIGTERM)
    try: proc.wait(timeout=5)
    except Exception: proc.kill()
