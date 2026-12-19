import json, os, subprocess, sys, time, tempfile, signal
import urllib.request, urllib.error

PORT = int(os.environ.get("SMOKE_PORT", "18104"))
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

    # release/requires baseline
    s,b,_=req('POST','/releases',{"ecosystem":"wren","package":"libz","version":"1.2.0","day":0}, token='feed', headers={'Idempotency-Key':'r1'})
    ok('release_201', s==201, (s,b))

    # advisory + amendment + withdrawal
    s,b,_=req('POST','/advisories',{"advisory_id":"A1","ecosystem":"wren","package":"libz","ranges":[{"introduced":"1.0.0","fixed":"1.3.0"}],"severity":80,"likelihood":500,"day":0}, token='feed', headers={'Idempotency-Key':'a1'})
    ok('advisory_201', s==201, (s,b))
    ok('advisory_has_amended_withdrawn_fields', isinstance(b,dict) and b['advisory'].get('amended_day') is None and b['advisory'].get('withdrawn_day') is None, b)
    s,b,_=req('POST','/advisories/A1/amendments',{"day":1,"severity":90}, token='feed', headers={'Idempotency-Key':'am1'})
    ok('amend_200', s==200, (s,b))
    ok('amend_sets_amended_day', isinstance(b,dict) and b['advisory'].get('amended_day')==1 and b['advisory'].get('severity')==90, b)

    # scan + exposure
    s,b,_=req('POST','/deployments/d1/scans',{"day":1,"packages":[{"ecosystem":"wren","package":"libz","version":"1.2.0"}]}, token='scan', headers={'Idempotency-Key':'s1'})
    ok('scan_201', s in (200,201), (s,b))
    s,b,_=req('GET','/exposures?deployment_id=d1', token='ops')
    ok('exposure_present', s==200 and isinstance(b,dict) and len(b.get('exposures',[]))==1, (s,b))
    exp = b['exposures'][0] if isinstance(b,dict) and b.get('exposures') else {}
    ok('exposure_has_accepted_until', 'accepted_until' in exp, exp)

    # acceptance
    s,b,_=req('POST','/acceptances',{"deployment_id":"d1","advisory_id":"A1","until":5,"day":1}, token='tt1', headers={'Idempotency-Key':'acc1'})
    ok('acceptance_201', s==201, (s,b))
    s,b,_=req('GET','/exposures?deployment_id=d1', token='ops')
    exp2 = b['exposures'][0] if isinstance(b,dict) and b.get('exposures') else {}
    ok('accepted_until_set', isinstance(b,dict) and exp2.get('accepted_until')==5, (s,b))

    # exploited with since
    s,b,_=req('POST','/advisories',{"advisory_id":"A2","ecosystem":"wren","package":"libz","ranges":[{"introduced":"1.0.0","fixed":"2.0.0"}],"severity":10,"likelihood":100,"day":1}, token='feed', headers={'Idempotency-Key':'a2'})
    ok('advisory2_201', s==201, (s,b))
    s,b,_=req('POST','/advisories/A2/exploited',{"day":2,"since":1}, token='feed', headers={'Idempotency-Key':'ex1'})
    ok('exploited_since_200', s==200, (s,b))
    ok('exploited_day_is_since', isinstance(b,dict) and b['advisory'].get('exploited_day')==1, b)

    # late scan: highest day is 2 now; day 0 is within 14? 2-0=2 <=14 allowed; but must not go below min_scan_day/stale rules. Use day 2-14 boundary.
    s,b,_=req('POST','/deployments/d1/scans',{"day":0,"packages":[{"ecosystem":"wren","package":"libz","version":"1.2.0"}]}, token='scan', headers={'Idempotency-Key':'s-late'})
    # day 0 is lower than highest 2 but within 14 => allowed (store allows); but also >= min_scan_day (0)
    ok('late_scan_within_14_allowed_or_200', s in (200,201), (s,b))

    # make highest day advance to 20 to test stale boundary
    s,b,_=req('POST','/releases',{"ecosystem":"wren","package":"libz","version":"1.3.0","day":20}, token='feed', headers={'Idempotency-Key':'r20'})
    ok('release_day20_201', s==201, (s,b))
    s,b,_=req('POST','/deployments/d1/scans',{"day":5,"packages":[{"ecosystem":"wren","package":"libz","version":"1.2.0"}]}, token='scan', headers={'Idempotency-Key':'s-stale'})
    ok('scan_15_days_lower_409', s==409 and isinstance(b,dict) and b.get('error',{}).get('code')=='stale_time', (s,b))
    s,b,_=req('POST','/deployments/d1/scans',{"day":6,"packages":[{"ecosystem":"wren","package":"libz","version":"1.2.0"}]}, token='scan', headers={'Idempotency-Key':'s-ok14'})
    ok('scan_14_days_lower_ok', s in (200,201), (s,b))

    # known validation
    s,b,_=req('GET','/exposures?deployment_id=d1&known=1', token='ops')
    ok('known_without_as_of_422', s==422, (s,b))
    s,b,_=req('GET','/summary?known=1', token='ops')
    ok('summary_known_without_as_of_422', s==422, (s,b))
    s,b,_=req('GET','/exposures?deployment_id=d1&as_of=1&known=1', token='ops')
    ok('exposures_asof_known_200', s==200, (s,b))
    s,b,_=req('GET','/summary?as_of=1&known=1', token='ops')
    ok('summary_asof_known_200', s==200 and isinstance(b,dict) and b.get('day')==1, (s,b))

    # withdrawal
    s,b,_=req('POST','/advisories/A2/withdrawal',{"day":20}, token='feed', headers={'Idempotency-Key':'w1'})
    ok('withdraw_200', s==200, (s,b))
    ok('withdraw_sets_withdrawn_day', isinstance(b,dict) and b['advisory'].get('withdrawn_day')==20, b)
    s,b,_=req('POST','/advisories/A2/amendments',{"day":20,"severity":50}, token='feed', headers={'Idempotency-Key':'am2'})
    ok('amend_withdrawn_409', s==409 and isinstance(b,dict) and b.get('error',{}).get('code')=='withdrawn', (s,b))

    # dashboard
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
