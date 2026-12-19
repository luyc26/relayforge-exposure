import json, os, subprocess, sys, time, tempfile, signal
import urllib.request, urllib.error

PORT = int(os.environ.get("SMOKE_PORT", "18090"))
DB = os.path.join(tempfile.mkdtemp(), "state.db")
ROOT = os.path.dirname(__file__)

env = os.environ.copy()
env["EXPOSURE_DB"] = DB
env["STATE_PATH"] = DB
proc = subprocess.Popen(
    [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(PORT)],
    cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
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
            body = raw.decode()
        return e.code, body, raw

results = []
def ok(name, cond, detail=""):
    results.append((name, cond, detail))
    print(("PASS" if cond else "FAIL") + f" {name}" + (f" :: {detail}" if not cond else ""))

try:
    ready = False
    for i in range(120):
        try:
            s, b, _ = req("GET", "/health")
            if s == 200:
                ready = True
                break
        except Exception:
            time.sleep(0.1)
    ok("health", ready)
    if not ready:
        sys.exit(1)

    reset = {"teams":[{"team_id":"t1","token":"tt1"}],"deployments":[{"deployment_id":"d1","team_id":"t1","criticality":3,"windows":[0,3]}],"feed_token":"feed","scanner_token":"scan","ops_token":"ops"}
    s,b,_ = req("POST", "/_test/reset", reset)
    ok("reset_204", s == 204, (s,b))

    # ecosystem-aware release/advisory/scan
    s,b,_ = req("POST","/releases",{"ecosystem":"heron","package":"libz","version":"2.0","day":0}, token="feed", headers={"Idempotency-Key":"r1"})
    ok("release_heron_201", s==201 and b["release"]["ecosystem"]=="heron", (s,b))
    s,b,_ = req("POST","/releases",{"ecosystem":"heron","package":"libz","version":"1.9","day":0}, token="feed", headers={"Idempotency-Key":"r1b"})
    ok("release_heron_1.9_201", s==201, (s,b))
    s,b,_ = req("POST","/advisories",{"advisory_id":"A1","ecosystem":"heron","package":"libz","ranges":[{"introduced":"1.0","fixed":"2.0"}],"severity":80,"likelihood":100,"day":1}, token="feed", headers={"Idempotency-Key":"a1"})
    ok("advisory_heron_201", s==201 and b["advisory"]["ecosystem"]=="heron", (s,b))
    s,b,_ = req("POST","/deployments/d1/scans",{"day":2,"packages":[{"ecosystem":"heron","package":"libz","version":"1.9"}]}, token="scan", headers={"Idempotency-Key":"s1"})
    ok("scan_ecosystem_200", s==200 and b["deployment"]["packages"][0]["ecosystem"]=="heron", (s,b))

    # exposures filter
    s,b,_ = req("GET","/exposures?ecosystem=heron", token="ops")
    ok("exposures_filter_heron", s==200 and len(b["exposures"])==1 and b["exposures"][0]["ecosystem"]=="heron", (s,b))
    s,b,_ = req("GET","/exposures?ecosystem=bogus", token="ops")
    ok("exposures_bad_ecosystem_422", s==422, (s,b))

    # dashboard
    s,b,raw = req("GET","/dashboard")
    ok("dashboard_200", s==200, s)
    ok("dashboard_testids", isinstance(b,str) and 'data-testid="dashboard-open"' in b and 'data-testid="exposures"' in b and 'data-testid="summary-risk"' in b and 'data-testid="dashboard-error"' in b and 'data-testid="exposures-ecosystem"' in b, "missing testid")

    passed = sum(1 for _,c,_ in results if c)
    total = len(results)
    print(f"RESULT {passed}/{total} passed")
    sys.exit(0 if passed==total else 2)
finally:
    proc.send_signal(signal.SIGTERM)
    try:
        proc.wait(timeout=5)
    except Exception:
        proc.kill()
