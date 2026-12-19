import json, os, subprocess, sys, time, tempfile, signal
import urllib.request, urllib.error

PORT = int(os.environ.get("SMOKE_PORT", "18080"))
DB = os.path.join(tempfile.mkdtemp(), "state.db")
ROOT = os.path.dirname(__file__)

env = os.environ.copy()
env["EXPOSURE_DB"] = DB
env["STATE_PATH"] = DB  # compat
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
        return resp.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            body = json.loads(raw.decode()) if raw else None
        except Exception:
            body = raw.decode()
        return e.code, body

results = []
def ok(name, cond, detail=""):
    results.append((name, cond, detail))
    print(("PASS" if cond else "FAIL") + f" {name}" + (f" :: {detail}" if detail else ""))

try:
    # wait for health
    ready = False
    for i in range(80):
        try:
            s, b = req("GET", "/health")
            if s == 200:
                ready = True
                break
        except Exception:
            time.sleep(0.1)
    ok("health_ready", ready)
    if not ready:
        sys.exit(1)

    reset = {"teams":[{"team_id":"t1","token":"tt1"}],"deployments":[{"deployment_id":"d1","team_id":"t1","criticality":3,"windows":[0,3]}],"feed_token":"feed","scanner_token":"scan","ops_token":"ops"}
    s,b = req("POST","/_test/reset", reset)
    ok("reset_204", s==204, (s,b))

    # auth checks
    s,b = req("POST","/releases",{"package":"libz","version":"1.2.0","day":0})
    ok("missing_auth_401", s==401 and b["error"]["code"]=="unauthenticated", (s,b))
    s,b = req("POST","/releases",{"package":"libz","version":"1.2.0","day":0}, token="nope", headers={"Idempotency-Key":"k"})
    ok("unknown_token_401", s==401, (s,b))
    s,b = req("POST","/releases",{"package":"libz","version":"1.2.0","day":0}, token="ops", headers={"Idempotency-Key":"k1"})
    ok("wrong_role_403", s==403, (s,b))

    # release
    s,b = req("POST","/releases",{"package":"libz","version":"1.2.0","day":0}, token="feed", headers={"Idempotency-Key":"r1"})
    ok("release_201", s==201 and b.get("release",{}).get("package")=="libz", (s,b))
    # idempotent repeat
    s2,b2 = req("POST","/releases",{"package":"libz","version":"1.2.0","day":0}, token="feed", headers={"Idempotency-Key":"r1"})
    ok("release_idem_repeat", s2==201 and b2==b, (s2,b2))
    # idempotency reuse different body
    s3,b3 = req("POST","/releases",{"package":"libz","version":"1.2.1","day":0}, token="feed", headers={"Idempotency-Key":"r1"})
    ok("release_idem_conflict", s3==409 and b3["error"]["code"]=="idempotency_key_reuse", (s3,b3))

    # scan unknown release
    s,b = req("POST","/deployments/d1/scans",{"day":1,"packages":[{"package":"libz","version":"9.9.9"}]}, token="scan", headers={"Idempotency-Key":"sbad"})
    ok("scan_unknown_release_409", s==409 and b["error"]["code"]=="unknown_release", (s,b))

    # scan ok
    s,b = req("POST","/deployments/d1/scans",{"day":1,"packages":[{"package":"libz","version":"1.2.0"}]}, token="scan", headers={"Idempotency-Key":"s1"})
    ok("scan_200", s==200 and b["deployment"]["last_scan_day"]==1, (s,b))
    # scan repeat
    s2,b2 = req("POST","/deployments/d1/scans",{"day":1,"packages":[{"package":"libz","version":"1.2.0"}]}, token="scan", headers={"Idempotency-Key":"s1"})
    ok("scan_idem_repeat", s2==200 and b2==b, (s2,b2))

    # get deployment as team
    s,b = req("GET","/deployments/d1", token="tt1")
    ok("get_dep_team_200", s==200 and b["deployment"]["deployment_id"]=="d1", (s,b))
    # other team cannot see (use ops to create? no other team) - team token sees own only; unknown to team is 404
    s,b = req("GET","/deployments/nope", token="tt1")
    ok("get_dep_unknown_404", s==404, (s,b))

    # change
    s,b = req("POST","/deployments/d1/changes",{"day":2,"criticality":5,"windows":[1,2]}, token="ops", headers={"Idempotency-Key":"c1"})
    ok("change_200", s==200 and b["deployment"]["criticality"]==5 and b["deployment"]["windows"]==[1,2], (s,b))

    # stale time
    s,b = req("POST","/deployments/d1/changes",{"day":0,"criticality":4}, token="ops", headers={"Idempotency-Key":"cstale"})
    ok("stale_time_409", s==409 and b["error"]["code"]=="stale_time", (s,b))

    # exposures list
    s,b = req("GET","/exposures", token="ops")
    ok("exposures_200", s==200 and "exposures" in b and "has_more" in b, (s,b))

    # validation bad version
    s,b = req("POST","/releases",{"package":"libz","version":"01.2.0","day":3}, token="feed", headers={"Idempotency-Key":"rvbad"})
    ok("bad_version_422", s==422, (s,b))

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
