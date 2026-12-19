from __future__ import annotations

from typing import Any, Optional

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse

from .errors import error_response
from .util import is_id, is_pkg, is_valid_version, is_ecosystem

router = APIRouter()


def _err(status: int, code: str, message: str):
    return error_response(status, code, message)


def _auth_role(request: Request, allowed):
    caller = getattr(request.state, "caller", None)
    if caller is None:
        return None, _err(401, "unauthenticated", "unauthenticated")
    role = caller["kind"] if caller["kind"] == "team" else caller["role"]
    if role not in allowed:
        return None, _err(403, "forbidden", "forbidden")
    return caller, None


def _validate_scan(body: Any):
    if not isinstance(body, dict) or set(body.keys()) != {"day", "packages"}:
        return False
    day = body["day"]
    if not isinstance(day, int) or isinstance(day, bool) or day < 0:
        return False
    pkgs = body["packages"]
    if not isinstance(pkgs, list):
        return False
    seen = set()
    norm = []
    for p in pkgs:
        if not isinstance(p, dict):
            return False
        if not set(p.keys()).issubset({"ecosystem", "package", "version"}):
            return False
        if not {"package", "version"}.issubset(set(p.keys())):
            return False
        eco = p.get("ecosystem", "plain")
        if not isinstance(eco, str) or not is_ecosystem(eco):
            return False
        if not is_pkg(p["package"]):
            return False
        if not is_valid_version(eco, p["version"]):
            return False
        key = (eco, p["package"])
        if key in seen:
            return False
        seen.add(key)
        norm.append({"ecosystem": eco, "package": p["package"], "version": p["version"]})
    body["_norm_packages"] = norm
    return True


def _validate_change(body: Any):
    if not isinstance(body, dict) or "day" not in body:
        return False
    if not set(body.keys()).issubset({"day", "criticality", "windows"}):
        return False
    if not (("criticality" in body) or ("windows" in body)):
        return False
    day = body["day"]
    if not isinstance(day, int) or isinstance(day, bool) or day < 0:
        return False
    if "criticality" in body:
        c = body["criticality"]
        if not isinstance(c, int) or isinstance(c, bool) or c < 1 or c > 5:
            return False
    if "windows" in body:
        w = body["windows"]
        if not isinstance(w, list) or len(w) == 0:
            return False
        seen = set()
        for x in w:
            if not isinstance(x, int) or isinstance(x, bool) or x < 0 or x > 6:
                return False
            if x in seen:
                return False
            seen.add(x)
    return True


def _require_idem(request: Request):
    key = request.headers.get("Idempotency-Key")
    if key is None or not isinstance(key, str) or len(key) < 1 or len(key) > 200:
        return None, _err(422, "validation_failed", "invalid idempotency key")
    return key, None


@router.post('/deployments/{deployment_id}/scans')
async def post_scan(deployment_id: str, request: Request):
    store = request.app.state.store
    caller, e = _auth_role(request, {"scanner"})
    if e: return e
    if not is_id(deployment_id) or not store.deployment_exists(deployment_id):
        return _err(404, "not_found", "not found")
    body = getattr(request.state, "parsed_body", None)
    if getattr(request.state, "body_parse_error", False) or body is None:
        return _err(422, "validation_failed", "invalid json")
    if not _validate_scan(body):
        return _err(422, "validation_failed", "validation failed")
    key, ke = _require_idem(request)
    if ke: return ke
    status, resp = store.post_scan(caller["kind"], key, str(request.url.path), deployment_id, body)
    return JSONResponse(status_code=status, content=resp)


@router.get('/deployments/{deployment_id}')
async def get_deployment(deployment_id: str, request: Request, as_of: int | None = None):
    store = request.app.state.store
    caller, e = _auth_role(request, {"team","ops"})
    if e: return e
    if not is_id(deployment_id):
        return _err(404, "not_found", "not found")
    if as_of is not None and (not isinstance(as_of, int) or isinstance(as_of, bool) or as_of < 0):
        return _err(422, "validation_failed", "validation failed")
    status, resp = store.get_deployment(caller, deployment_id, as_of=as_of)
    return JSONResponse(status_code=status, content=resp)


@router.post('/deployments/{deployment_id}/changes')
async def post_change(deployment_id: str, request: Request):
    store = request.app.state.store
    caller, e = _auth_role(request, {"ops"})
    if e: return e
    if not is_id(deployment_id) or not store.deployment_exists(deployment_id):
        return _err(404, "not_found", "not found")
    body = getattr(request.state, "parsed_body", None)
    if getattr(request.state, "body_parse_error", False) or body is None:
        return _err(422, "validation_failed", "invalid json")
    if not _validate_change(body):
        return _err(422, "validation_failed", "validation failed")
    key, ke = _require_idem(request)
    if ke: return ke
    status, resp = store.post_change(caller["kind"], key, str(request.url.path), deployment_id, body)
    return JSONResponse(status_code=status, content=resp)


@router.get('/exposures')
async def get_exposures(request: Request, deployment_id: Optional[str] = None, ecosystem: Optional[str] = None, limit: int = 100, after: Optional[str] = None, as_of: int | None = None, known: int | None = None):
    store = request.app.state.store
    caller, e = _auth_role(request, {"team","ops"})
    if e: return e
    if deployment_id is not None and not is_id(deployment_id):
        return _err(404, "not_found", "not found")
    if ecosystem is not None and not is_ecosystem(ecosystem):
        return _err(422, "validation_failed", "validation failed")
    if not isinstance(limit, int) or isinstance(limit, bool) or limit < 1 or limit > 500:
        return _err(422, "validation_failed", "validation failed")
    if after is not None:
        if not isinstance(after, str) or "/" not in after:
            return _err(422, "validation_failed", "validation failed")
        a, b = after.split("/", 1)
        if not is_id(a) or not is_id(b):
            return _err(422, "validation_failed", "validation failed")
    # as_of checked before known; known checked after as_of (spec). limit/after already checked.
    if as_of is not None and (not isinstance(as_of, int) or isinstance(as_of, bool) or as_of < 0):
        return _err(422, "validation_failed", "validation failed")
    if known is not None:
        if as_of is None:
            return _err(422, "validation_failed", "validation failed")
        if not isinstance(known, int) or isinstance(known, bool) or known < 0:
            return _err(422, "validation_failed", "validation failed")
    status, resp = store.get_exposures(caller, deployment_id=deployment_id, ecosystem=ecosystem, limit=limit, after=after, as_of=as_of, known=known)
    return JSONResponse(status_code=status, content=resp)


@router.post('/yanks')
async def post_yank(request: Request):
    store = request.app.state.store
    caller, e = _auth_role(request, {"feed"})
    if e: return e
    body = getattr(request.state, "parsed_body", None)
    if getattr(request.state, "body_parse_error", False) or body is None:
        return _err(422, "validation_failed", "invalid json")
    if not isinstance(body, dict) or not set(body.keys()).issubset({"ecosystem","package","version","day"}) or not {"package","version","day"}.issubset(set(body.keys())):
        return _err(422, "validation_failed", "validation failed")
    eco = body.get("ecosystem","plain")
    if not isinstance(eco,str) or not is_ecosystem(eco) or not is_pkg(body["package"]) or not is_valid_version(eco, body["version"]):
        return _err(422, "validation_failed", "validation failed")
    day = body["day"]
    if not isinstance(day,int) or isinstance(day,bool) or day < 0:
        return _err(422, "validation_failed", "validation failed")
    key, ke = _require_idem(request)
    if ke: return ke
    status, resp = store.create_yank(caller["kind"], key, str(request.url.path), body)
    return JSONResponse(status_code=status, content=resp)


@router.post('/freezes')
async def post_freeze(request: Request):
    store = request.app.state.store
    caller, e = _auth_role(request, {"team","ops"})
    if e: return e
    body = getattr(request.state, "parsed_body", None)
    if getattr(request.state, "body_parse_error", False) or body is None:
        return _err(422, "validation_failed", "invalid json")
    if not isinstance(body, dict) or set(body.keys()) != {"deployment_id","from","until","day"}:
        return _err(422, "validation_failed", "validation failed")
    if not is_id(body["deployment_id"]):
        return _err(422, "validation_failed", "validation failed")
    for k in ("from","until","day"):
        v=body[k]
        if not isinstance(v,int) or isinstance(v,bool) or v < 0:
            return _err(422, "validation_failed", "validation failed")
    if body["from"] < body["day"] or body["until"] < body["from"]:
        return _err(422, "validation_failed", "validation failed")
    key, ke = _require_idem(request)
    if ke: return ke
    status, resp = store.create_freeze(caller, key, str(request.url.path), body)
    return JSONResponse(status_code=status, content=resp)


@router.post('/acceptances')
async def post_acceptance(request: Request):
    store = request.app.state.store
    caller, e = _auth_role(request, {"team","ops"})
    if e: return e
    body = getattr(request.state, "parsed_body", None)
    if getattr(request.state, "body_parse_error", False) or body is None:
        return _err(422, "validation_failed", "invalid json")
    if not isinstance(body, dict) or set(body.keys()) != {"deployment_id","advisory_id","until","day"}:
        return _err(422, "validation_failed", "validation failed")
    if not is_id(body.get("deployment_id")) or not is_id(body.get("advisory_id")):
        return _err(422, "validation_failed", "validation failed")
    day = body.get("day")
    until = body.get("until")
    if not isinstance(day,int) or isinstance(day,bool) or day < 0:
        return _err(422, "validation_failed", "validation failed")
    if not isinstance(until,int) or isinstance(until,bool) or until < day:
        return _err(422, "validation_failed", "validation failed")
    key, ke = _require_idem(request)
    if ke: return ke
    status, resp = store.create_acceptance(caller, key, str(request.url.path), body)
    return JSONResponse(status_code=status, content=resp)


DASHBOARD_HTML = """<!doctype html>
<html lang=\"en\">
<head>
<meta charset=\"utf-8\">
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">
<title>Exposure Dashboard</title>
<style>
:root{--bg:#0f1410;--panel:#18211a;--ink:#eef5ea;--muted:#9fb0a1;--accent:#8fd694;--danger:#ff8a7a;--warn:#ffd36e;--line:#2a3a2d;}
*{box-sizing:border-box}body{margin:0;font:15px/1.4 ui-sans-serif,system-ui,-apple-system,sans-serif;background:linear-gradient(180deg,#0b100c,#162118);color:var(--ink)}
.wrap{max-width:1100px;margin:0 auto;padding:24px}.card{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:16px;margin-bottom:16px}
h1{margin:0 0 6px;font-size:28px}p{margin:0;color:var(--muted)}.row{display:flex;gap:10px;flex-wrap:wrap;align-items:end}
label{display:block;font-size:12px;color:var(--muted);margin-bottom:4px}input,select,button{font:inherit;padding:10px 12px;border-radius:10px;border:1px solid var(--line);background:#101713;color:var(--ink)}
button{background:#213528;cursor:pointer}button:hover{border-color:var(--accent)}
.summary{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:10px}.metric{padding:12px;border:1px solid var(--line);border-radius:10px;background:#121a14}
.metric .k{font-size:12px;color:var(--muted)}.metric .v{font-size:24px;margin-top:4px}
#dashboard-error{color:var(--danger);margin-top:10px}.hidden{display:none}
table{width:100%;border-collapse:collapse}th,td{padding:10px 8px;border-bottom:1px solid var(--line);text-align:left;font-size:14px}
th{color:var(--muted);font-weight:600}.state-open{color:var(--accent)}.state-overdue{color:var(--warn)}.state-exploited{color:var(--danger)}
@media (max-width:800px){.summary{grid-template-columns:repeat(2,minmax(0,1fr))}}
</style>
</head>
<body>
<div class=\"wrap\">
  <div class=\"card\">
    <h1>Exposure</h1>
    <p>Operations view of open exposures and fleet risk.</p>
    <div class=\"row\" style=\"margin-top:14px\">
      <div><label for=\"dashboard-token\">Ops token</label><input id=\"dashboard-token\" data-testid=\"dashboard-token\" type=\"password\" autocomplete=\"off\"></div>
      <button id=\"dashboard-open\" data-testid=\"dashboard-open\">Open</button>
      <button id=\"dashboard-refresh\" data-testid=\"dashboard-refresh\">Refresh</button>
      <div><label for=\"exposures-ecosystem\">Ecosystem</label>
        <select id=\"exposures-ecosystem\" data-testid=\"exposures-ecosystem\">
          <option value=\"\">All ecosystems</option>
          <option value=\"plain\">plain</option>
          <option value=\"wren\">wren</option>
          <option value=\"heron\">heron</option>
          <option value=\"crane\">crane</option>
        </select>
      </div>
    </div>
    <div id=\"dashboard-error\" data-testid=\"dashboard-error\" class=\"hidden\"></div>
  </div>

  <div id=\"summary-card\" class=\"card hidden\">
    <div class=\"summary\">
      <div class=\"metric\"><div class=\"k\">Day</div><div class=\"v\" id=\"summary-day\" data-testid=\"summary-day\"></div></div>
      <div class=\"metric\"><div class=\"k\">Open exposures</div><div class=\"v\" id=\"summary-open-exposures\" data-testid=\"summary-open-exposures\"></div></div>
      <div class=\"metric\"><div class=\"k\">Overdue</div><div class=\"v\" id=\"summary-overdue\" data-testid=\"summary-overdue\"></div></div>
      <div class=\"metric\"><div class=\"k\">Exploited open</div><div class=\"v\" id=\"summary-exploited-open\" data-testid=\"summary-exploited-open\"></div></div>
      <div class=\"metric\"><div class=\"k\">Risk</div><div class=\"v\" id=\"summary-risk\" data-testid=\"summary-risk\"></div></div>
    </div>
  </div>

  <div id=\"exposures-card\" class=\"card hidden\">
    <table>
      <thead><tr><th>Deployment</th><th>Advisory</th><th>Package</th><th>Version</th><th>Fix by</th><th>State</th></tr></thead>
      <tbody id=\"exposures\" data-testid=\"exposures\"></tbody>
    </table>
  </div>
</div>
<script>
const $ = (id)=>document.getElementById(id);
let loaded=false;
function showError(msg){ const e=$('dashboard-error'); e.textContent=msg; e.classList.remove('hidden'); }
function clearError(){ const e=$('dashboard-error'); e.textContent=''; e.classList.add('hidden'); }
function hideFleet(){ $('summary-card').classList.add('hidden'); $('exposures-card').classList.add('hidden'); ['summary-day','summary-open-exposures','summary-overdue','summary-exploited-open','summary-risk'].forEach(id=>$(id).textContent=''); $('exposures').innerHTML=''; loaded=false; }
function esc(s){ return String(s).replace(/[&<>"']/g, c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
async function loadFleet(){
  const token = $('dashboard-token').value;
  const eco = $('exposures-ecosystem').value;
  const headers = {'Authorization':'Bearer '+token};
  const q = eco ? ('?ecosystem='+encodeURIComponent(eco)+'&limit=50') : '?limit=50';
  const [sRes, eRes] = await Promise.all([fetch('/summary',{headers}), fetch('/exposures'+q,{headers})]);
  if(!sRes.ok || !eRes.ok){
    hideFleet();
    showError('Not authorized or request failed.');
    return;
  }
  const summary = await sRes.json();
  const exposures = await eRes.json();
  clearError();
  $('summary-day').textContent = summary.day;
  $('summary-open-exposures').textContent = summary.open_exposures;
  $('summary-overdue').textContent = summary.overdue;
  $('summary-exploited-open').textContent = summary.exploited_open;
  $('summary-risk').textContent = summary.risk;
  const tbody = $('exposures');
  tbody.innerHTML = '';
  for(const ex of (exposures.exposures||[])){
    const key = ex.deployment_id + '/' + ex.advisory_id;
    const state = ex.exploited ? 'exploited' : (ex.overdue ? 'overdue' : 'open');
    const tr = document.createElement('tr');
    tr.setAttribute('data-testid', 'exposure-' + key);
    tr.innerHTML = '<td>'+esc(ex.deployment_id)+'</td><td>'+esc(ex.advisory_id)+'</td>'
      + '<td data-testid=\"exposure-'+esc(key)+'-package\">'+esc(ex.ecosystem+' '+ex.package)+'</td>'
      + '<td data-testid=\"exposure-'+esc(key)+'-version\">'+esc(ex.version)+'</td>'
      + '<td data-testid=\"exposure-'+esc(key)+'-due\">'+esc(ex.fix_by)+'</td>'
      + '<td data-testid=\"exposure-'+esc(key)+'-state\" class=\"state-'+state+'\">'+state+'</td>';
    tbody.appendChild(tr);
  }
  $('summary-card').classList.remove('hidden');
  $('exposures-card').classList.remove('hidden');
  loaded=true;
}
$('dashboard-open').addEventListener('click', ()=>{ loadFleet().catch(()=>{ hideFleet(); showError('Request failed.'); }); });
$('dashboard-refresh').addEventListener('click', ()=>{ loadFleet().catch(()=>{ if(!loaded) hideFleet(); showError('Request failed.'); }); });
$('exposures-ecosystem').addEventListener('change', ()=>{ if(loaded) loadFleet().catch(()=>{ showError('Request failed.'); }); });
</script>
</body>
</html>"""


@router.get('/dashboard')
async def dashboard():
    return HTMLResponse(content=DASHBOARD_HTML)
