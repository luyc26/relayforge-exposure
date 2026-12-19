from __future__ import annotations

import json
from typing import Any, Dict

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, Response

from .errors import error_response
from .store import Store
from .util import is_id, is_pkg, is_valid_version, validate_range, is_ecosystem

router = APIRouter()


def get_store(request: Request) -> Store:
    return request.app.state.store


def _body(request: Request):
    if getattr(request.state, "body_parse_error", False):
        return None, error_response(422, "validation_failed", "invalid json")
    body = getattr(request.state, "parsed_body", None)
    if body is None:
        return None, error_response(422, "validation_failed", "invalid json")
    return body, None


def _require_idem(request: Request):
    key = request.headers.get("Idempotency-Key")
    if key is None or not isinstance(key, str) or len(key) < 1 or len(key) > 200:
        return None, error_response(422, "validation_failed", "invalid idempotency key")
    return key, None


def _auth(request: Request, allowed):
    caller = getattr(request.state, "caller", None)
    if caller is None:
        return None, error_response(401, "unauthenticated", "unauthenticated")
    role = caller.get("kind") or caller.get("role")
    if role not in allowed:
        return None, error_response(403, "forbidden", "forbidden")
    return caller, None


@router.get("/health")
def health():
    return JSONResponse(status_code=200, content={"ok": True})


@router.post("/_test/reset")
async def reset(request: Request):
    store = get_store(request)
    body, e = _body(request)
    if e: return e
    # validate reset body strictly
    if not isinstance(body, dict) or set(body.keys()) != {"teams","deployments","feed_token","scanner_token","ops_token"}:
        return error_response(422, "validation_failed", "invalid body")
    teams = body["teams"]; deployments = body["deployments"]
    if not isinstance(teams, list) or not isinstance(deployments, list):
        return error_response(422, "validation_failed", "invalid body")
    seen_team_ids=set(); seen_tokens=set(); norm_teams=[]
    for t in teams:
        if not isinstance(t, dict) or set(t.keys()) != {"team_id","token"}:
            return error_response(422, "validation_failed", "invalid team")
        tid=t["team_id"]; tok=t["token"]
        if not is_id(tid) or not isinstance(tok,str) or not tok or tid in seen_team_ids or tok in seen_tokens:
            return error_response(422, "validation_failed", "invalid team")
        seen_team_ids.add(tid); seen_tokens.add(tok); norm_teams.append({"team_id":tid,"token":tok})
    norm_deps=[]; seen_dep_ids=set()
    for d in deployments:
        if not isinstance(d, dict) or set(d.keys()) != {"deployment_id","team_id","criticality","windows"}:
            return error_response(422, "validation_failed", "invalid deployment")
        did=d["deployment_id"]; tid=d["team_id"]; crit=d["criticality"]; wins=d["windows"]
        if not is_id(did) or did in seen_dep_ids or not is_id(tid) or tid not in seen_team_ids:
            return error_response(422, "validation_failed", "invalid deployment")
        if not isinstance(crit,int) or isinstance(crit,bool) or crit<1 or crit>5:
            return error_response(422, "validation_failed", "invalid deployment")
        if not isinstance(wins,list) or len(wins)==0:
            return error_response(422, "validation_failed", "invalid deployment")
        seen_w=set(); norm_w=[]
        for w in wins:
            if not isinstance(w,int) or isinstance(w,bool) or w<0 or w>6 or w in seen_w:
                return error_response(422, "validation_failed", "invalid deployment")
            seen_w.add(w); norm_w.append(w)
        seen_dep_ids.add(did)
        norm_deps.append({"deployment_id":did,"team_id":tid,"criticality":crit,"windows":norm_w})
    feed_token=body["feed_token"]; scanner_token=body["scanner_token"]; ops_token=body["ops_token"]
    for tok in (feed_token,scanner_token,ops_token):
        if not isinstance(tok,str) or not tok or tok in seen_tokens:
            return error_response(422, "validation_failed", "invalid token")
        seen_tokens.add(tok)
    status, resp = store.reset({"teams":norm_teams,"deployments":norm_deps,"feed_token":feed_token,"scanner_token":scanner_token,"ops_token":ops_token})
    if status == 204:
        return Response(status_code=204)
    return JSONResponse(status_code=status, content=resp)


@router.get("/_test/export")
def export_state(request: Request):
    return JSONResponse(status_code=200, content=get_store(request).export_state())


@router.post("/_test/import")
async def import_state(request: Request):
    store = get_store(request)
    body, e = _body(request)
    if e: return e
    status, resp = store.import_state(body)
    if status == 204:
        return Response(status_code=204)
    return JSONResponse(status_code=status, content=resp)


def _validate_release(body):
    if not isinstance(body, dict):
        return False
    if not set(body.keys()).issubset({"ecosystem","package","version","day","requires"}):
        return False
    if not {"package","version","day"}.issubset(set(body.keys())):
        return False
    eco = body.get("ecosystem","plain")
    if not isinstance(eco,str) or eco not in ("plain","wren","heron","crane"):
        return False
    if not is_pkg(body["package"]):
        return False
    if not is_valid_version(eco, body["version"]):
        return False
    day=body["day"]
    if not isinstance(day,int) or isinstance(day,bool) or day<0:
        return False
    reqs = body.get("requires", [])
    if not isinstance(reqs, list) or len(reqs) > 10:
        return False
    seen=set()
    for r in reqs:
        if not isinstance(r, dict) or set(r.keys()) != {"package","range"}:
            return False
        pkg = r.get("package")
        if not is_pkg(pkg) or pkg == body["package"] or pkg in seen:
            return False
        seen.add(pkg)
        if not validate_range(eco, r.get("range")):
            return False
    return True

def _validate_advisory(body):
    if not isinstance(body, dict):
        return False
    if not set(body.keys()).issubset({"ecosystem","advisory_id","package","ranges","severity","likelihood","day"}):
        return False
    if not {"advisory_id","package","ranges","severity","likelihood","day"}.issubset(set(body.keys())):
        return False
    eco = body.get("ecosystem","plain")
    if not isinstance(eco,str) or eco not in ("plain","wren","heron","crane"):
        return False
    if not is_id(body["advisory_id"]) or not is_pkg(body["package"]): return False
    ranges=body["ranges"]
    if not isinstance(ranges,list) or len(ranges)<1 or len(ranges)>10: return False
    for r in ranges:
        if not validate_range(eco, r): return False
    sev=body["severity"]; lik=body["likelihood"]; day=body["day"]
    if not isinstance(sev,int) or isinstance(sev,bool) or sev<0 or sev>100: return False
    if not isinstance(lik,int) or isinstance(lik,bool) or lik<0 or lik>1000: return False
    if not isinstance(day,int) or isinstance(day,bool) or day<0: return False
    return True


@router.post("/releases")
async def post_release(request: Request):
    caller, e = _auth(request, {"feed"})
    if e: return e
    body, e = _body(request)
    if e: return e
    if not _validate_release(body):
        return error_response(422, "validation_failed", "validation failed")
    body.setdefault("ecosystem", "plain")
    body.setdefault("requires", [])
    key, e = _require_idem(request)
    if e: return e
    caller_key = f"team:{caller['team_id']}" if caller.get('kind')=='team' else caller['kind']
    status, resp = get_store(request).create_release(caller_key, key, str(request.url.path), body)
    return JSONResponse(status_code=status, content=resp)


@router.post("/advisories")
async def post_advisory(request: Request):
    caller, e = _auth(request, {"feed"})
    if e: return e
    body, e = _body(request)
    if e: return e
    if not _validate_advisory(body):
        return error_response(422, "validation_failed", "validation failed")
    body.setdefault("ecosystem", "plain")
    key, e = _require_idem(request)
    if e: return e
    caller_key = f"team:{caller['team_id']}" if caller.get('kind')=='team' else caller['kind']
    status, resp = get_store(request).create_advisory(caller_key, key, str(request.url.path), body)
    return JSONResponse(status_code=status, content=resp)


def _validate_advisory_amendment(body):
    if not isinstance(body, dict) or "day" not in body:
        return False
    if not set(body.keys()).issubset({"day","ranges","severity"}):
        return False
    if "ranges" not in body and "severity" not in body:
        return False
    day = body["day"]
    if not isinstance(day,int) or isinstance(day,bool) or day < 0:
        return False
    if "severity" in body:
        sev = body["severity"]
        if not isinstance(sev,int) or isinstance(sev,bool) or sev < 0 or sev > 100:
            return False
    if "ranges" in body:
        ranges = body["ranges"]
        if not isinstance(ranges,list) or len(ranges)<1 or len(ranges)>10:
            return False
        # ecosystem unknown here; validate plain-compatible shape and let store apply? use plain/wren/heron/crane-safe check by trying all? easier require valid for any ecosystem later
        for r in ranges:
            if not isinstance(r, dict):
                return False
    return True


@router.post("/advisories/{advisory_id}/amendments")
async def post_advisory_amendment(advisory_id: str, request: Request):
    caller, e = _auth(request, {"feed"})
    if e: return e
    if not is_id(advisory_id) or not get_store(request).advisory_exists(advisory_id):
        return error_response(404, "not_found", "not found")
    body, e = _body(request)
    if e: return e
    if not _validate_advisory_amendment(body):
        return error_response(422, "validation_failed", "validation failed")
    # validate ranges against advisory ecosystem
    if "ranges" in body:
        # fetch advisory for ecosystem
        st, adv = get_store(request).get_advisory(caller, advisory_id)
        if st != 200:
            return JSONResponse(status_code=st, content=adv)
        eco = adv["advisory"].get("ecosystem","plain")
        for r in body["ranges"]:
            if not validate_range(eco, r):
                return error_response(422, "validation_failed", "validation failed")
    key, e = _require_idem(request)
    if e: return e
    caller_key = f"team:{caller['team_id']}" if caller.get('kind')=='team' else caller['kind']
    status, resp = get_store(request).amend_advisory(caller_key, key, str(request.url.path), advisory_id, body)
    return JSONResponse(status_code=status, content=resp)


@router.post("/advisories/{advisory_id}/withdrawal")
async def post_advisory_withdrawal(advisory_id: str, request: Request):
    caller, e = _auth(request, {"feed"})
    if e: return e
    if not is_id(advisory_id) or not get_store(request).advisory_exists(advisory_id):
        return error_response(404, "not_found", "not found")
    body, e = _body(request)
    if e: return e
    if not isinstance(body, dict) or set(body.keys()) != {"day"}:
        return error_response(422, "validation_failed", "validation failed")
    day = body["day"]
    if not isinstance(day,int) or isinstance(day,bool) or day < 0:
        return error_response(422, "validation_failed", "validation failed")
    key, e = _require_idem(request)
    if e: return e
    caller_key = f"team:{caller['team_id']}" if caller.get('kind')=='team' else caller['kind']
    status, resp = get_store(request).withdraw_advisory(caller_key, key, str(request.url.path), advisory_id, body)
    return JSONResponse(status_code=status, content=resp)


@router.post("/advisories/{advisory_id}/exploited")
async def post_exploited(advisory_id: str, request: Request):
    caller, e = _auth(request, {"feed"})
    if e: return e
    if not is_id(advisory_id) or not get_store(request).advisory_exists(advisory_id):
        return error_response(404, "not_found", "not found")
    body, e = _body(request)
    if e: return e
    if not isinstance(body, dict) or not set(body.keys()).issubset({"day","since"}) or "day" not in body:
        return error_response(422, "validation_failed", "validation failed")
    day = body["day"]
    if not isinstance(day,int) or isinstance(day,bool) or day<0:
        return error_response(422, "validation_failed", "validation failed")
    if "since" in body:
        since = body["since"]
        if not isinstance(since,int) or isinstance(since,bool) or since < 0 or since > day:
            return error_response(422, "validation_failed", "validation failed")
    key, e = _require_idem(request)
    if e: return e
    caller_key = f"team:{caller['team_id']}" if caller.get('kind')=='team' else caller['kind']
    status, resp = get_store(request).mark_exploited(caller_key, key, str(request.url.path), advisory_id, body)
    return JSONResponse(status_code=status, content=resp)


@router.get("/advisories/{advisory_id}")
async def get_advisory(advisory_id: str, request: Request):
    caller, e = _auth(request, {"ops"})
    if e: return e
    if not is_id(advisory_id):
        return error_response(404, "not_found", "not found")
    status, resp = get_store(request).get_advisory(caller, advisory_id)
    return JSONResponse(status_code=status, content=resp)


def _validate_tokens(body):
    if not isinstance(body, dict): return False
    if "token" not in body or "day" not in body: return False
    if not isinstance(body["token"], str) or not body["token"]: return False
    day=body["day"]
    if not isinstance(day,int) or isinstance(day,bool) or day<0: return False
    # exactly one of role, feed or scanner, and team_id
    # Accept forms: {"team_id":...,"token":...,"day":...} OR {"role":"feed"|"scanner","token":...,"day":...}
    keys = set(body.keys())
    if keys == {"team_id","token","day"}:
        return is_id(body["team_id"])
    if keys == {"role","token","day"}:
        return isinstance(body["role"], str) and body["role"] in ("feed","scanner")
    if keys == {"team_id","token","day","role"}:
        # allow role==team
        return is_id(body["team_id"]) and body.get("role") == "team"
    # also accept {"feed":true,...} unlikely; be strict
    return False


@router.post("/tokens")
async def post_tokens(request: Request):
    caller, e = _auth(request, {"ops"})
    if e: return e
    body, e = _body(request)
    if e: return e
    if not _validate_tokens(body):
        return error_response(422, "validation_failed", "validation failed")
    key, e = _require_idem(request)
    if e: return e
    caller_key = f"team:{caller['team_id']}" if caller.get('kind')=='team' else caller['kind']
    status, resp = get_store(request).post_tokens(caller_key, key, str(request.url.path), body)
    return JSONResponse(status_code=status, content=resp)


@router.post("/plans")
async def post_plans(request: Request):
    caller, e = _auth(request, {"ops"})
    if e: return e
    body, e = _body(request)
    if e: return e
    if not isinstance(body, dict) or set(body.keys()) != {"day","slots"}:
        return error_response(422, "validation_failed", "validation failed")
    day=body["day"]; slots=body["slots"]
    if not isinstance(day,int) or isinstance(day,bool) or day<0: return error_response(422,"validation_failed","validation failed")
    if not isinstance(slots,int) or isinstance(slots,bool) or slots<0 or slots>1000: return error_response(422,"validation_failed","validation failed")
    key, e = _require_idem(request)
    if e: return e
    caller_key = f"team:{caller['team_id']}" if caller.get('kind')=='team' else caller['kind']
    status, resp = get_store(request).create_plan(caller_key, key, str(request.url.path), body)
    return JSONResponse(status_code=status, content=resp)


@router.get("/summary")
async def get_summary(request: Request, as_of: int | None = None, known: int | None = None):
    caller, e = _auth(request, {"ops"})
    if e: return e
    # basic type validation; store enforces bounds/order semantics
    if as_of is not None and (not isinstance(as_of, int) or isinstance(as_of, bool) or as_of < 0):
        return error_response(422, "validation_failed", "validation failed")
    if known is not None:
        if as_of is None:
            return error_response(422, "validation_failed", "validation failed")
        if not isinstance(known, int) or isinstance(known, bool) or known < 0:
            return error_response(422, "validation_failed", "validation failed")
    status, resp = get_store(request).get_summary(caller, as_of=as_of, known=known)
    return JSONResponse(status_code=status, content=resp)


