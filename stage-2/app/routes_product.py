from __future__ import annotations

from typing import Any, Optional

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from .errors import error_response
from .util import is_id, is_pkg, parse_version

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
    for p in pkgs:
        if not isinstance(p, dict) or set(p.keys()) != {"package", "version"}:
            return False
        if not is_pkg(p["package"]) or parse_version(p["version"]) is None:
            return False
        if p["package"] in seen:
            return False
        seen.add(p["package"])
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
async def get_deployment(deployment_id: str, request: Request):
    store = request.app.state.store
    caller, e = _auth_role(request, {"team","ops"})
    if e: return e
    if not is_id(deployment_id):
        return _err(404, "not_found", "not found")
    status, resp = store.get_deployment(caller, deployment_id)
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
async def get_exposures(request: Request, deployment_id: Optional[str] = None, limit: int = 100, after: Optional[str] = None):
    store = request.app.state.store
    caller, e = _auth_role(request, {"team","ops"})
    if e: return e
    if deployment_id is not None and not is_id(deployment_id):
        return _err(404, "not_found", "not found")
    if not isinstance(limit, int) or isinstance(limit, bool) or limit < 1 or limit > 500:
        return _err(422, "validation_failed", "validation failed")
    if after is not None:
        if not isinstance(after, str) or "/" not in after:
            return _err(422, "validation_failed", "validation failed")
        a, b = after.split("/", 1)
        if not is_id(a) or not is_id(b):
            return _err(422, "validation_failed", "validation failed")
    status, resp = store.get_exposures(caller, deployment_id=deployment_id, limit=limit, after=after)
    return JSONResponse(status_code=status, content=resp)
