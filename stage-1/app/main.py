from __future__ import annotations

import json
import os
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from .errors import error_response
from .routes_core import router as core_router
from .store import Store
from .util import is_id, parse_version, is_pkg

app = FastAPI()
_default_state = os.environ.get("STATE_PATH") or os.environ.get("EXPOSURE_DB") or "/data/state.db"
app.state.store = Store(_default_state)

app.include_router(core_router)


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    return error_response(422, "validation_failed", "validation failed")


@app.exception_handler(Exception)
async def generic_exception_handler(request: Request, exc: Exception):
    return error_response(500, "internal_error", "internal error")


@app.middleware("http")
async def auth_and_body_middleware(request: Request, call_next):
    path = request.url.path
    raw = b""
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        raw = await request.body()
        if raw:
            try:
                body = json.loads(raw)
                request.state.body_parse_error = False
                request.state.parsed_body = body
            except Exception:
                request.state.body_parse_error = True
                request.state.parsed_body = None
        else:
            request.state.body_parse_error = False
            request.state.parsed_body = None

        async def receive():
            return {"type": "http.request", "body": raw}
        request._receive = receive
    else:
        request.state.body_parse_error = False
        request.state.parsed_body = None

    if path == "/health" or path.startswith("/_test/"):
        request.state.caller = None
        return await call_next(request)

    auth = request.headers.get("Authorization")
    if not auth or not auth.startswith("Bearer "):
        return error_response(401, "unauthenticated", "missing or invalid token")
    token = auth[len("Bearer "):]
    store: Store = request.app.state.store
    caller = store.caller_for_token(token)
    if caller is None:
        return error_response(401, "unauthenticated", "unknown token")
    request.state.caller = caller

    return await call_next(request)


# --- product-engineer owned endpoints (scans/changes/exposures/deployment get) ---

def _err(status: int, code: str, message: str):
    return JSONResponse(status_code=status, content={"error": {"code": code, "message": message}})


def _auth_role(request: Request, allowed):
    caller = getattr(request.state, "caller", None)
    if caller is None:
        return None, _err(401, "unauthenticated", "unauthenticated")
    role = caller.get("kind") or caller.get("role")
    if role not in allowed:
        return None, _err(403, "forbidden", "forbidden")
    return caller, None


def _body(request: Request):
    if getattr(request.state, "body_parse_error", False):
        return None, _err(422, "validation_failed", "invalid json")
    body = getattr(request.state, "parsed_body", None)
    if body is None:
        return None, _err(422, "validation_failed", "invalid json")
    return body, None


def _require_idem(request: Request):
    key = request.headers.get("Idempotency-Key")
    if key is None or not isinstance(key, str) or len(key) < 1 or len(key) > 200:
        return None, _err(422, "validation_failed", "invalid idempotency key")
    return key, None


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


@app.post('/deployments/{deployment_id}/scans')
async def post_scan(deployment_id: str, request: Request):
    caller, e = _auth_role(request, {"scanner"})
    if e: return e
    if not is_id(deployment_id) or not app.state.store.deployment_exists(deployment_id):
        return _err(404, "not_found", "not found")
    body, e = _body(request)
    if e: return e
    if not _validate_scan(body):
        return _err(422, "validation_failed", "validation failed")
    key, e = _require_idem(request)
    if e: return e
    caller_key = f"team:{caller['team_id']}" if caller.get('kind')=='team' else caller['kind']
    status, resp = app.state.store.post_scan(caller_key, key, str(request.url.path), deployment_id, body)
    return JSONResponse(status_code=status, content=resp)


@app.get('/deployments/{deployment_id}')
async def get_deployment(deployment_id: str, request: Request):
    caller, e = _auth_role(request, {"team","ops"})
    if e: return e
    if not is_id(deployment_id):
        return _err(404, "not_found", "not found")
    status, resp = app.state.store.get_deployment(caller, deployment_id)
    return JSONResponse(status_code=status, content=resp)


@app.post('/deployments/{deployment_id}/changes')
async def post_change(deployment_id: str, request: Request):
    caller, e = _auth_role(request, {"ops"})
    if e: return e
    if not is_id(deployment_id) or not app.state.store.deployment_exists(deployment_id):
        return _err(404, "not_found", "not found")
    body, e = _body(request)
    if e: return e
    if not _validate_change(body):
        return _err(422, "validation_failed", "validation failed")
    key, e = _require_idem(request)
    if e: return e
    caller_key = f"team:{caller['team_id']}" if caller.get('kind')=='team' else caller['kind']
    status, resp = app.state.store.post_change(caller_key, key, str(request.url.path), deployment_id, body)
    return JSONResponse(status_code=status, content=resp)


@app.get('/exposures')
async def get_exposures(request: Request, deployment_id: str | None = None, limit: int = 100, after: str | None = None):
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
    status, resp = app.state.store.get_exposures(caller, deployment_id=deployment_id, limit=limit, after=after)
    return JSONResponse(status_code=status, content=resp)
