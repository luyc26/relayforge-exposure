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

app = FastAPI()
_default_state = os.environ.get("STATE_PATH", "/data/state.json")
app.state.store = Store(_default_state)

# mount core routes
app.include_router(core_router)

# Product engineer will add product routes here/import them.
try:
    from .routes_product import router as product_router
    app.include_router(product_router)
except Exception:
    pass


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

    # auth check
    if path == "/health" or path.startswith("/_test/"):
        request.state.caller = None
        return await call_next(request)

    auth = request.headers.get("Authorization")
    if not auth or not auth.startswith("Bearer "):
        return error_response(401, "unauthenticated", "missing or invalid token")
    token = auth[len("Bearer "):]
    store: Store = request.app.state.store
    with store.lock:
        caller = store.caller_for_token(token)
    if caller is None:
        return error_response(401, "unauthenticated", "unknown token")
    request.state.caller = caller

    if getattr(request.state, "body_parse_error", False):
        return error_response(422, "validation_failed", "invalid json")

    return await call_next(request)@app.post('/deployments/{deployment_id}/scans')
async def post_scan(deployment_id: str, request: Request):
    caller, err_resp = auth_and_role(request, {"scanner"})
    if err_resp:
        return err_resp
    if not is_id(deployment_id) or not store.deployment_exists(deployment_id):
        return json_error(404, "not_found", "not found")
    raw = await request.body()
    body, berr = parse_json_body(raw)
    if berr:
        return berr
    ok, _ = validate_scan_body(body)
    if not ok:
        return json_error(422, "validation_failed", "validation failed")
    key, kerr = require_idempotency_key(request)
    if kerr:
        return kerr
    status, resp = store.post_scan(caller["kind"], key, str(request.url.path), deployment_id, body)
    return JSONResponse(status_code=status, content=resp)


@app.post('/deployments/{deployment_id}/changes')
async def post_change(deployment_id: str, request: Request):
    caller, err_resp = auth_and_role(request, {"ops"})
    if err_resp:
        return err_resp
    if not is_id(deployment_id) or not store.deployment_exists(deployment_id):
        return json_error(404, "not_found", "not found")
    raw = await request.body()
    body, berr = parse_json_body(raw)
    if berr:
        return berr
    if not validate_change_body(body):
        return json_error(422, "validation_failed", "validation failed")
    key, kerr = require_idempotency_key(request)
    if kerr:
        return kerr
    status, resp = store.post_change(caller["kind"], key, str(request.url.path), deployment_id, body)
    return JSONResponse(status_code=status, content=resp)



