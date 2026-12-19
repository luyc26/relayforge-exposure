from __future__ import annotations

import json
import os

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError

from .errors import error_response
from .routes_core import router as core_router
from .routes_product import router as product_router
from .store import Store

app = FastAPI()
# compatibility for mixed fastapi/starlette versions in local validation env
try:
    app.max_body_size
except Exception:
    try:
        app.max_body_size = None
    except Exception:
        pass
_default_state = os.environ.get("STATE_PATH") or os.environ.get("EXPOSURE_DB") or "/data/state.db"
app.state.store = Store(_default_state)

app.include_router(core_router)
app.include_router(product_router)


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

    if path == "/health" or path.startswith("/_test/") or path == "/dashboard":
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
