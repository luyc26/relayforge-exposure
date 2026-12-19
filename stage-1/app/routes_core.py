from __future__ import annotations

import hashlib
import json
from typing import Any, Dict, List, Optional, Tuple

from fastapi import APIRouter, Header, Request
from fastapi.responses import JSONResponse

from .domain import (
    ValidationError,
    compute_fix_by,
    compute_summary,
    is_valid_id,
    is_valid_name,
    parse_version,
    recompute_exposures,
    version_in_range,
    build_plan,
)
from .errors import error_response
from .store import Store, StoreError

router = APIRouter()


def get_store(request: Request) -> Store:
    return request.app.state.store


def json_body(request: Request) -> Dict[str, Any]:
    # parse body; caller should have read raw
    try:
        body = request.state.parsed_body
    except AttributeError:
        body = None
    if body is None:
        return {}
    return body


def require_json_object(body: Any) -> Dict[str, Any]:
    if not isinstance(body, dict):
        raise StoreError("validation_failed", "body must be object", 422)
    return body


def reject_extra_keys(obj: Dict[str, Any], allowed: set) -> None:
    extra = set(obj.keys()) - allowed
    if extra:
        raise StoreError("validation_failed", f"unknown fields: {sorted(extra)}", 422)


def require_str(obj: Dict[str, Any], key: str) -> str:
    if key not in obj:
        raise StoreError("validation_failed", f"missing {key}", 422)
    v = obj[key]
    if not isinstance(v, str):
        raise StoreError("validation_failed", f"{key} must be string", 422)
    return v


def require_int(obj: Dict[str, Any], key: str) -> int:
    if key not in obj:
        raise StoreError("validation_failed", f"missing {key}", 422)
    v = obj[key]
    if not isinstance(v, int) or isinstance(v, bool):
        raise StoreError("validation_failed", f"{key} must be integer", 422)
    return v


def require_day(obj: Dict[str, Any]) -> int:
    day = require_int(obj, "day")
    if day < 0:
        raise StoreError("validation_failed", "day must be >=0", 422)
    return day


def validate_package_name(name: str) -> None:
    if not is_valid_name(name):
        raise StoreError("validation_failed", "invalid package name", 422)


def validate_id(value: str, field: str = "id") -> None:
    if not is_valid_id(value):
        raise StoreError("validation_failed", f"invalid {field}", 422)


def validate_version_str(v: str) -> str:
    try:
        parse_version(v)
    except ValidationError:
        raise StoreError("validation_failed", "invalid version", 422)
    return v


def validate_range(rng: Any) -> Dict[str, Any]:
    if not isinstance(rng, dict):
        raise StoreError("validation_failed", "range must be object", 422)
    reject_extra_keys(rng, {"introduced", "fixed"})
    if "introduced" not in rng or "fixed" not in rng:
        # spec shows both keys; require both
        raise StoreError("validation_failed", "range missing keys", 422)
    intro = rng["introduced"]
    fixed = rng["fixed"]
    if intro is not None:
        if not isinstance(intro, str):
            raise StoreError("validation_failed", "introduced must be string or null", 422)
        validate_version_str(intro)
    if fixed is not None:
        if not isinstance(fixed, str):
            raise StoreError("validation_failed", "fixed must be string or null", 422)
        validate_version_str(fixed)
    if intro is not None and fixed is not None:
        if parse_version(intro) >= parse_version(fixed):
            raise StoreError("validation_failed", "introduced must be older than fixed", 422)
    return {"introduced": intro, "fixed": fixed}


def get_caller(request: Request) -> Dict[str, Any]:
    caller = getattr(request.state, "caller", None)
    if caller is None:
        # should have been set by auth middleware
        raise StoreError("unauthenticated", "missing token", 401)
    return caller


def require_role(request: Request, allowed: set):
    caller = get_caller(request)
    if caller["role"] not in allowed:
        # special case: team accessing other team's deployment handled elsewhere as 404
        raise StoreError("forbidden", "forbidden", 403)
    return caller


def idem_key(request: Request) -> str:
    key = request.headers.get("Idempotency-Key")
    if key is None or not isinstance(key, str) or len(key) < 1 or len(key) > 200:
        raise StoreError("validation_failed", "invalid Idempotency-Key", 422)
    return key


def fingerprint(method: str, path: str, body: Any) -> str:
    raw = json.dumps({"method": method, "path": path, "body": body}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def caller_scope(caller: Dict[str, Any]) -> str:
    role = caller["role"]
    if role == "team":
        return f"team:{caller['team_id']}"
    return role


def do_idempotent(request: Request, store: Store, body: Any, handler):
    caller = get_caller(request)
    key = idem_key(request)
    fp = fingerprint(request.method, request.url.path, body)
    scope = caller_scope(caller)
    with store.lock:
        existing = store.get_idempotent(scope, key)
        if existing is not None:
            if existing["fingerprint"] != fp:
                raise StoreError("idempotency_key_reuse", "idempotency key reuse", 409)
            return JSONResponse(status_code=existing["status"], content=existing["body"])
        # not seen: run handler which will validate and mutate
        status, resp_body = handler()
        store.record_idempotent(scope, key, fp, status, resp_body)
        store.save()
        return JSONResponse(status_code=status, content=resp_body)


def parse_after(after: str) -> Tuple[str, str]:
    if not isinstance(after, str) or "/" not in after:
        raise StoreError("validation_failed", "invalid after", 422)
    # split into exactly two ids by first? spec says "two ids joined by /"
    parts = after.split("/", 1)
    if len(parts) != 2:
        raise StoreError("validation_failed", "invalid after", 422)
    a, b = parts[0], parts[1]
    if not is_valid_id(a) or not is_valid_id(b):
        raise StoreError("validation_failed", "invalid after", 422)
    return a, b


# -------- endpoints --------

@router.get("/health")
def health():
    return JSONResponse(status_code=200, content={"ok": True})


@router.post("/_test/reset")
async def reset(request: Request):
    store = get_store(request)
    try:
        body = await request.json()
    except Exception:
        return error_response(422, "validation_failed", "invalid json")
    if not isinstance(body, dict):
        return error_response(422, "validation_failed", "body must be object")
    allowed = {"teams", "deployments", "feed_token", "scanner_token", "ops_token"}
    if set(body.keys()) != allowed:
        return error_response(422, "validation_failed", "invalid reset body")
    try:
        # validate
        teams = body["teams"]
        deployments = body["deployments"]
        if not isinstance(teams, list) or not isinstance(deployments, list):
            return error_response(422, "validation_failed", "teams/deployments must be lists")
        seen_team_ids = set()
        seen_tokens = set()
        norm_teams = []
        for t in teams:
            if not isinstance(t, dict) or set(t.keys()) != {"team_id", "token"}:
                return error_response(422, "validation_failed", "invalid team")
            tid = t["team_id"]; tok = t["token"]
            if not isinstance(tid, str) or not is_valid_id(tid):
                return error_response(422, "validation_failed", "invalid team_id")
            if not isinstance(tok, str) or not tok:
                return error_response(422, "validation_failed", "invalid token")
            if tid in seen_team_ids or tok in seen_tokens:
                return error_response(422, "validation_failed", "duplicate id/token")
            seen_team_ids.add(tid); seen_tokens.add(tok)
            norm_teams.append({"team_id": tid, "token": tok})
        norm_deps = []
        seen_dep_ids = set()
        for d in deployments:
            if not isinstance(d, dict) or set(d.keys()) != {"deployment_id", "team_id", "criticality", "windows"}:
                return error_response(422, "validation_failed", "invalid deployment")
            did = d["deployment_id"]; tid = d["team_id"]; crit = d["criticality"]; wins = d["windows"]
            if not isinstance(did, str) or not is_valid_id(did):
                return error_response(422, "validation_failed", "invalid deployment_id")
            if not isinstance(tid, str) or not is_valid_id(tid) or tid not in seen_team_ids:
                return error_response(422, "validation_failed", "invalid team_id")
            if not isinstance(crit, int) or isinstance(crit, bool) or crit < 1 or crit > 5:
                return error_response(422, "validation_failed", "invalid criticality")
            if not isinstance(wins, list) or len(wins) == 0:
                return error_response(422, "validation_failed", "invalid windows")
            seen_w = set()
            norm_w = []
            for w in wins:
                if not isinstance(w, int) or isinstance(w, bool) or w < 0 or w > 6:
                    return error_response(422, "validation_failed", "invalid windows")
                if w in seen_w:
                    return error_response(422, "validation_failed", "duplicate windows")
                seen_w.add(w); norm_w.append(w)
            if did in seen_dep_ids:
                return error_response(422, "validation_failed", "duplicate deployment_id")
            seen_dep_ids.add(did)
            norm_deps.append({"deployment_id": did, "team_id": tid, "criticality": crit, "windows": norm_w})
        feed_token = body["feed_token"]; scanner_token = body["scanner_token"]; ops_token = body["ops_token"]
        for tok in (feed_token, scanner_token, ops_token):
            if not isinstance(tok, str) or not tok:
                return error_response(422, "validation_failed", "invalid token")
            if tok in seen_tokens:
                return error_response(422, "validation_failed", "duplicate token")
            seen_tokens.add(tok)
        with store.lock:
            store.reset({
                "teams": norm_teams,
                "deployments": norm_deps,
                "feed_token": feed_token,
                "scanner_token": scanner_token,
                "ops_token": ops_token,
            })
        return JSONResponse(status_code=204, content=None)
    except StoreError as e:
        return error_response(e.status, e.code, e.message)


@router.get("/_test/export")
def export_state(request: Request):
    store = get_store(request)
    with store.lock:
        return JSONResponse(status_code=200, content=store.export_state())


@router.post("/_test/import")
async def import_state(request: Request):
    store = get_store(request)
    try:
        body = await request.json()
    except Exception:
        return error_response(422, "validation_failed", "invalid json")
    try:
        with store.lock:
            store.import_state(body)
        return JSONResponse(status_code=204, content=None)
    except StoreError as e:
        return error_response(e.status, e.code, e.message)
    except Exception:
        return error_response(422, "validation_failed", "invalid import")


@router.post("/releases")
async def post_release(request: Request):
    store = get_store(request)
    try:
        body = await request.json()
    except Exception:
        return error_response(422, "validation_failed", "invalid json")
    try:
        require_json_object(body)
        reject_extra_keys(body, {"package", "version", "day"})
        package = require_str(body, "package")
        version = require_str(body, "version")
        day = require_day(body)
        validate_package_name(package)
        validate_version_str(version)
        caller = get_caller(request)
        if caller["role"] != "feed":
            return error_response(403, "forbidden", "forbidden")
        def handler():
            # stale_time check after idempotency recognition? spec: repeat recognised before stale_time check.
            # so on new request we check stale_time at the point specified (after body validation, after idempotency key presence handled)
            # order: token, auth, ids in path, body, repeated key, stale_time, then state
            if day < store.state.get("highest_day", 0):
                raise StoreError("stale_time", "stale day", 409)
            pkg_rels = store.state.setdefault("releases", {}).setdefault(package, {})
            if version in pkg_rels:
                raise StoreError("already_released", "already released", 409)
            # accept
            store.check_and_update_day(day)
            pkg_rels[version] = day
            # releases don't change exposures except maybe none; but no advisory/deployment change
            resp = {"release": {"package": package, "version": version, "day": day}}
            return 201, resp
        return do_idempotent(request, store, body, handler)
    except StoreError as e:
        return error_response(e.status, e.code, e.message)


@router.post("/advisories")
async def post_advisory(request: Request):
    store = get_store(request)
    try:
        body = await request.json()
    except Exception:
        return error_response(422, "validation_failed", "invalid json")
    try:
        require_json_object(body)
        reject_extra_keys(body, {"advisory_id", "package", "ranges", "severity", "likelihood", "day"})
        advisory_id = require_str(body, "advisory_id")
        package = require_str(body, "package")
        day = require_day(body)
        severity = require_int(body, "severity")
        likelihood = require_int(body, "likelihood")
        if "ranges" not in body:
            raise StoreError("validation_failed", "missing ranges", 422)
        ranges = body["ranges"]
        validate_id(advisory_id, "advisory_id")
        validate_package_name(package)
        if not isinstance(ranges, list) or len(ranges) < 1 or len(ranges) > 10:
            raise StoreError("validation_failed", "invalid ranges", 422)
        norm_ranges = [validate_range(r) for r in ranges]
        if severity < 0 or severity > 100:
            raise StoreError("validation_failed", "invalid severity", 422)
        if likelihood < 0 or likelihood > 1000:
            raise StoreError("validation_failed", "invalid likelihood", 422)
        caller = get_caller(request)
        if caller["role"] != "feed":
            return error_response(403, "forbidden", "forbidden")
        def handler():
            if day < store.state.get("highest_day", 0):
                raise StoreError("stale_time", "stale day", 409)
            if advisory_id in store.state.get("advisories", {}):
                raise StoreError("already_exists", "advisory exists", 409)
            store.check_and_update_day(day)
            adv = {
                "advisory_id": advisory_id,
                "package": package,
                "ranges": norm_ranges,
                "severity": severity,
                "likelihood": likelihood,
                "published_day": day,
                "exploited_day": None,
            }
            store.state.setdefault("advisories", {})[advisory_id] = adv
            recompute_exposures(store.state, day)
            resp = {"advisory": {
                "advisory_id": advisory_id,
                "package": package,
                "ranges": norm_ranges,
                "severity": severity,
                "likelihood": likelihood,
                "published_day": day,
                "exploited_day": None,
            }}
            return 201, resp
        return do_idempotent(request, store, body, handler)
    except StoreError as e:
        return error_response(e.status, e.code, e.message)


@router.post("/advisories/{advisory_id}/exploited")
async def post_exploited(advisory_id: str, request: Request):
    store = get_store(request)
    caller = get_caller(request)
    if caller["role"] != "feed":
        return error_response(403, "forbidden", "forbidden")
    if not is_valid_id(advisory_id):
        return error_response(404, "not_found", "not found")
    with store.lock:
        if advisory_id not in store.state.get("advisories", {}):
            return error_response(404, "not_found", "not found")
    try:
        body = await request.json()
    except Exception:
        return error_response(422, "validation_failed", "invalid json")
    try:
        require_json_object(body)
        reject_extra_keys(body, {"day"})
        day = require_day(body)
        def handler():
            # id exists checked above; recheck under lock for safety
            if advisory_id not in store.state.get("advisories", {}):
                raise StoreError("not_found", "not found", 404)
            if day < store.state.get("highest_day", 0):
                raise StoreError("stale_time", "stale day", 409)
            adv = store.state["advisories"][advisory_id]
            if adv.get("exploited_day") is not None:
                raise StoreError("already_exploited", "already exploited", 409)
            store.check_and_update_day(day)
            adv["exploited_day"] = day
            resp_adv = {
                "advisory_id": adv["advisory_id"],
                "package": adv["package"],
                "ranges": adv["ranges"],
                "severity": adv["severity"],
                "likelihood": adv["likelihood"],
                "published_day": adv["published_day"],
                "exploited_day": adv["exploited_day"],
            }
            return 200, {"advisory": resp_adv}
        return do_idempotent(request, store, body, handler)
    except StoreError as e:
        return error_response(e.status, e.code, e.message)


@router.get("/advisories/{advisory_id}")
def get_advisory(advisory_id: str, request: Request):
    store = get_store(request)
    caller = getattr(request.state, "caller", None)
    if caller is None:
        return error_response(401, "unauthenticated", "unauthenticated")
    if caller["role"] != "ops":
        return error_response(403, "forbidden", "forbidden")
    if not is_valid_id(advisory_id):
        return error_response(404, "not_found", "not found")
    with store.lock:
        adv = store.state.get("advisories", {}).get(advisory_id)
        if not adv:
            return error_response(404, "not_found", "not found")
        resp_adv = {
            "advisory_id": adv["advisory_id"],
            "package": adv["package"],
            "ranges": adv["ranges"],
            "severity": adv["severity"],
            "likelihood": adv["likelihood"],
            "published_day": adv["published_day"],
            "exploited_day": adv.get("exploited_day"),
        }
        return JSONResponse(status_code=200, content={"advisory": resp_adv})

@router.post("/tokens")
async def post_tokens(request: Request):
    store = get_store(request)
    try:
        body = await request.json()
    except Exception:
        return error_response(422, "validation_failed", "invalid json")
    try:
        require_json_object(body)
        # body names exactly one of role, feed or scanner, and team_id; anything else is 422
        # also carries day
        allowed = {"team_id", "token", "day", "role"}
        reject_extra_keys(body, allowed)
        if "token" not in body or "day" not in body or "team_id" not in body:
            raise StoreError("validation_failed", "missing fields", 422)
        team_id = require_str(body, "team_id")
        token = require_str(body, "token")
        day = require_day(body)
        validate_id(team_id, "team_id")
        if not token:
            raise StoreError("validation_failed", "token must be non-empty", 422)
        # must name exactly one of role, feed or scanner, and team_id
        # Interpret spec: body contains team_id and exactly one of (role=feed/scanner?) OR keys feed/scanner.
        # Spec text: "The body names exactly one of role, feed or scanner, and team_id; anything else is 422."
        # Example given: {"team_id":"t1","token":"...","day":12} - that names team_id but none of role/feed/scanner? Wait let me re-read.
        has_role = "role" in body
        # The example shows team_id+token+day only. That contradicts "exactly one of role, feed or scanner, and team_id".
        # Maybe it means: names exactly one of (role='feed'/'scanner'/'team'? ) and team_id? Let's read carefully.
        pass
        # We'll handle below with careful logic.
        caller = get_caller(request)
        if caller["role"] != "ops":
            return error_response(403, "forbidden", "forbidden")

        def handler():
            # determine target
            # Acceptable forms:
            # - {"team_id":..., "token":..., "day":...} => rotate team token (example)
            # - {"role":"feed","token":..., "day":...,"team_id"? no} not matching
            # Need to be robust but spec-compliant.
            target_role = None
            target_team = None
            if has_role:
                role_val = body["role"]
                if not isinstance(role_val, str) or role_val not in ("feed", "scanner", "team"):
                    raise StoreError("validation_failed", "invalid role", 422)
                target_role = role_val
                if role_val == "team":
                    target_team = team_id
                else:
                    # role feed/scanner - team_id must not be meaningful? but spec says names team_id...
                    # be strict: allow team_id only when role==team
                    # but example has no role.
                    target_team = None
            else:
                # no role field: treat as team token rotation (per example)
                target_role = "team"
                target_team = team_id

            if target_role == "team":
                if target_team not in store.state.get("teams", {}):
                    raise StoreError("not_found", "unknown team", 404)
            # token uniqueness across all held or ever held
            if token in store.state.get("tokens_seen", set()):
                raise StoreError("token_taken", "token already used", 409)
            if day < store.state.get("highest_day", 0):
                raise StoreError("stale_time", "stale day", 409)
            store.check_and_update_day(day)
            # apply
            if target_role == "team":
                old = store.state["teams"][target_team]["token"]
                store.state["teams"][target_team]["token"] = token
                # old token becomes unknown
                store.state.get("token_owners", {}).pop(old, None)
                store.state["token_owners"][token] = ("team", target_team)
            elif target_role == "feed":
                old = store.state.get("feed_token")
                store.state["feed_token"] = token
                if old:
                    store.state.get("token_owners", {}).pop(old, None)
                store.state["token_owners"][token] = ("feed", None)
            elif target_role == "scanner":
                old = store.state.get("scanner_token")
                store.state["scanner_token"] = token
                if old:
                    store.state.get("token_owners", {}).pop(old, None)
                store.state["token_owners"][token] = ("scanner", None)
            elif target_role == "ops":
                old = store.state.get("ops_token")
                store.state["ops_token"] = token
                if old:
                    store.state.get("token_owners", {}).pop(old, None)
                store.state["token_owners"][token] = ("ops", None)
            store.state.setdefault("tokens_seen", set()).add(token)
            resp = {"token": {"team_id": target_team, "day": day}} if target_role == "team" else {"token": {"role": target_role, "day": day}}
            # but spec example shows team_id in response. For feed/scanner not specified; be safe.
            if target_role == "team":
                resp = {"token": {"team_id": target_team, "day": day}}
            else:
                # include role
                resp = {"token": {"role": target_role, "day": day}}
            return 200, resp
        return do_idempotent(request, store, body, handler)
    except StoreError as e:
        return error_response(e.status, e.code, e.message)


@router.post("/plans")
async def post_plan(request: Request):
    store = get_store(request)
    try:
        body = await request.json()
    except Exception:
        return error_response(422, "validation_failed", "invalid json")
    try:
        require_json_object(body)
        reject_extra_keys(body, {"day", "slots"})
        day = require_day(body)
        slots = require_int(body, "slots")
        if slots < 0 or slots > 1000:
            raise StoreError("validation_failed", "invalid slots", 422)
        caller = get_caller(request)
        if caller["role"] != "ops":
            return error_response(403, "forbidden", "forbidden")
        def handler():
            if day < store.state.get("highest_day", 0):
                raise StoreError("stale_time", "stale day", 409)
            if str(day) in store.state.get("plans", {}):
                raise StoreError("already_planned", "plan exists", 409)
            # build plan uses current state; must consider current highest_day? plan is for day.
            # Also stale_time rule: day < highest accepted => stale. day == ok.
            # Accepting this request sets highest_day to max(highest_day, day)
            store.check_and_update_day(day)
            upgrades = build_plan(store.state, day, slots)
            plan = {"day": day, "slots": slots, "upgrades": upgrades}
            store.state.setdefault("plans", {})[str(day)] = plan
            return 201, {"plan": plan}
        return do_idempotent(request, store, body, handler)
    except StoreError as e:
        return error_response(e.status, e.code, e.message)


@router.get("/summary")
def get_summary(request: Request):
    store = get_store(request)
    caller = getattr(request.state, "caller", None)
    if caller is None:
        return error_response(401, "unauthenticated", "unauthenticated")
    if caller["role"] != "ops":
        return error_response(403, "forbidden", "forbidden")
    with store.lock:
        return JSONResponse(status_code=200, content=compute_summary(store.state))
