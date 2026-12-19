import re
from typing import Any

ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
PKG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
VER_RE = re.compile(r"^(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})$")


def is_id(s: Any) -> bool:
    return isinstance(s, str) and bool(ID_RE.fullmatch(s))


def is_pkg(s: Any) -> bool:
    return isinstance(s, str) and bool(PKG_RE.fullmatch(s))


def parse_version(s: Any):
    if not isinstance(s, str):
        return None
    m = VER_RE.fullmatch(s)
    if not m:
        return None
    return tuple(int(x) for x in m.groups())


def version_str(t):
    return f"{t[0]}.{t[1]}.{t[2]}"


def cmp_version(a: str, b: str) -> int:
    pa = parse_version(a)
    pb = parse_version(b)
    if pa is None or pb is None:
        raise ValueError("bad version")
    return (pa > pb) - (pa < pb)


def version_in_range(v: str, r: dict) -> bool:
    intro = r.get("introduced")
    fixed = r.get("fixed")
    pv = parse_version(v)
    if pv is None:
        return False
    if intro is not None:
        pi = parse_version(intro)
        if pi is None or pv < pi:
            if pi is None:
                return False
            if pv < pi:
                return False
    if fixed is not None:
        pf = parse_version(fixed)
        if pf is None or not (pv < pf):
            if pf is None:
                return False
            if not (pv < pf):
                return False
    return True


def validate_range(r: Any) -> bool:
    if not isinstance(r, dict):
        return False
    allowed = {"introduced", "fixed"}
    if set(r.keys()) != allowed:
        # allow missing? no, must be named; but easier accept only these keys present
        if not set(r.keys()).issubset(allowed) or not allowed.issubset(set(r.keys())):
            # we'll be strict in caller
            pass
    if set(r.keys()) != {"introduced", "fixed"}:
        return False
    intro = r["introduced"]
    fixed = r["fixed"]
    if intro is not None and parse_version(intro) is None:
        return False
    if fixed is not None and parse_version(fixed) is None:
        return False
    if intro is not None and fixed is not None:
        if not (parse_version(intro) < parse_version(fixed)):
            return False
    return True


def err(code: str, message: str):
    return {"error": {"code": code, "message": message}}


def ensure_keys(obj: Any, allowed: set, required: set = None):
    if not isinstance(obj, dict):
        return False
    keys = set(obj.keys())
    if required is None:
        required = set()
    if not required.issubset(keys):
        return False
    if not keys.issubset(allowed):
        return False
    return True
