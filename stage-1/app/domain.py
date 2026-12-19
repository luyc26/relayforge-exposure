from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Optional, Tuple

NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
VER_RE = re.compile(r"^(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})$")


class ValidationError(ValueError):
    pass


def is_valid_name(name: str) -> bool:
    return isinstance(name, str) and bool(NAME_RE.match(name))


def is_valid_id(value: str) -> bool:
    return isinstance(value, str) and bool(ID_RE.match(value))


def parse_version(text: str) -> Tuple[int, int, int]:
    if not isinstance(text, str):
        raise ValidationError("version must be string")
    m = VER_RE.match(text)
    if not m:
        raise ValidationError("invalid version")
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def version_cmp(a: str, b: str) -> int:
    pa, pb = parse_version(a), parse_version(b)
    return (pa > pb) - (pa < pb)


def version_in_range(version: str, rng: Dict[str, Any]) -> bool:
    # rng already validated
    v = parse_version(version)
    intro = rng.get("introduced")
    fixed = rng.get("fixed")
    if intro is not None and v < parse_version(intro):
        return False
    if fixed is not None and v >= parse_version(fixed):
        return False
    return True


def exposed_to_any(version: str, ranges: List[Dict[str, Any]]) -> bool:
    return any(version_in_range(version, r) for r in ranges)


def compute_fix_by(opened_day: int, severity: int) -> int:
    if severity >= 90:
        return opened_day + 7
    if severity >= 70:
        return opened_day + 30
    if severity >= 40:
        return opened_day + 90
    return opened_day + 180


def is_window_day(day: int, windows: List[int]) -> bool:
    return (day % 7) in set(windows)


def exposure_key(dep_id: str, adv_id: str) -> str:
    return f"{dep_id}\x00{adv_id}"


def recompute_exposures(state: Dict[str, Any], changed_day: int) -> None:
    """Recompute open/closed exposures based on current scans and advisories.
    changed_day is the day triggering recomputation (open day for new exposures).
    Preserves fix_by of already-open exposures; creates new exposure records when
    an exposure opens (including reopen) with opened_day=changed_day.
    """
    exposures: Dict[str, Dict[str, Any]] = state.setdefault("exposures", {})
    deployments = state.get("deployments", {})
    advisories = state.get("advisories", {})
    highest_day = state.get("highest_day", 0)

    # Build set of currently exposed pairs
    current: Dict[str, Dict[str, Any]] = {}
    for dep_id, dep in deployments.items():
        pkgs = dep.get("packages", {})  # package -> version
        for adv_id, adv in advisories.items():
            pkg = adv["package"]
            if pkg not in pkgs:
                continue
            ver = pkgs[pkg]
            if exposed_to_any(ver, adv["ranges"]):
                k = exposure_key(dep_id, adv_id)
                current[k] = {
                    "deployment_id": dep_id,
                    "advisory_id": adv_id,
                    "package": pkg,
                    "version": ver,
                }

    # Close exposures no longer holding
    for k, ex in list(exposures.items()):
        if ex.get("status") != "open":
            continue
        if k not in current:
            ex["status"] = "closed"
            ex["closed_day"] = changed_day

    # Open/update exposures that hold
    for k, info in current.items():
        ex = exposures.get(k)
        if ex and ex.get("status") == "open":
            # still open; version may have changed but it's same exposure; keep opened_day/fix_by
            ex["version"] = info["version"]
            ex["package"] = info["package"]
            continue
        # open new (or reopen)
        adv = advisories[info["advisory_id"]]
        opened_day = changed_day
        exposures[k] = {
            "deployment_id": info["deployment_id"],
            "advisory_id": info["advisory_id"],
            "package": info["package"],
            "version": info["version"],
            "opened_day": opened_day,
            "fix_by": compute_fix_by(opened_day, int(adv["severity"])),
            "status": "open",
        }

    # Ensure no stray fields; overdue/exploited computed on read
    state["highest_day"] = max(highest_day, state.get("highest_day", 0))


def exposure_view(state: Dict[str, Any], ex: Dict[str, Any], as_of_day: Optional[int] = None) -> Dict[str, Any]:
    if as_of_day is None:
        as_of_day = state.get("highest_day", 0)
    adv = state["advisories"][ex["advisory_id"]]
    exploited = adv.get("exploited_day") is not None
    return {
        "deployment_id": ex["deployment_id"],
        "advisory_id": ex["advisory_id"],
        "package": ex["package"],
        "version": ex["version"],
        "opened_day": ex["opened_day"],
        "fix_by": ex["fix_by"],
        "exploited": exploited,
        "overdue": as_of_day > ex["fix_by"],
    }


def iter_open_exposures(state: Dict[str, Any]) -> List[Dict[str, Any]]:
    exs = [ex for ex in state.get("exposures", {}).values() if ex.get("status") == "open"]
    exs.sort(key=lambda e: (e["deployment_id"], e["advisory_id"]))
    return exs


def weight_for(state: Dict[str, Any], ex: Dict[str, Any], day: int) -> int:
    dep = state["deployments"][ex["deployment_id"]]
    adv = state["advisories"][ex["advisory_id"]]
    criticality = int(dep["criticality"])
    severity = int(adv["severity"])
    exploited_mult = 10 if (adv.get("exploited_day") is not None and adv["exploited_day"] <= day) else 1
    overdue_mult = 5 if day > ex["fix_by"] else 1
    return criticality * severity * exploited_mult * overdue_mult


def newest_version(versions: Iterable[str]) -> str:
    best = None
    for v in versions:
        if best is None or version_cmp(v, best) > 0:
            best = v
    if best is None:
        raise ValueError("no versions")
    return best


def oldest_version_newer_than(versions: Iterable[str], current: str) -> Optional[str]:
    candidates = [v for v in versions if version_cmp(v, current) > 0]
    if not candidates:
        return None
    # oldest among those newer than current
    best = candidates[0]
    for v in candidates[1:]:
        if version_cmp(v, best) < 0:
            best = v
    return best


def build_plan(state: Dict[str, Any], day: int, slots: int) -> List[Dict[str, str]]:
    # Implements §14 policy exactly.
    deployments = state.get("deployments", {})
    releases = state.get("releases", {})  # package -> {version: release_day}
    open_exs = iter_open_exposures(state)

    candidates: List[Tuple[int, str, str, Dict[str, Any]]] = []
    for ex in open_exs:
        dep = deployments[ex["deployment_id"]]
        if not is_window_day(day, dep.get("windows", [])):
            continue
        pkg = ex["package"]
        current = dep.get("packages", {}).get(pkg)
        if current is None:
            continue
        pkg_releases = releases.get(pkg, {})
        # some released version newer than current would close this exposure?
        closing = None
        for v in pkg_releases.keys():
            if version_cmp(v, current) <= 0:
                continue
            if not exposed_to_any(v, state["advisories"][ex["advisory_id"]]["ranges"]):
                closing = v
                break
        if closing is None:
            continue
        w = weight_for(state, ex, day)
        candidates.append((w, ex["deployment_id"], ex["advisory_id"], ex))

    # rank: weight desc, deployment_id asc, advisory_id asc
    candidates.sort(key=lambda t: (-t[0], t[1], t[2]))

    upgrades: List[Dict[str, str]] = []
    used_dep_pkg = set()
    used_dep = set()  # at most one per deployment? spec says "at most one per deployment and package" (so one per dep-package). Also rule 3 says "at most one per deployment and package" - not one per deployment total.
    # Wait: rule 3 says "and at most one per deployment and package" - so (dep,pkg) unique.
    for _w, dep_id, _adv_id, ex in candidates:
        if len(upgrades) >= slots:
            break
        pkg = ex["package"]
        key = (dep_id, pkg)
        if key in used_dep_pkg:
            continue
        dep = deployments[dep_id]
        current = dep.get("packages", {}).get(pkg)
        if current is None:
            continue
        pkg_releases = releases.get(pkg, {})
        adv = state["advisories"][ex["advisory_id"]]
        # oldest released version newer than current that lies outside every range of that advisory
        # "outside every range of that advisory" - advisory has ranges list; exposed if inside ANY range? wait.
        # exposure means version inside one of advisory's ranges. So closing means not inside any range.
        candidates_v = [v for v in pkg_releases.keys() if version_cmp(v, current) > 0 and not exposed_to_any(v, adv["ranges"])]
        if not candidates_v:
            continue
        # oldest among those
        target = candidates_v[0]
        for v in candidates_v[1:]:
            if version_cmp(v, target) < 0:
                target = v
        upgrades.append({"deployment_id": dep_id, "package": pkg, "version": target})
        used_dep_pkg.add(key)
    return upgrades


def compute_summary(state: Dict[str, Any]) -> Dict[str, int]:
    day = state.get("highest_day", 0)
    open_exs = iter_open_exposures(state)
    overdue = 0
    exploited_open = 0
    risk = 0
    for ex in open_exs:
        view = exposure_view(state, ex, day)
        if view["overdue"]:
            overdue += 1
        if view["exploited"]:
            exploited_open += 1
        risk += weight_for(state, ex, day)
    return {
        "day": day,
        "open_exposures": len(open_exs),
        "overdue": overdue,
        "exploited_open": exploited_open,
        "risk": risk,
    }
