import json
import os
import sqlite3
import threading
import time
from typing import Any, Dict, Optional, Tuple, List

from .util import (
    is_id, is_pkg, is_ecosystem, is_valid_version, cmp_version, version_in_range,
    validate_range, err, ensure_keys, same_version
)

DB_PATH = os.environ.get("EXPOSURE_DB", os.path.join(os.path.dirname(__file__), "..", "data", "state.db"))


class _VersionKey:
    def __init__(self, ecosystem, version):
        self.ecosystem = ecosystem
        self.version = version
    def __lt__(self, other):
        return cmp_version(self.ecosystem, self.version, other.version) < 0
    def __gt__(self, other):
        return cmp_version(self.ecosystem, self.version, other.version) > 0
    def __eq__(self, other):
        return cmp_version(self.ecosystem, self.version, other.version) == 0


class Store:
    def __init__(self, db_path: str = None):
        self.db_path = db_path or DB_PATH
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        self.lock = threading.RLock()
        self._init_db()

    def _conn(self):
        c = sqlite3.connect(self.db_path, timeout=30, isolation_level=None, check_same_thread=False)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA synchronous=FULL")
        c.execute("PRAGMA busy_timeout=30000")
        return c

    def _init_db(self):
        with self.lock:
            c = self._conn()
            try:
                c.executescript('''
                CREATE TABLE IF NOT EXISTS meta (
                    k TEXT PRIMARY KEY,
                    v TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS teams (
                    team_id TEXT PRIMARY KEY,
                    token TEXT NOT NULL UNIQUE
                );
                CREATE TABLE IF NOT EXISTS deployments (
                    deployment_id TEXT PRIMARY KEY,
                    team_id TEXT NOT NULL,
                    criticality INTEGER NOT NULL,
                    windows TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS tokens (
                    role TEXT PRIMARY KEY,
                    token TEXT NOT NULL UNIQUE
                );
                CREATE TABLE IF NOT EXISTS releases (
                    ecosystem TEXT NOT NULL,
                    package TEXT NOT NULL,
                    version TEXT NOT NULL,
                    day INTEGER NOT NULL,
                    yanked_day INTEGER,
                    PRIMARY KEY(ecosystem, package, version)
                );
                CREATE TABLE IF NOT EXISTS advisories (
                    advisory_id TEXT PRIMARY KEY,
                    ecosystem TEXT NOT NULL,
                    package TEXT NOT NULL,
                    ranges_json TEXT NOT NULL,
                    severity INTEGER NOT NULL,
                    likelihood INTEGER NOT NULL,
                    published_day INTEGER NOT NULL,
                    exploited_day INTEGER
                );
                CREATE TABLE IF NOT EXISTS scans (
                    deployment_id TEXT NOT NULL,
                    day INTEGER NOT NULL,
                    packages_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS deployment_state (
                    deployment_id TEXT PRIMARY KEY,
                    packages_json TEXT NOT NULL,
                    last_scan_day INTEGER
                );
                CREATE TABLE IF NOT EXISTS changes (
                    deployment_id TEXT NOT NULL,
                    day INTEGER NOT NULL,
                    criticality INTEGER,
                    windows_json TEXT,
                    seq INTEGER PRIMARY KEY AUTOINCREMENT
                );
                CREATE TABLE IF NOT EXISTS plans (
                    day INTEGER PRIMARY KEY,
                    slots INTEGER NOT NULL,
                    upgrades_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS exposures (
                    deployment_id TEXT NOT NULL,
                    advisory_id TEXT NOT NULL,
                    ecosystem TEXT NOT NULL,
                    package TEXT NOT NULL,
                    version TEXT NOT NULL,
                    opened_day INTEGER NOT NULL,
                    fix_by INTEGER NOT NULL,
                    closed_day INTEGER,
                    PRIMARY KEY(deployment_id, advisory_id, opened_day)
                );
                CREATE TABLE IF NOT EXISTS freezes (
                    deployment_id TEXT NOT NULL,
                    from_day INTEGER NOT NULL,
                    until_day INTEGER NOT NULL,
                    day INTEGER NOT NULL,
                    seq INTEGER PRIMARY KEY AUTOINCREMENT
                );
                CREATE TABLE IF NOT EXISTS idempotency (
                    caller TEXT NOT NULL,
                    idem_key TEXT NOT NULL,
                    path TEXT NOT NULL,
                    body_hash TEXT NOT NULL,
                    status INTEGER NOT NULL,
                    response_json TEXT NOT NULL,
                    PRIMARY KEY(caller, idem_key)
                );
                CREATE TABLE IF NOT EXISTS seen_tokens (
                    token TEXT PRIMARY KEY
                );
                ''')
                c.execute("INSERT OR IGNORE INTO meta(k,v) VALUES('highest_day','0')")
            finally:
                c.close()

    # --- meta/state helpers ---
    def get_highest_day(self) -> int:
        with self.lock:
            c = self._conn()
            try:
                row = c.execute("SELECT v FROM meta WHERE k='highest_day'").fetchone()
                return int(row["v"]) if row else 0
            finally:
                c.close()

    def _set_highest_day(self, cconn, day: int):
        cconn.execute("UPDATE meta SET v=? WHERE k='highest_day' AND CAST(v AS INTEGER) < ?", (str(day), day))
        # if no row updated but day not greater, ignore; but ensure exists
        row = cconn.execute("SELECT v FROM meta WHERE k='highest_day'").fetchone()
        if not row:
            cconn.execute("INSERT INTO meta(k,v) VALUES('highest_day',?)", (str(day),))

    def _bump_day_on_success(self, cconn, day: int, status: int):
        if status in (200, 201):
            cur = cconn.execute("SELECT v FROM meta WHERE k='highest_day'").fetchone()
            highest = int(cur["v"]) if cur else 0
            if day > highest:
                cconn.execute("UPDATE meta SET v=? WHERE k='highest_day'", (str(day),))

    # --- auth ---
    def caller_for_token(self, token: str) -> Optional[Dict[str, Any]]:
        with self.lock:
            c = self._conn()
            try:
                row = c.execute("SELECT role, token FROM tokens WHERE token=?", (token,)).fetchone()
                if row:
                    return {"kind": row["role"], "role": row["role"], "token": token}
                row = c.execute("SELECT team_id, token FROM teams WHERE token=?", (token,)).fetchone()
                if row:
                    return {"kind": "team", "team_id": row["team_id"], "token": token}
                return None
            finally:
                c.close()

    # --- reset/export/import ---
    def reset(self, body: Dict[str, Any]) -> Tuple[int, Any]:
        # validation done by caller; this assumes valid
        with self.lock:
            c = self._conn()
            try:
                c.execute("BEGIN IMMEDIATE")
                for stmt in [
                    "DELETE FROM teams","DELETE FROM deployments","DELETE FROM tokens","DELETE FROM releases",
                    "DELETE FROM advisories","DELETE FROM scans","DELETE FROM deployment_state","DELETE FROM changes",
                    "DELETE FROM plans","DELETE FROM exposures","DELETE FROM freezes","DELETE FROM idempotency","DELETE FROM meta",
                    "DELETE FROM seen_tokens"
                ]:
                    c.execute(stmt)
                c.execute("INSERT INTO meta(k,v) VALUES('highest_day','0')")
                for t in body["teams"]:
                    c.execute("INSERT INTO teams(team_id, token) VALUES(?,?)", (t["team_id"], t["token"]))
                for d in body["deployments"]:
                    c.execute("INSERT INTO deployments(deployment_id,team_id,criticality,windows) VALUES(?,?,?,?)",
                              (d["deployment_id"], d["team_id"], d["criticality"], json.dumps(d["windows"])) )
                    c.execute("INSERT INTO deployment_state(deployment_id,packages_json,last_scan_day) VALUES(?,?,NULL)",
                              (d["deployment_id"], json.dumps([])))
                c.execute("INSERT INTO tokens(role,token) VALUES('feed',?)", (body["feed_token"],))
                c.execute("INSERT INTO tokens(role,token) VALUES('scanner',?)", (body["scanner_token"],))
                c.execute("INSERT INTO tokens(role,token) VALUES('ops',?)", (body["ops_token"],))
                for tok in [body["feed_token"], body["scanner_token"], body["ops_token"]] + [t["token"] for t in body["teams"]]:
                    c.execute("INSERT OR IGNORE INTO seen_tokens(token) VALUES(?)", (tok,))
                c.execute("COMMIT")
                return 204, None
            except Exception:
                c.execute("ROLLBACK")
                raise
            finally:
                c.close()

    def export_state(self) -> Dict[str, Any]:
        with self.lock:
            c = self._conn()
            try:
                def q(sql):
                    return [dict(r) for r in c.execute(sql).fetchall()]
                state = {
                    "format": "exposure-stage2-v1",
                    "meta": q("SELECT k,v FROM meta ORDER BY k"),
                    "teams": q("SELECT team_id,token FROM teams ORDER BY team_id"),
                    "deployments": q("SELECT deployment_id,team_id,criticality,windows FROM deployments ORDER BY deployment_id"),
                    "tokens": q("SELECT role,token FROM tokens ORDER BY role"),
                    "releases": q("SELECT ecosystem,package,version,day,yanked_day FROM releases ORDER BY ecosystem,package,version"),
                    "advisories": q("SELECT advisory_id,ecosystem,package,ranges_json,severity,likelihood,published_day,exploited_day FROM advisories ORDER BY advisory_id"),
                    "scans": q("SELECT deployment_id,day,packages_json,rowid as seq FROM scans ORDER BY rowid"),
                    "deployment_state": q("SELECT deployment_id,packages_json,last_scan_day FROM deployment_state ORDER BY deployment_id"),
                    "changes": q("SELECT deployment_id,day,criticality,windows_json,seq FROM changes ORDER BY seq"),
                    "plans": q("SELECT day,slots,upgrades_json FROM plans ORDER BY day"),
                    "exposures": q("SELECT deployment_id,advisory_id,ecosystem,package,version,opened_day,fix_by,closed_day FROM exposures ORDER BY deployment_id,advisory_id,opened_day"),
                    "freezes": q("SELECT deployment_id,from_day,until_day,day,seq FROM freezes ORDER BY seq"),
                    "idempotency": q("SELECT caller,idem_key,path,body_hash,status,response_json FROM idempotency ORDER BY caller,idem_key"),
                    "seen_tokens": q("SELECT token FROM seen_tokens ORDER BY token"),
                }
                return state
            finally:
                c.close()

    def import_state(self, doc: Any) -> Tuple[int, Any]:
        if not isinstance(doc, dict):
            return 422, err("validation_failed", "invalid import document")
        fmt = doc.get("format")
        if fmt not in ("exposure-stage1-v1", "exposure-stage2-v1"):
            return 422, err("validation_failed", "invalid import document")
        if fmt == "exposure-stage2-v1":
            required = {"format","meta","teams","deployments","tokens","releases","advisories","scans","deployment_state","changes","plans","exposures","freezes","idempotency","seen_tokens"}
            if not required.issubset(set(doc.keys())):
                return 422, err("validation_failed", "invalid import document")
        else:
            required = {"format","meta","teams","deployments","tokens","releases","advisories","scans","deployment_state","changes","plans","exposures","idempotency"}
            if not required.issubset(set(doc.keys())):
                return 422, err("validation_failed", "invalid import document")
        with self.lock:
            c = self._conn()
            try:
                c.execute("BEGIN IMMEDIATE")
                for stmt in [
                    "DELETE FROM teams","DELETE FROM deployments","DELETE FROM tokens","DELETE FROM releases",
                    "DELETE FROM advisories","DELETE FROM scans","DELETE FROM deployment_state","DELETE FROM changes",
                    "DELETE FROM plans","DELETE FROM exposures","DELETE FROM freezes","DELETE FROM idempotency","DELETE FROM meta",
                    "DELETE FROM seen_tokens"
                ]:
                    c.execute(stmt)
                for r in doc["meta"]:
                    c.execute("INSERT INTO meta(k,v) VALUES(?,?)", (r["k"], str(r["v"])))
                for r in doc["teams"]:
                    c.execute("INSERT INTO teams(team_id,token) VALUES(?,?)", (r["team_id"], r["token"]))
                for r in doc["deployments"]:
                    c.execute("INSERT INTO deployments(deployment_id,team_id,criticality,windows) VALUES(?,?,?,?)",
                              (r["deployment_id"], r["team_id"], r["criticality"], r["windows"]))
                for r in doc["tokens"]:
                    c.execute("INSERT INTO tokens(role,token) VALUES(?,?)", (r["role"], r["token"]))
                for r in doc["releases"]:
                    eco = r.get("ecosystem", "plain")
                    c.execute("INSERT INTO releases(ecosystem,package,version,day,yanked_day) VALUES(?,?,?,?,?)",
                              (eco, r["package"], r["version"], r["day"], r.get("yanked_day")))
                for r in doc["advisories"]:
                    eco = r.get("ecosystem", "plain")
                    c.execute("INSERT INTO advisories(advisory_id,ecosystem,package,ranges_json,severity,likelihood,published_day,exploited_day) VALUES(?,?,?,?,?,?,?,?)",
                              (r["advisory_id"], eco, r["package"], r["ranges_json"], r["severity"], r["likelihood"], r["published_day"], r["exploited_day"]))
                for r in doc["scans"]:
                    pkgs = json.loads(r["packages_json"]) if isinstance(r["packages_json"], str) else r["packages_json"]
                    norm=[]
                    for p in pkgs:
                        pp = dict(p)
                        pp.setdefault("ecosystem","plain")
                        norm.append(pp)
                    c.execute("INSERT INTO scans(deployment_id,day,packages_json) VALUES(?,?,?)", (r["deployment_id"], r["day"], json.dumps(norm)))
                for r in doc["deployment_state"]:
                    pkgs = json.loads(r["packages_json"]) if isinstance(r["packages_json"], str) else r["packages_json"]
                    norm=[]
                    for p in pkgs:
                        pp = dict(p)
                        pp.setdefault("ecosystem","plain")
                        norm.append(pp)
                    c.execute("INSERT INTO deployment_state(deployment_id,packages_json,last_scan_day) VALUES(?,?,?)",
                              (r["deployment_id"], json.dumps(norm), r["last_scan_day"]))
                for r in doc["changes"]:
                    c.execute("INSERT INTO changes(deployment_id,day,criticality,windows_json,seq) VALUES(?,?,?,?,?)",
                              (r["deployment_id"], r["day"], r["criticality"], r["windows_json"], r["seq"]))
                for r in doc["plans"]:
                    upgrades = json.loads(r["upgrades_json"]) if isinstance(r["upgrades_json"], str) else r["upgrades_json"]
                    norm=[]
                    for u in upgrades:
                        uu=dict(u); uu.setdefault("ecosystem","plain"); norm.append(uu)
                    c.execute("INSERT INTO plans(day,slots,upgrades_json) VALUES(?,?,?)", (r["day"], r["slots"], json.dumps(norm)))
                for r in doc["exposures"]:
                    eco = r.get("ecosystem", "plain")
                    c.execute("INSERT INTO exposures(deployment_id,advisory_id,ecosystem,package,version,opened_day,fix_by,closed_day) VALUES(?,?,?,?,?,?,?,?)",
                              (r["deployment_id"], r["advisory_id"], eco, r["package"], r["version"], r["opened_day"], r["fix_by"], r["closed_day"]))
                for r in doc.get("freezes", []):
                    c.execute("INSERT INTO freezes(deployment_id,from_day,until_day,day,seq) VALUES(?,?,?,?,?)",
                              (r["deployment_id"], r["from_day"], r["until_day"], r["day"], r["seq"]))
                for r in doc["idempotency"]:
                    c.execute("INSERT INTO idempotency(caller,idem_key,path,body_hash,status,response_json) VALUES(?,?,?,?,?,?)",
                              (r["caller"], r["idem_key"], r["path"], r["body_hash"], r["status"], r["response_json"]))
                for r in doc.get("seen_tokens", []):
                    tok = r["token"] if isinstance(r, dict) else r
                    c.execute("INSERT OR IGNORE INTO seen_tokens(token) VALUES(?)", (tok,))
                # ensure seen_tokens contains current tokens
                for r in c.execute("SELECT token FROM teams").fetchall():
                    c.execute("INSERT OR IGNORE INTO seen_tokens(token) VALUES(?)", (r["token"],))
                for r in c.execute("SELECT token FROM tokens").fetchall():
                    c.execute("INSERT OR IGNORE INTO seen_tokens(token) VALUES(?)", (r["token"],))
                # ensure highest_day exists
                row = c.execute("SELECT v FROM meta WHERE k='highest_day'").fetchone()
                if not row:
                    c.execute("INSERT INTO meta(k,v) VALUES('highest_day','0')")
                c.execute("COMMIT")
                return 204, None
            except Exception:
                c.execute("ROLLBACK")
                return 422, err("validation_failed", "invalid import document")
            finally:
                c.close()

    # --- idempotency ---
    def _body_hash(self, body: Any) -> str:
        return json.dumps(body, separators=(",",":"), sort_keys=True, ensure_ascii=False)

    def lookup_idempotency(self, caller: str, key: str, path: str, body: Any):
        bh = self._body_hash(body)
        with self.lock:
            c = self._conn()
            try:
                row = c.execute("SELECT path, body_hash, status, response_json FROM idempotency WHERE caller=? AND idem_key=?",
                                (caller, key)).fetchone()
                if not row:
                    return None
                if row["path"] != path or row["body_hash"] != bh:
                    return ("conflict", 409, err("idempotency_key_reuse", "idempotency key reuse"))
                return ("replay", row["status"], json.loads(row["response_json"]))
            finally:
                c.close()

    def store_idempotency(self, cconn, caller: str, key: str, path: str, body: Any, status: int, response: Any):
        bh = self._body_hash(body)
        cconn.execute("INSERT OR REPLACE INTO idempotency(caller,idem_key,path,body_hash,status,response_json) VALUES(?,?,?,?,?,?)",
                      (caller, key, path, bh, status, json.dumps(response, separators=(",",":"), ensure_ascii=False)))

    # --- helpers for domain (used by handlers) ---
    def _get_deployment(self, cconn, deployment_id: str):
        return cconn.execute("SELECT * FROM deployments WHERE deployment_id=?", (deployment_id,)).fetchone()

    def _get_team(self, cconn, team_id: str):
        return cconn.execute("SELECT * FROM teams WHERE team_id=?", (team_id,)).fetchone()

    def _deployment_packages(self, cconn, deployment_id: str):
        row = cconn.execute("SELECT packages_json,last_scan_day FROM deployment_state WHERE deployment_id=?", (deployment_id,)).fetchone()
        if not row:
            return [], None
        pkgs = json.loads(row["packages_json"])
        norm=[]
        for p in pkgs:
            pp=dict(p)
            pp.setdefault("ecosystem","plain")
            norm.append(pp)
        return norm, row["last_scan_day"]

    def _effective_deployment(self, cconn, deployment_id: str, day: Optional[int]=None):
        # Apply all changes up to day in order (cumulative). Later changes may set only
        # criticality or only windows; unspecified fields keep their prior effective value.
        d = cconn.execute("SELECT * FROM deployments WHERE deployment_id=?", (deployment_id,)).fetchone()
        if not d:
            return None
        crit = d["criticality"]
        windows = json.loads(d["windows"])
        if day is not None:
            rows = cconn.execute(
                "SELECT criticality, windows_json FROM changes WHERE deployment_id=? AND day<=? ORDER BY seq ASC",
                (deployment_id, day)).fetchall()
        else:
            rows = cconn.execute(
                "SELECT criticality, windows_json FROM changes WHERE deployment_id=? ORDER BY seq ASC",
                (deployment_id,)).fetchall()
        for row in rows:
            if row["criticality"] is not None:
                crit = row["criticality"]
            if row["windows_json"] is not None:
                windows = json.loads(row["windows_json"])
        return {"deployment_id": d["deployment_id"], "team_id": d["team_id"], "criticality": crit, "windows": windows}

    # --- endpoints owned by systems (implemented by systems engineer) ---

    # --- endpoints owned by product (implemented minimally here, can be moved) ---
    def _stale_check_needed(self, body: Any) -> Optional[int]:
        # returns day if body has day int
        if isinstance(body, dict) and isinstance(body.get("day"), int):
            return body["day"]
        return None

    def post_scan(self, caller, key, path, deployment_id, body):
        # validation happens in handler; this does main logic
        with self.lock:
            c = self._conn()
            try:
                c.execute("BEGIN IMMEDIATE")
                # idempotency
                idem = self._lookup_idem_conn(c, caller, key, path, body)
                if idem is not None:
                    c.execute("ROLLBACK")
                    return idem
                # stale_time
                highest = int(c.execute("SELECT v FROM meta WHERE k='highest_day'").fetchone()["v"])
                day = body["day"]
                if day < highest:
                    resp = (409, err("stale_time", "stale time"))
                    self.store_idempotency(c, caller, key, path, body, resp[0], resp[1])
                    c.execute("COMMIT")
                    return resp
                # state checks
                dep = c.execute("SELECT * FROM deployments WHERE deployment_id=?", (deployment_id,)).fetchone()
                if not dep:
                    c.execute("ROLLBACK")
                    return 404, err("not_found", "not found")
                # unknown_release check (ecosystem+package+version)
                for p in body["packages"]:
                    eco = p.get("ecosystem","plain")
                    row = c.execute("SELECT version FROM releases WHERE ecosystem=? AND package=?", (eco, p["package"])).fetchall()
                    found = False
                    for rr in row:
                        if same_version(eco, rr["version"], p["version"]):
                            found = True
                            break
                    if not found:
                        resp = (409, err("unknown_release", "unknown release"))
                        self.store_idempotency(c, caller, key, path, body, resp[0], resp[1])
                        c.execute("COMMIT")
                        return resp
                pkgs = []
                for p in body["packages"]:
                    pp={"ecosystem": p.get("ecosystem","plain"), "package": p["package"], "version": p["version"]}
                    pkgs.append(pp)
                pkgs = sorted(pkgs, key=lambda x: (x["ecosystem"], x["package"]))
                c.execute("INSERT INTO scans(deployment_id,day,packages_json) VALUES(?,?,?)", (deployment_id, day, json.dumps(pkgs)))
                c.execute("INSERT OR REPLACE INTO deployment_state(deployment_id,packages_json,last_scan_day) VALUES(?,?,?)",
                          (deployment_id, json.dumps(pkgs), day))
                # exposures recompute (open/close/reopen) at scan day
                self._recompute_exposures_conn(c, event_day=day)
                dep_out = self._deployment_view_conn(c, deployment_id)
                resp = (200, {"deployment": dep_out})
                self.store_idempotency(c, caller, key, path, body, resp[0], resp[1])
                self._bump_day_on_success(c, day, 200)
                c.execute("COMMIT")
                return resp
            except Exception:
                c.execute("ROLLBACK")
                raise
            finally:
                c.close()

    def get_deployment(self, caller, deployment_id: str):
        with self.lock:
            c = self._conn()
            try:
                dep = c.execute("SELECT * FROM deployments WHERE deployment_id=?", (deployment_id,)).fetchone()
                if not dep:
                    return 404, err("not_found", "not found")
                if caller["kind"] == "team" and dep["team_id"] != caller["team_id"]:
                    return 404, err("not_found", "not found")
                return 200, {"deployment": self._deployment_view_conn(c, deployment_id)}
            finally:
                c.close()

    def post_change(self, caller, key, path, deployment_id, body):
        with self.lock:
            c = self._conn()
            try:
                c.execute("BEGIN IMMEDIATE")
                idem = self._lookup_idem_conn(c, caller, key, path, body)
                if idem is not None:
                    c.execute("ROLLBACK")
                    return idem
                highest = int(c.execute("SELECT v FROM meta WHERE k='highest_day'").fetchone()["v"])
                day = body["day"]
                if day < highest:
                    resp = (409, err("stale_time", "stale time"))
                    self.store_idempotency(c, caller, key, path, body, resp[0], resp[1])
                    c.execute("COMMIT")
                    return resp
                dep = c.execute("SELECT * FROM deployments WHERE deployment_id=?", (deployment_id,)).fetchone()
                if not dep:
                    c.execute("ROLLBACK")
                    return 404, err("not_found", "not found")
                crit = body.get("criticality")
                windows = body.get("windows")
                c.execute("INSERT INTO changes(deployment_id,day,criticality,windows_json) VALUES(?,?,?,?)",
                          (deployment_id, day, crit, json.dumps(windows) if windows is not None else None))
                dep_out = self._deployment_view_conn(c, deployment_id, as_of_day=day)
                resp = (200, {"deployment": dep_out})
                self.store_idempotency(c, caller, key, path, body, resp[0], resp[1])
                self._bump_day_on_success(c, day, 200)
                c.execute("COMMIT")
                return resp
            except Exception:
                c.execute("ROLLBACK")
                raise
            finally:
                c.close()

    def create_yank(self, caller, key, path, body):
        with self.lock:
            c = self._conn()
            try:
                c.execute("BEGIN IMMEDIATE")
                idem = self._lookup_idem_conn(c, caller, key, path, body)
                if idem is not None:
                    c.execute("ROLLBACK"); return idem
                day = body["day"]
                eco = body.get("ecosystem","plain")
                pkg = body["package"]
                ver = body["version"]
                highest = int(c.execute("SELECT v FROM meta WHERE k='highest_day'").fetchone()["v"])
                if day < highest:
                    resp = (409, err("stale_time", "stale time"))
                    self.store_idempotency(c, caller, key, path, body, resp[0], resp[1]); c.execute("COMMIT"); return resp
                rows = c.execute("SELECT version, yanked_day FROM releases WHERE ecosystem=? AND package=?", (eco, pkg)).fetchall()
                target = None
                for r in rows:
                    if same_version(eco, r["version"], ver):
                        target = r
                        break
                if target is None:
                    resp = (409, err("unknown_release", "unknown release"))
                    self.store_idempotency(c, caller, key, path, body, resp[0], resp[1]); c.execute("COMMIT"); return resp
                if target["yanked_day"] is not None:
                    resp = (409, err("already_yanked", "already yanked"))
                    self.store_idempotency(c, caller, key, path, body, resp[0], resp[1]); c.execute("COMMIT"); return resp
                c.execute("UPDATE releases SET yanked_day=? WHERE ecosystem=? AND package=? AND version=?", (day, eco, pkg, target["version"]))
                resp = (200, {"yank": {"ecosystem": eco, "package": pkg, "version": target["version"], "day": day}})
                self.store_idempotency(c, caller, key, path, body, resp[0], resp[1])
                self._bump_day_on_success(c, day, 200)
                c.execute("COMMIT")
                return resp
            except Exception:
                c.execute("ROLLBACK"); raise
            finally:
                c.close()

    def create_freeze(self, caller, key, path, body):
        caller_key = caller
        if isinstance(caller, dict):
            caller_key = f"team:{caller['team_id']}" if caller.get('kind')=='team' else caller.get('kind')
        with self.lock:
            c = self._conn()
            try:
                c.execute("BEGIN IMMEDIATE")
                idem = self._lookup_idem_conn(c, caller_key, key, path, body)
                if idem is not None:
                    c.execute("ROLLBACK"); return idem
                day = body["day"]
                highest = int(c.execute("SELECT v FROM meta WHERE k='highest_day'").fetchone()["v"])
                if day < highest:
                    resp = (409, err("stale_time", "stale time"))
                    self.store_idempotency(c, caller_key, key, path, body, resp[0], resp[1]); c.execute("COMMIT"); return resp
                dep = c.execute("SELECT * FROM deployments WHERE deployment_id=?", (body["deployment_id"],)).fetchone()
                if not dep:
                    resp = (404, err("not_found", "not found"))
                    self.store_idempotency(c, caller_key, key, path, body, resp[0], resp[1]); c.execute("COMMIT"); return resp
                # caller may be dict (route passes caller dict) or string key
                caller_kind = caller.get("kind") if isinstance(caller, dict) else caller
                caller_team = caller.get("team_id") if isinstance(caller, dict) else None
                if caller_kind == "team" and dep["team_id"] != caller_team:
                    resp = (404, err("not_found", "not found"))
                    self.store_idempotency(c, caller_key, key, path, body, resp[0], resp[1]); c.execute("COMMIT"); return resp
                c.execute("INSERT INTO freezes(deployment_id,from_day,until_day,day) VALUES(?,?,?,?)",
                          (body["deployment_id"], body["from"], body["until"], day))
                resp = (201, {"freeze": {"deployment_id": body["deployment_id"], "from": body["from"], "until": body["until"], "day": day}})
                self.store_idempotency(c, caller_key, key, path, body, resp[0], resp[1])
                self._bump_day_on_success(c, day, 201)
                c.execute("COMMIT")
                return resp
            except Exception:
                c.execute("ROLLBACK"); raise
            finally:
                c.close()

    def get_exposures(self, caller, deployment_id=None, ecosystem=None, limit=100, after=None):
        # compatibility: allow old call style (caller, deployment_id=..., limit=..., after=...)
        if isinstance(ecosystem, int):
            # called as (caller, deployment_id, limit, after?) positional mismatch
            after = limit if isinstance(limit, str) or limit is None else after
            limit = ecosystem
            ecosystem = None
        with self.lock:
            c = self._conn()
            try:
                highest = int(c.execute("SELECT v FROM meta WHERE k='highest_day'").fetchone()["v"])
                params = []
                where = ["e.closed_day IS NULL"]
                if deployment_id is not None:
                    dep = c.execute("SELECT * FROM deployments WHERE deployment_id=?", (deployment_id,)).fetchone()
                    if not dep:
                        return 404, err("not_found", "not found")
                    if caller["kind"] == "team" and dep["team_id"] != caller["team_id"]:
                        return 404, err("not_found", "not found")
                    where.append("e.deployment_id=?")
                    params.append(deployment_id)
                if ecosystem is not None:
                    where.append("e.ecosystem=?")
                    params.append(ecosystem)
                if caller["kind"] == "team":
                    where.append("d.team_id=?")
                    params.append(caller["team_id"])
                after_dep = after_adv = None
                if after is not None:
                    after_dep, after_adv = after.split("/", 1)
                    where.append("(e.deployment_id > ? OR (e.deployment_id = ? AND e.advisory_id > ?))")
                    params.extend([after_dep, after_dep, after_adv])
                sql = ("SELECT e.*, a.exploited_day, d.team_id FROM exposures e "
                       "JOIN advisories a ON a.advisory_id=e.advisory_id "
                       "JOIN deployments d ON d.deployment_id=e.deployment_id "
                       "WHERE " + " AND ".join(where) +
                       " ORDER BY e.deployment_id ASC, e.advisory_id ASC LIMIT ?")
                params2 = params + [limit + 1]
                rows = c.execute(sql, params2).fetchall()
                has_more = len(rows) > limit
                rows = rows[:limit]
                out = []
                for r in rows:
                    out.append({
                        "deployment_id": r["deployment_id"],
                        "advisory_id": r["advisory_id"],
                        "ecosystem": r["ecosystem"],
                        "package": r["package"],
                        "version": r["version"],
                        "opened_day": r["opened_day"],
                        "fix_by": r["fix_by"],
                        "exploited": r["exploited_day"] is not None,
                        "overdue": highest > r["fix_by"],
                    })
                return 200, {"exposures": out, "has_more": has_more}
            finally:
                c.close()

    # --- internal helpers ---
    def _lookup_idem_conn(self, cconn, caller, key, path, body):
        bh = self._body_hash(body)
        row = cconn.execute("SELECT path, body_hash, status, response_json FROM idempotency WHERE caller=? AND idem_key=?",
                            (caller, key)).fetchone()
        if not row:
            return None
        if row["path"] != path or row["body_hash"] != bh:
            return (409, err("idempotency_key_reuse", "idempotency key reuse"))
        return (row["status"], json.loads(row["response_json"]))

    def deployment_exists(self, deployment_id: str) -> bool:
        with self.lock:
            c = self._conn()
            try:
                row = c.execute("SELECT 1 FROM deployments WHERE deployment_id=?", (deployment_id,)).fetchone()
                return row is not None
            finally:
                c.close()

    def advisory_exists(self, advisory_id: str) -> bool:
        with self.lock:
            c = self._conn()
            try:
                row = c.execute("SELECT 1 FROM advisories WHERE advisory_id=?", (advisory_id,)).fetchone()
                return row is not None
            finally:
                c.close()


    def _deployment_view_conn(self, cconn, deployment_id: str, as_of_day: Optional[int]=None):
        d = cconn.execute("SELECT * FROM deployments WHERE deployment_id=?", (deployment_id,)).fetchone()
        eff = self._effective_deployment(cconn, deployment_id, as_of_day)
        pkgs, last_scan_day = self._deployment_packages(cconn, deployment_id)
        pkgs_sorted = sorted(pkgs, key=lambda x: (x.get("ecosystem","plain"), x["package"]))
        return {
            "deployment_id": d["deployment_id"],
            "team_id": d["team_id"],
            "criticality": eff["criticality"],
            "windows": eff["windows"],
            "packages": pkgs_sorted,
            "last_scan_day": last_scan_day,
        }

    def _recompute_exposures_conn(self, cconn, event_day: int):
        """
        Recompute open/closed exposures for all deployments/advisories.
        Exposure opens when rule 2 starts to hold (scan or advisory publication) at event_day.
        Closes when it stops holding at event_day. Reopen creates a NEW exposure record.
        fix_by is set when exposure opens and never changes.
        """
        deps = cconn.execute("SELECT deployment_id FROM deployments").fetchall()
        advisories = cconn.execute("SELECT * FROM advisories").fetchall()
        for dep in deps:
            dep_id = dep["deployment_id"]
            pkgs, _last_scan_day = self._deployment_packages(cconn, dep_id)
            pkg_map = {(p.get("ecosystem","plain"), p["package"]): p["version"] for p in pkgs}
            for adv in advisories:
                eco = adv["ecosystem"] if "ecosystem" in adv.keys() else "plain"
                ranges = json.loads(adv["ranges_json"])
                pkg = adv["package"]
                ver = pkg_map.get((eco, pkg))
                exposed = ver is not None and any(version_in_range(eco, ver, r) for r in ranges)
                open_row = cconn.execute(
                    "SELECT * FROM exposures WHERE deployment_id=? AND advisory_id=? AND closed_day IS NULL ORDER BY opened_day DESC LIMIT 1",
                    (dep_id, adv["advisory_id"])).fetchone()
                if exposed:
                    if open_row:
                        cconn.execute(
                            "UPDATE exposures SET version=?, package=?, ecosystem=? WHERE deployment_id=? AND advisory_id=? AND opened_day=? AND closed_day IS NULL",
                            (ver, pkg, eco, dep_id, adv["advisory_id"], open_row["opened_day"]))
                    else:
                        opened_day = event_day
                        fix_by = self._calc_fix_by(opened_day, adv["severity"])
                        exists = cconn.execute(
                            "SELECT 1 FROM exposures WHERE deployment_id=? AND advisory_id=? AND opened_day=?",
                            (dep_id, adv["advisory_id"], opened_day)).fetchone()
                        if exists:
                            cconn.execute(
                                "UPDATE exposures SET version=?, package=?, ecosystem=?, fix_by=?, closed_day=NULL WHERE deployment_id=? AND advisory_id=? AND opened_day=?",
                                (ver, pkg, eco, fix_by, dep_id, adv["advisory_id"], opened_day))
                        else:
                            cconn.execute(
                                "INSERT INTO exposures(deployment_id,advisory_id,ecosystem,package,version,opened_day,fix_by,closed_day) VALUES(?,?,?,?,?,?,?,NULL)",
                                (dep_id, adv["advisory_id"], eco, pkg, ver, opened_day, fix_by))
                else:
                    if open_row:
                        cconn.execute(
                            "UPDATE exposures SET closed_day=? WHERE deployment_id=? AND advisory_id=? AND opened_day=? AND closed_day IS NULL",
                            (event_day, dep_id, adv["advisory_id"], open_row["opened_day"]))

    def _calc_fix_by(self, opened_day: int, severity: int) -> int:
        if severity >= 90:
            delta = 7
        elif severity >= 70:
            delta = 30
        elif severity >= 40:
            delta = 90
        else:
            delta = 180
        return opened_day + delta

    # --- systems-owned endpoint implementations ---
    def create_release(self, caller, key, path, body):
        with self.lock:
            c = self._conn()
            try:
                c.execute("BEGIN IMMEDIATE")
                idem = self._lookup_idem_conn(c, caller, key, path, body)
                if idem is not None:
                    c.execute("ROLLBACK")
                    return idem
                day = body["day"]
                eco = body.get("ecosystem","plain")
                pkg = body["package"]
                ver = body["version"]
                highest = int(c.execute("SELECT v FROM meta WHERE k='highest_day'").fetchone()["v"])
                if day < highest:
                    resp = (409, err("stale_time", "stale time"))
                    self.store_idempotency(c, caller, key, path, body, resp[0], resp[1]); c.execute("COMMIT"); return resp
                rows = c.execute("SELECT version FROM releases WHERE ecosystem=? AND package=?", (eco, pkg)).fetchall()
                for row in rows:
                    if same_version(eco, row["version"], ver):
                        resp = (409, err("already_released", "already released"))
                        self.store_idempotency(c, caller, key, path, body, resp[0], resp[1]); c.execute("COMMIT"); return resp
                c.execute("INSERT INTO releases(ecosystem,package,version,day,yanked_day) VALUES(?,?,?,?,NULL)", (eco, pkg, ver, day))
                resp = (201, {"release": {"ecosystem": eco, "package": pkg, "version": ver, "day": day}})
                self.store_idempotency(c, caller, key, path, body, resp[0], resp[1])
                self._bump_day_on_success(c, day, 201)
                c.execute("COMMIT")
                return resp
            except Exception:
                c.execute("ROLLBACK"); raise
            finally:
                c.close()

    def create_advisory(self, caller, key, path, body):
        with self.lock:
            c = self._conn()
            try:
                c.execute("BEGIN IMMEDIATE")
                idem = self._lookup_idem_conn(c, caller, key, path, body)
                if idem is not None:
                    c.execute("ROLLBACK"); return idem
                day = body["day"]
                eco = body.get("ecosystem","plain")
                highest = int(c.execute("SELECT v FROM meta WHERE k='highest_day'").fetchone()["v"])
                if day < highest:
                    resp = (409, err("stale_time", "stale time"))
                    self.store_idempotency(c, caller, key, path, body, resp[0], resp[1]); c.execute("COMMIT"); return resp
                row = c.execute("SELECT 1 FROM advisories WHERE advisory_id=?", (body["advisory_id"],)).fetchone()
                if row:
                    resp = (409, err("already_exists", "already exists"))
                    self.store_idempotency(c, caller, key, path, body, resp[0], resp[1]); c.execute("COMMIT"); return resp
                c.execute("INSERT INTO advisories(advisory_id,ecosystem,package,ranges_json,severity,likelihood,published_day,exploited_day) VALUES(?,?,?,?,?,?,?,NULL)",
                          (body["advisory_id"], eco, body["package"], json.dumps(body["ranges"]), body["severity"], body["likelihood"], day))
                # advisory publication can open exposures
                self._recompute_exposures_conn(c, event_day=day)
                adv = {"advisory_id": body["advisory_id"], "ecosystem": eco, "package": body["package"], "ranges": body["ranges"],
                       "severity": body["severity"], "likelihood": body["likelihood"], "published_day": day, "exploited_day": None}
                resp = (201, {"advisory": adv})
                self.store_idempotency(c, caller, key, path, body, resp[0], resp[1])
                self._bump_day_on_success(c, day, 201)
                c.execute("COMMIT")
                return resp
            except Exception:
                c.execute("ROLLBACK"); raise
            finally:
                c.close()

    def mark_exploited(self, caller, key, path, advisory_id, body):
        with self.lock:
            c = self._conn()
            try:
                c.execute("BEGIN IMMEDIATE")
                idem = self._lookup_idem_conn(c, caller, key, path, body)
                if idem is not None:
                    c.execute("ROLLBACK"); return idem
                row = c.execute("SELECT * FROM advisories WHERE advisory_id=?", (advisory_id,)).fetchone()
                if not row:
                    resp = (404, err("not_found", "not found"))
                    c.execute("ROLLBACK"); return resp
                day = body["day"]
                highest = int(c.execute("SELECT v FROM meta WHERE k='highest_day'").fetchone()["v"])
                if day < highest:
                    resp = (409, err("stale_time", "stale time"))
                    self.store_idempotency(c, caller, key, path, body, resp[0], resp[1]); c.execute("COMMIT"); return resp
                if row["exploited_day"] is not None:
                    resp = (409, err("already_exploited", "already exploited"))
                    self.store_idempotency(c, caller, key, path, body, resp[0], resp[1]); c.execute("COMMIT"); return resp
                c.execute("UPDATE advisories SET exploited_day=? WHERE advisory_id=?", (day, advisory_id))
                row2 = c.execute("SELECT * FROM advisories WHERE advisory_id=?", (advisory_id,)).fetchone()
                adv = {"advisory_id": row2["advisory_id"], "ecosystem": row2["ecosystem"], "package": row2["package"], "ranges": json.loads(row2["ranges_json"]),
                       "severity": row2["severity"], "likelihood": row2["likelihood"], "published_day": row2["published_day"], "exploited_day": row2["exploited_day"]}
                resp = (200, {"advisory": adv})
                self.store_idempotency(c, caller, key, path, body, resp[0], resp[1])
                self._bump_day_on_success(c, day, 200)
                c.execute("COMMIT")
                return resp
            except Exception:
                c.execute("ROLLBACK"); raise
            finally:
                c.close()

    def get_advisory(self, caller, advisory_id):
        with self.lock:
            c = self._conn()
            try:
                row = c.execute("SELECT * FROM advisories WHERE advisory_id=?", (advisory_id,)).fetchone()
                if not row:
                    return 404, err("not_found", "not found")
                adv = {"advisory_id": row["advisory_id"], "ecosystem": row["ecosystem"], "package": row["package"], "ranges": json.loads(row["ranges_json"]),
                       "severity": row["severity"], "likelihood": row["likelihood"], "published_day": row["published_day"], "exploited_day": row["exploited_day"]}
                return 200, {"advisory": adv}
            finally:
                c.close()

    def post_tokens(self, caller, key, path, body):
        with self.lock:
            c = self._conn()
            try:
                c.execute("BEGIN IMMEDIATE")
                idem = self._lookup_idem_conn(c, caller, key, path, body)
                if idem is not None:
                    c.execute("ROLLBACK"); return idem
                day = body["day"]
                highest = int(c.execute("SELECT v FROM meta WHERE k='highest_day'").fetchone()["v"])
                if day < highest:
                    resp = (409, err("stale_time", "stale time"))
                    self.store_idempotency(c, caller, key, path, body, resp[0], resp[1]); c.execute("COMMIT"); return resp
                # determine target
                if "team_id" in body:
                    target = ("team", body["team_id"])
                elif "role" in body and body.get("role") in ("feed","scanner"):
                    target = ("role", body["role"])
                else:
                    resp = (422, err("validation_failed", "invalid token target"))
                    self.store_idempotency(c, caller, key, path, body, resp[0], resp[1]); c.execute("COMMIT"); return resp
                if target[0] == "team":
                    team_id = target[1]
                    t = c.execute("SELECT 1 FROM teams WHERE team_id=?", (team_id,)).fetchone()
                    if not t:
                        resp = (404, err("not_found", "unknown team"))
                        self.store_idempotency(c, caller, key, path, body, resp[0], resp[1]); c.execute("COMMIT"); return resp
                # seed seen_tokens with current
                for row in c.execute("SELECT token FROM teams").fetchall():
                    c.execute("INSERT OR IGNORE INTO seen_tokens(token) VALUES(?)", (row["token"],))
                for row in c.execute("SELECT token FROM tokens").fetchall():
                    c.execute("INSERT OR IGNORE INTO seen_tokens(token) VALUES(?)", (row["token"],))
                seen = c.execute("SELECT 1 FROM seen_tokens WHERE token=?", (body["token"],)).fetchone()
                if seen:
                    resp = (409, err("token_taken", "token taken"))
                    self.store_idempotency(c, caller, key, path, body, resp[0], resp[1]); c.execute("COMMIT"); return resp
                if target[0] == "team":
                    team_id = target[1]
                    c.execute("UPDATE teams SET token=? WHERE team_id=?", (body["token"], team_id))
                    resp = (200, {"token": {"team_id": target[1], "day": day}})
                else:
                    role = target[1]
                    c.execute("UPDATE tokens SET token=? WHERE role=?", (body["token"], role))
                    resp = (200, {"token": {"role": target[1], "day": day}})
                c.execute("INSERT INTO seen_tokens(token) VALUES(?)", (body["token"],))
                self.store_idempotency(c, caller, key, path, body, resp[0], resp[1])
                self._bump_day_on_success(c, day, 200)
                c.execute("COMMIT")
                return resp
            except Exception:
                c.execute("ROLLBACK"); raise
            finally:
                c.close()

    def create_plan(self, caller, key, path, body):
        with self.lock:
            c = self._conn()
            try:
                c.execute("BEGIN IMMEDIATE")
                idem = self._lookup_idem_conn(c, caller, key, path, body)
                if idem is not None:
                    c.execute("ROLLBACK"); return idem
                day = body["day"]
                slots = body["slots"]
                highest = int(c.execute("SELECT v FROM meta WHERE k='highest_day'").fetchone()["v"])
                if day < highest:
                    resp = (409, err("stale_time", "stale time"))
                    self.store_idempotency(c, caller, key, path, body, resp[0], resp[1]); c.execute("COMMIT"); return resp
                exists = c.execute("SELECT 1 FROM plans WHERE day=?", (day,)).fetchone()
                if exists:
                    resp = (409, err("already_planned", "already planned"))
                    self.store_idempotency(c, caller, key, path, body, resp[0], resp[1]); c.execute("COMMIT"); return resp
                upgrades = self._build_plan_conn(c, day, slots)
                plan = {"day": day, "slots": slots, "upgrades": upgrades}
                c.execute("INSERT INTO plans(day,slots,upgrades_json) VALUES(?,?,?)", (day, slots, json.dumps(upgrades)))
                resp = (201, {"plan": plan})
                self.store_idempotency(c, caller, key, path, body, resp[0], resp[1])
                self._bump_day_on_success(c, day, 201)
                c.execute("COMMIT")
                return resp
            except Exception:
                c.execute("ROLLBACK"); raise
            finally:
                c.close()

    def _is_frozen(self, cconn, deployment_id: str, day: int) -> bool:
        row = cconn.execute("SELECT 1 FROM freezes WHERE deployment_id=? AND from_day<=? AND until_day>=? LIMIT 1", (deployment_id, day, day)).fetchone()
        return row is not None

    def _release_is_yanked(self, cconn, ecosystem: str, package: str, version: str) -> bool:
        rows = cconn.execute("SELECT version, yanked_day FROM releases WHERE ecosystem=? AND package=?", (ecosystem, package)).fetchall()
        for r in rows:
            if same_version(ecosystem, r["version"], version):
                return r["yanked_day"] is not None
        return False

    def _build_plan_conn(self, cconn, day: int, slots: int):
        # Stage 2 policy: §14 plus ecosystem ordering, no frozen deployments, no yanked releases,
        # and slot sharing for wren/heron/crane same pkg+version.
        rows = cconn.execute("""
            SELECT e.*, a.severity, a.likelihood, a.exploited_day, a.ranges_json, a.published_day, a.ecosystem as adv_ecosystem
            FROM exposures e
            JOIN advisories a ON a.advisory_id=e.advisory_id
            WHERE e.closed_day IS NULL
        """).fetchall()
        candidates = []
        for r in rows:
            dep = self._effective_deployment(cconn, r["deployment_id"], day)
            if dep is None:
                continue
            if self._is_frozen(cconn, r["deployment_id"], day):
                continue
            windows = dep["windows"]
            if (day % 7) not in set(windows):
                continue
            pkgs, _ = self._deployment_packages(cconn, r["deployment_id"])
            pkg_map = {(p.get("ecosystem","plain"), p["package"]): p["version"] for p in pkgs}
            eco = r["ecosystem"]
            pkg = r["package"]
            current = pkg_map.get((eco, pkg))
            if current is None:
                continue
            rels = cconn.execute("SELECT version, yanked_day FROM releases WHERE ecosystem=? AND package=?", (eco, pkg)).fetchall()
            versions = []
            for rel in rels:
                if rel["yanked_day"] is not None and rel["yanked_day"] <= day:
                    continue
                versions.append(rel["version"])
            newer = [v for v in versions if cmp_version(eco, v, current) > 0]
            ranges = json.loads(r["ranges_json"])
            closes = [v for v in newer if not any(version_in_range(eco, v, rg) for rg in ranges)]
            if not closes:
                continue
            crit = dep["criticality"]
            sev = r["severity"]
            exploited_mult = 10 if (r["exploited_day"] is not None and r["exploited_day"] <= day) else 1
            overdue_mult = 5 if day > r["fix_by"] else 1
            weight = crit * sev * exploited_mult * overdue_mult
            candidates.append({
                "weight": weight,
                "deployment_id": r["deployment_id"],
                "advisory_id": r["advisory_id"],
                "ecosystem": eco,
                "package": pkg,
                "current": current,
                "ranges": ranges,
                "closes": closes,
            })
        candidates.sort(key=lambda x: (-x["weight"], x["deployment_id"], x["advisory_id"]))

        def slot_key(eco, pkg, version):
            if eco == "plain":
                return None
            return (eco, pkg, version)

        used_dep_pkg = set()
        upgrades = []

        def slots_used():
            # count slots consumed by current upgrades
            seen = set()
            n = 0
            for u in upgrades:
                if u["ecosystem"] == "plain":
                    n += 1
                else:
                    k = (u["ecosystem"], u["package"], u["version"])
                    if k not in seen:
                        seen.add(k)
                        n += 1
            return n

        for cand in candidates:
            k = (cand["deployment_id"], cand["ecosystem"], cand["package"])
            if k in used_dep_pkg:
                continue
            # choose oldest closing version that keeps total slots <= slots
            closes_sorted = sorted(cand["closes"], key=lambda v: self._version_sort_key(cand["ecosystem"], v))
            chosen = None
            for v in closes_sorted:
                # simulate adding this upgrade
                sk = slot_key(cand["ecosystem"], cand["package"], v)
                extra = 0
                if cand["ecosystem"] == "plain":
                    extra = 1
                else:
                    already = any((u["ecosystem"], u["package"], u["version"]) == sk for u in upgrades)
                    extra = 0 if already else 1
                if slots_used() + extra <= slots:
                    chosen = v
                    break
            if chosen is None:
                continue
            upgrades.append({"deployment_id": cand["deployment_id"], "ecosystem": cand["ecosystem"], "package": cand["package"], "version": chosen})
            used_dep_pkg.add(k)
        return upgrades

    def _version_sort_key(self, ecosystem: str, version: str):
        # Sort by version order using cmp; provide key via class
        return _VersionKey(ecosystem, version)

    def get_summary(self, caller):
        with self.lock:
            c = self._conn()
            try:
                highest = int(c.execute("SELECT v FROM meta WHERE k='highest_day'").fetchone()["v"])
                rows = c.execute("""
                    SELECT e.*, a.severity, a.exploited_day
                    FROM exposures e JOIN advisories a ON a.advisory_id=e.advisory_id
                    WHERE e.closed_day IS NULL
                """).fetchall()
                open_exposures = 0
                overdue = 0
                exploited_open = 0
                risk = 0
                for r in rows:
                    dep = self._effective_deployment(c, r["deployment_id"], highest)
                    crit = dep["criticality"] if dep else 0
                    sev = r["severity"]
                    exploited = r["exploited_day"] is not None
                    is_overdue = highest > r["fix_by"]
                    exploited_mult = 10 if (exploited and r["exploited_day"] <= highest) else 1
                    overdue_mult = 5 if is_overdue else 1
                    weight = crit * sev * exploited_mult * overdue_mult
                    open_exposures += 1
                    if is_overdue:
                        overdue += 1
                    if exploited:
                        exploited_open += 1
                    risk += weight
                return 200, {"day": highest, "open_exposures": open_exposures, "overdue": overdue, "exploited_open": exploited_open, "risk": risk}
            finally:
                c.close()

