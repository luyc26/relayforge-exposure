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
                    requires_json TEXT NOT NULL DEFAULT '[]',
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
                try:
                    c.execute("ALTER TABLE releases ADD COLUMN requires_json TEXT NOT NULL DEFAULT '[]'")
                except Exception:
                    pass
                c.execute("INSERT OR IGNORE INTO meta(k,v) VALUES('min_as_of','0')")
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
                c.execute("INSERT INTO meta(k,v) VALUES('min_as_of','0')")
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
                    "format": "exposure-stage3-v1",
                    "meta": q("SELECT k,v FROM meta ORDER BY k"),
                    "teams": q("SELECT team_id,token FROM teams ORDER BY team_id"),
                    "deployments": q("SELECT deployment_id,team_id,criticality,windows FROM deployments ORDER BY deployment_id"),
                    "tokens": q("SELECT role,token FROM tokens ORDER BY role"),
                    "releases": q("SELECT ecosystem,package,version,day,yanked_day,requires_json FROM releases ORDER BY ecosystem,package,version"),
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
        if fmt not in ("exposure-stage1-v1", "exposure-stage2-v1", "exposure-stage3-v1"):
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
                    req = r.get("requires", [])
                    c.execute("INSERT INTO releases(ecosystem,package,version,day,yanked_day,requires_json) VALUES(?,?,?,?,?,?)",
                              (eco, r["package"], r["version"], r["day"], r.get("yanked_day"), json.dumps(req)))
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
                    row = c.execute("SELECT v FROM meta WHERE k='highest_day'").fetchone()
                imported_highest = int(row["v"])
                if fmt == "exposure-stage2-v1":
                    c.execute("INSERT OR REPLACE INTO meta(k,v) VALUES('min_as_of',?)", (str(imported_highest),))
                else:
                    c.execute("INSERT OR IGNORE INTO meta(k,v) VALUES('min_as_of','0')")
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

    def _deployment_packages(self, cconn, deployment_id: str, as_of_day: Optional[int]=None):
        if as_of_day is not None:
            row = cconn.execute(
                "SELECT packages_json, day FROM scans WHERE deployment_id=? AND day<=? ORDER BY day DESC, rowid DESC LIMIT 1",
                (deployment_id, as_of_day)).fetchone()
            if not row:
                return [], None
            pkgs = json.loads(row["packages_json"])
            last_scan_day = row["day"]
        else:
            row = cconn.execute("SELECT packages_json,last_scan_day FROM deployment_state WHERE deployment_id=?", (deployment_id,)).fetchone()
            if not row:
                return [], None
            pkgs = json.loads(row["packages_json"])
            last_scan_day = row["last_scan_day"]
        norm=[]
        for p in pkgs:
            pp=dict(p)
            pp.setdefault("ecosystem","plain")
            norm.append(pp)
        return norm, last_scan_day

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
                # normalize packages (ecosystem defaults to plain)
                pkgs = []
                for p in body["packages"]:
                    pkgs.append({"ecosystem": p.get("ecosystem","plain"), "package": p["package"], "version": p["version"]})
                # unknown_release check (ecosystem+package+same version)
                for p in pkgs:
                    eco = p["ecosystem"]
                    row = c.execute("SELECT version FROM releases WHERE ecosystem=? AND package=?", (eco, p["package"])).fetchall()
                    found = any(same_version(eco, rr["version"], p["version"]) for rr in row)
                    if not found:
                        resp = (409, err("unknown_release", "unknown release"))
                        self.store_idempotency(c, caller, key, path, body, resp[0], resp[1])
                        c.execute("COMMIT")
                        return resp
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

    def _min_as_of(self, cconn) -> int:
        row = cconn.execute("SELECT v FROM meta WHERE k='min_as_of'").fetchone()
        return int(row["v"]) if row else 0

    def get_deployment(self, caller, deployment_id: str, as_of: Optional[int] = None):
        with self.lock:
            c = self._conn()
            try:
                dep = c.execute("SELECT * FROM deployments WHERE deployment_id=?", (deployment_id,)).fetchone()
                if not dep:
                    return 404, err("not_found", "not found")
                if caller["kind"] == "team" and dep["team_id"] != caller["team_id"]:
                    return 404, err("not_found", "not found")
                highest = int(c.execute("SELECT v FROM meta WHERE k='highest_day'").fetchone()["v"])
                min_as_of = self._min_as_of(c)
                if as_of is not None and (as_of < 0 or as_of > highest or as_of < min_as_of):
                    return 422, err("validation_failed", "invalid as_of")
                return 200, {"deployment": self._deployment_view_conn(c, deployment_id, as_of_day=as_of)}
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

    def get_exposures(self, caller, deployment_id=None, ecosystem=None, limit=100, after=None, as_of=None):
        # compatibility: allow old call style (caller, deployment_id=..., limit=..., after=...)
        if isinstance(ecosystem, int):
            after = limit if isinstance(limit, str) or limit is None else after
            limit = ecosystem
            ecosystem = None
        with self.lock:
            c = self._conn()
            try:
                highest = int(c.execute("SELECT v FROM meta WHERE k='highest_day'").fetchone()["v"])
                min_as_of = self._min_as_of(c)
                if as_of is not None:
                    if not isinstance(as_of, int) or isinstance(as_of, bool) or as_of < 0 or as_of > highest or as_of < min_as_of:
                        return 422, err("validation_failed", "invalid as_of")
                eval_day = highest if as_of is None else as_of
                params = []
                where = ["e.opened_day <= ?", "(e.closed_day IS NULL OR e.closed_day > ?)"]
                params.extend([eval_day, eval_day])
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
                    version = self._version_at_as_of(c, r["deployment_id"], r["ecosystem"], r["package"], eval_day, fallback=r["version"])
                    via = self._compute_via(c, r["deployment_id"], r["ecosystem"], r["package"], eval_day)
                    exploited = (r["exploited_day"] is not None and r["exploited_day"] <= eval_day)
                    out.append({
                        "deployment_id": r["deployment_id"],
                        "advisory_id": r["advisory_id"],
                        "ecosystem": r["ecosystem"],
                        "package": r["package"],
                        "version": version,
                        "via": via,
                        "opened_day": r["opened_day"],
                        "fix_by": r["fix_by"],
                        "exploited": exploited,
                        "overdue": eval_day > r["fix_by"],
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
        pkgs, last_scan_day = self._deployment_packages(cconn, deployment_id, as_of_day=as_of_day)
        pkgs_sorted = sorted(pkgs, key=lambda x: (x.get("ecosystem","plain"), x["package"]))
        return {
            "deployment_id": d["deployment_id"],
            "team_id": d["team_id"],
            "criticality": eff["criticality"],
            "windows": eff["windows"],
            "packages": pkgs_sorted,
            "last_scan_day": last_scan_day,
        }

    def _version_at_as_of(self, cconn, deployment_id: str, ecosystem: str, package: str, as_of_day: int, fallback: str) -> str:
        pkgs, _ = self._deployment_packages(cconn, deployment_id, as_of_day=as_of_day)
        for p in pkgs:
            if p.get("ecosystem","plain") == ecosystem and p["package"] == package:
                return p["version"]
        return fallback

    def _release_requires(self, cconn, ecosystem: str, package: str, version: str):
        rows = cconn.execute("SELECT version, requires_json FROM releases WHERE ecosystem=? AND package=?", (ecosystem, package)).fetchall()
        for r in rows:
            if same_version(ecosystem, r["version"], version):
                try:
                    return json.loads(r["requires_json"] or "[]")
                except Exception:
                    return []
        return []

    def _compute_via(self, cconn, deployment_id: str, ecosystem: str, package: str, as_of_day: int):
        pkgs, _ = self._deployment_packages(cconn, deployment_id, as_of_day=as_of_day)
        # build graph within same ecosystem? requirements name packages of same ecosystem.
        # nodes are packages present on deployment (same ecosystem)
        eco_pkgs = {p["package"]: p["version"] for p in pkgs if p.get("ecosystem","plain") == ecosystem}
        if package not in eco_pkgs:
            return []
        # build adjacency: pkg -> required pkg names (that exist on deployment)
        reqs = {}
        for pkg_name, ver in eco_pkgs.items():
            rlist = self._release_requires(cconn, ecosystem, pkg_name, ver)
            deps = []
            for req in rlist:
                rp = req.get("package")
                if rp in eco_pkgs:
                    deps.append(rp)
            reqs[pkg_name] = deps
        # top-level: not required by any other package on deployment
        required_by_any = set()
        for pkg_name, deps in reqs.items():
            for d in deps:
                required_by_any.add(d)
        top_level = sorted([p for p in eco_pkgs.keys() if p not in required_by_any])
        # find which top-level can reach target package by following requirements
        def can_reach(src, target, seen):
            if src == target:
                return True
            seen.add(src)
            for d in reqs.get(src, []):
                if d in seen:
                    continue
                if can_reach(d, target, seen):
                    return True
            return False
        via = []
        for tl in top_level:
            if can_reach(tl, package, set()):
                via.append(tl)
        # include package itself when top-level (spec says "including the package itself when it is top-level")
        # our can_reach handles src==target so yes.
        # but need to ensure package itself included even if no edges; yes.
        # dedupe/preserve package order? spec: "in package order, without repeats"
        via = sorted(set(via))
        return via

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
                requires = body.get("requires", [])
                highest = int(c.execute("SELECT v FROM meta WHERE k='highest_day'").fetchone()["v"])
                if day < highest:
                    resp = (409, err("stale_time", "stale time"))
                    self.store_idempotency(c, caller, key, path, body, resp[0], resp[1]); c.execute("COMMIT"); return resp
                rows = c.execute("SELECT version FROM releases WHERE ecosystem=? AND package=?", (eco, pkg)).fetchall()
                for row in rows:
                    if same_version(eco, row["version"], ver):
                        resp = (409, err("already_released", "already released"))
                        self.store_idempotency(c, caller, key, path, body, resp[0], resp[1]); c.execute("COMMIT"); return resp
                c.execute("INSERT INTO releases(ecosystem,package,version,day,yanked_day,requires_json) VALUES(?,?,?,?,NULL,?)", (eco, pkg, ver, day, json.dumps(requires)))
                resp = (201, {"release": {"ecosystem": eco, "package": pkg, "version": ver, "day": day, "requires": requires}})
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
        # Stage 3 policy (spec): rule 3 allows only when requirements hold after upgrades carried out together.
        # Start from §14 walk with dependency-aware additions.

        def slots_used(upgrades):
            seen = set(); n = 0
            for u in upgrades:
                if u["ecosystem"] == "plain":
                    n += 1
                else:
                    k = (u["ecosystem"], u["package"], u["version"])
                    if k not in seen:
                        seen.add(k); n += 1
            return n

        def slot_extra(upgrades, eco, pkg, ver):
            if eco == "plain":
                return 1
            k = (eco, pkg, ver)
            return 0 if any((u["ecosystem"],u["package"],u["version"])==k for u in upgrades) else 1

        def releases_for(eco, pkg):
            rows = cconn.execute("SELECT version, yanked_day, requires_json FROM releases WHERE ecosystem=? AND package=?", (eco,pkg)).fetchall()
            out=[]
            for r in rows:
                if r["yanked_day"] is not None and r["yanked_day"] <= day:
                    continue
                out.append({"version": r["version"], "requires": json.loads(r["requires_json"] or "[]")})
            return out

        def reqs_for(eco, pkg, ver):
            rows = cconn.execute("SELECT version, requires_json FROM releases WHERE ecosystem=? AND package=?", (eco,pkg)).fetchall()
            for r in rows:
                if same_version(eco, r["version"], ver):
                    try: return json.loads(r["requires_json"] or "[]")
                    except: return []
            return []

        def deployment_state(dep_id):
            dep = self._effective_deployment(cconn, dep_id, day)
            if not dep: return None
            pkgs,_ = self._deployment_packages(cconn, dep_id, as_of_day=None)
            # but plan uses current state (latest scan) not as_of; _deployment_packages without as_of gives latest
            pkg_map = {(p.get("ecosystem","plain"), p["package"]): p["version"] for p in pkgs}
            return dep, pkg_map

        def rule3_allows(dep_id, upgrades, add_set):
            # add_set: list of upgrades dicts for same deployment
            dep_state = deployment_state(dep_id)
            if dep_state is None: return False
            dep, pkg_map = dep_state
            if self._is_frozen(cconn, dep_id, day): return False
            if (day % 7) not in set(dep["windows"]): return False
            # apply existing upgrades for this deployment + add_set
            new_map = dict(pkg_map)
            for u in upgrades:
                if u["deployment_id"] == dep_id:
                    new_map[(u["ecosystem"],u["package"])] = u["version"]
            for u in add_set:
                if u["deployment_id"] != dep_id: return False
                key=(u["ecosystem"],u["package"])
                if key not in new_map: return False
                # must be released, not yanked
                rels = releases_for(u["ecosystem"],u["package"])
                if not any(same_version(u["ecosystem"], rr["version"], u["version"]) for rr in rels):
                    return False
                # must be newer than current running? rule 3 says "only to a released version newer than the one it runs"
                cur = pkg_map.get(key)
                if cur is None or cmp_version(u["ecosystem"], u["version"], cur) <= 0:
                    return False
                new_map[key]=u["version"]
            # check at most one per deployment and package in add_set
            seen=set()
            for u in add_set:
                k=(u["ecosystem"],u["package"])
                if k in seen: return False
                seen.add(k)
            # also no duplicate with existing plan upgrades for same dep/pkg
            for u in upgrades:
                if u["deployment_id"]==dep_id and (u["ecosystem"],u["package"]) in seen:
                    return False
            # requirement checks after carrying out together
            # every requirement of an upgraded package holds
            upgraded_keys = {(u["ecosystem"],u["package"]) for u in add_set} | {(u["ecosystem"],u["package"]) for u in upgrades if u["deployment_id"]==dep_id}
            for (eco,pkg), ver in new_map.items():
                if (eco,pkg) in upgraded_keys:
                    for req in reqs_for(eco,pkg,ver):
                        rp = req.get("package")
                        rrng = req.get("range")
                        dep_ver = new_map.get((eco,rp))
                        if dep_ver is None:
                            return False
                        if not version_in_range(eco, dep_ver, rrng):
                            return False
            # every requirement on an upgraded package holds
            for (eco,pkg), ver in new_map.items():
                for req in reqs_for(eco,pkg,ver):
                    rp = req.get("package")
                    if (eco,rp) in upgraded_keys:
                        dep_ver = new_map.get((eco,rp))
                        if dep_ver is None:
                            return False
                        if not version_in_range(eco, dep_ver, req.get("range")):
                            return False
            return True

        def exposure_open_after(dep_id, eco, pkg, advisory, upgrades, add_set):
            dep_state = deployment_state(dep_id)
            if dep_state is None: return False
            dep, pkg_map = dep_state
            new_map=dict(pkg_map)
            for u in upgrades:
                if u["deployment_id"]==dep_id:
                    new_map[(u["ecosystem"],u["package"])]=u["version"]
            for u in add_set:
                new_map[(u["ecosystem"],u["package"])]=u["version"]
            ver = new_map.get((eco,pkg))
            if ver is None: return False
            return any(version_in_range(eco, ver, r) for r in json.loads(advisory["ranges_json"]))

        def build_candidates(upgrades):
            rows = cconn.execute("""
                SELECT e.*, a.severity, a.likelihood, a.exploited_day, a.ranges_json, a.published_day
                FROM exposures e
                JOIN advisories a ON a.advisory_id=e.advisory_id
                WHERE e.closed_day IS NULL
            """).fetchall()
            cands=[]
            for r in rows:
                dep_state = deployment_state(r["deployment_id"])
                if dep_state is None: continue
                dep, pkg_map = dep_state
                if self._is_frozen(cconn, r["deployment_id"], day): continue
                if (day % 7) not in set(dep["windows"]): continue
                eco=r["ecosystem"]; pkg=r["package"]
                current = pkg_map.get((eco,pkg))
                if current is None: continue
                # if already upgraded in plan, use planned version? but one per dep/pkg
                if any(u["deployment_id"]==r["deployment_id"] and u["ecosystem"]==eco and u["package"]==pkg for u in upgrades):
                    continue
                rels = releases_for(eco,pkg)
                newer=[rr["version"] for rr in rels if cmp_version(eco, rr["version"], current) > 0]
                ranges=json.loads(r["ranges_json"])
                closes=[v for v in newer if not any(version_in_range(eco,v,rg) for rg in ranges)]
                if not closes: continue
                crit=dep["criticality"]; sev=r["severity"]
                exploited_mult = 10 if (r["exploited_day"] is not None and r["exploited_day"] <= day) else 1
                overdue_mult = 5 if day > r["fix_by"] else 1
                weight = crit*sev*exploited_mult*overdue_mult
                cands.append({"weight":weight,"deployment_id":r["deployment_id"],"advisory_id":r["advisory_id"],"ecosystem":eco,"package":pkg,"current":current,"ranges":ranges,"closes":closes,"advisory_row":r})
            cands.sort(key=lambda x:(-x["weight"],x["deployment_id"],x["advisory_id"]))
            return cands

        upgrades = []
        # main loop
        progressed = True
        while progressed:
            progressed = False
            cands = build_candidates(upgrades)
            added = False
            for cand in cands:
                if any(u["deployment_id"]==cand["deployment_id"] and u["ecosystem"]==cand["ecosystem"] and u["package"]==cand["package"] for u in upgrades):
                    continue
                closes_sorted = sorted(cand["closes"], key=lambda v:self._version_sort_key(cand["ecosystem"],v))
                chosen=None
                for v in closes_sorted:
                    add=[{"deployment_id":cand["deployment_id"],"ecosystem":cand["ecosystem"],"package":cand["package"],"version":v}]
                    extra = slot_extra(upgrades,cand["ecosystem"],cand["package"],v)
                    if slots_used(upgrades)+extra > slots:
                        continue
                    if not rule3_allows(cand["deployment_id"], upgrades, add):
                        continue
                    # must close this exposure
                    if exposure_open_after(cand["deployment_id"],cand["ecosystem"],cand["package"],cand["advisory_row"],upgrades,add):
                        continue
                    chosen=v
                    break
                if chosen is not None:
                    upgrades.append({"deployment_id":cand["deployment_id"],"ecosystem":cand["ecosystem"],"package":cand["package"],"version":chosen})
                    progressed=True
                    added=True
                    break
            if added:
                continue
            # fallback: find first exposure on list that a set of upgrades of its deployment (rule 3 allows, added together) would close
            cands = build_candidates(upgrades)
            for cand in cands:
                # try to find any small set for this deployment that closes this exposure
                dep_id=cand["deployment_id"]
                dep_state = deployment_state(dep_id)
                if dep_state is None: continue
                dep, pkg_map = dep_state
                # brute force small sets: try single upgrades of other packages too
                # gather candidate upgrades for this deployment
                possible=[]
                for (eco,pkg), cur in pkg_map.items():
                    if any(u["deployment_id"]==dep_id and u["ecosystem"]==eco and u["package"]==pkg for u in upgrades):
                        continue
                    for rr in releases_for(eco,pkg):
                        v=rr["version"]
                        if cmp_version(eco,v,cur) <= 0: continue
                        possible.append({"deployment_id":dep_id,"ecosystem":eco,"package":pkg,"version":v})
                # try sets of size 1..3 (bounded)
                found=None
                # prefer sets with fewest upgrades
                from itertools import combinations
                # limit search space
                possible = possible[:30]
                for size in range(1,4):
                    for combo in combinations(possible,size):
                        # unique dep/pkg
                        keys=[(u["ecosystem"],u["package"]) for u in combo]
                        if len(set(keys))!=len(keys): continue
                        # slot cost
                        extra_total=0; tmp=list(upgrades)
                        ok=True
                        for u in combo:
                            extra_total += slot_extra(tmp,u["ecosystem"],u["package"],u["version"])
                            tmp=tmp+[u]
                        if slots_used(upgrades)+extra_total > slots: continue
                        if not rule3_allows(dep_id, upgrades, list(combo)): continue
                        if exposure_open_after(dep_id,cand["ecosystem"],cand["package"],cand["advisory_row"],upgrades,list(combo)):
                            continue
                        found=list(combo)
                        break
                    if found: break
                if found:
                    # add found set (respecting slot accounting naturally)
                    for u in found:
                        if not any(x["deployment_id"]==u["deployment_id"] and x["ecosystem"]==u["ecosystem"] and x["package"]==u["package"] for x in upgrades):
                            upgrades.append(u)
                    progressed=True
                    break
        return upgrades

    def _version_sort_key(self, ecosystem: str, version: str):
        # Sort by version order using cmp; provide key via class
        return _VersionKey(ecosystem, version)

    def get_summary(self, caller, as_of: Optional[int] = None):
        with self.lock:
            c = self._conn()
            try:
                highest = int(c.execute("SELECT v FROM meta WHERE k='highest_day'").fetchone()["v"])
                min_as_of = self._min_as_of(c)
                if as_of is not None:
                    if not isinstance(as_of, int) or isinstance(as_of, bool) or as_of < 0 or as_of > highest or as_of < min_as_of:
                        return 422, err("validation_failed", "invalid as_of")
                eval_day = highest if as_of is None else as_of
                rows = c.execute("""
                    SELECT e.*, a.severity, a.exploited_day
                    FROM exposures e JOIN advisories a ON a.advisory_id=e.advisory_id
                    WHERE e.opened_day <= ? AND (e.closed_day IS NULL OR e.closed_day > ?)
                """, (eval_day, eval_day)).fetchall()
                open_exposures = 0
                overdue = 0
                exploited_open = 0
                risk = 0
                for r in rows:
                    dep = self._effective_deployment(c, r["deployment_id"], eval_day)
                    crit = dep["criticality"] if dep else 0
                    sev = r["severity"]
                    exploited = r["exploited_day"] is not None and r["exploited_day"] <= eval_day
                    is_overdue = eval_day > r["fix_by"]
                    exploited_mult = 10 if exploited else 1
                    overdue_mult = 5 if is_overdue else 1
                    weight = crit * sev * exploited_mult * overdue_mult
                    open_exposures += 1
                    if is_overdue:
                        overdue += 1
                    if exploited:
                        exploited_open += 1
                    risk += weight
                return 200, {"day": eval_day, "open_exposures": open_exposures, "overdue": overdue, "exploited_open": exploited_open, "risk": risk}
            finally:
                c.close()

