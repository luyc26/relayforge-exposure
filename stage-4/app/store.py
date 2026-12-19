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
                    exploited_day INTEGER,
                    amended_day INTEGER,
                    withdrawn_day INTEGER,
                    published_ranges_json TEXT,
                    published_severity INTEGER,
                    published_seq INTEGER
                );
                CREATE TABLE IF NOT EXISTS advisory_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    advisory_id TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    day INTEGER NOT NULL,
                    seq INTEGER NOT NULL,
                    ranges_json TEXT,
                    severity INTEGER,
                    since_day INTEGER
                );
                CREATE TABLE IF NOT EXISTS scans (
                    deployment_id TEXT NOT NULL,
                    day INTEGER NOT NULL,
                    packages_json TEXT NOT NULL,
                    seq INTEGER NOT NULL DEFAULT 0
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
                CREATE TABLE IF NOT EXISTS acceptances (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    deployment_id TEXT NOT NULL,
                    advisory_id TEXT NOT NULL,
                    from_day INTEGER NOT NULL,
                    until_day INTEGER NOT NULL,
                    day INTEGER NOT NULL,
                    seq INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS request_log (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    day INTEGER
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
                for stmt in [
                    "ALTER TABLE releases ADD COLUMN requires_json TEXT NOT NULL DEFAULT '[]'",
                    "ALTER TABLE advisories ADD COLUMN amended_day INTEGER",
                    "ALTER TABLE advisories ADD COLUMN withdrawn_day INTEGER",
                    "ALTER TABLE advisories ADD COLUMN published_ranges_json TEXT",
                    "ALTER TABLE advisories ADD COLUMN published_severity INTEGER",
                    "ALTER TABLE advisories ADD COLUMN published_seq INTEGER",
                    "ALTER TABLE scans ADD COLUMN seq INTEGER NOT NULL DEFAULT 0",
                ]:
                    try:
                        c.execute(stmt)
                    except Exception:
                        pass
                c.execute("INSERT OR IGNORE INTO meta(k,v) VALUES('min_as_of','0')")
                c.execute("INSERT OR IGNORE INTO meta(k,v) VALUES('min_scan_day','0')")
                c.execute("INSERT OR IGNORE INTO meta(k,v) VALUES('min_known','0')")
                c.execute("INSERT OR IGNORE INTO meta(k,v) VALUES('seq','0')")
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

    def _next_seq(self, cconn) -> int:
        row = cconn.execute("SELECT v FROM meta WHERE k='seq'").fetchone()
        seq = int(row["v"]) if row else 0
        seq += 1
        cconn.execute("INSERT OR REPLACE INTO meta(k,v) VALUES('seq',?)", (str(seq),))
        return seq

    def _log_request(self, cconn, day: Optional[int]):
        seq = self._next_seq(cconn)
        cconn.execute("INSERT INTO request_log(seq,day) VALUES(?,?)", (seq, day))
        return seq

    def _min_scan_day(self, cconn) -> int:
        row = cconn.execute("SELECT v FROM meta WHERE k='min_scan_day'").fetchone()
        return int(row["v"]) if row else 0

    def _min_known(self, cconn) -> int:
        row = cconn.execute("SELECT v FROM meta WHERE k='min_known'").fetchone()
        return int(row["v"]) if row else 0

    def _known_cutoff_seq(self, cconn, known: int):
        row = cconn.execute("SELECT MIN(seq) as s FROM request_log WHERE day IS NOT NULL AND day > ?", (known,)).fetchone()
        if row and row["s"] is not None:
            return int(row["s"])
        return None

    def get_highest_day_conn(self, cconn) -> int:
        row = cconn.execute("SELECT v FROM meta WHERE k='highest_day'").fetchone()
        return int(row["v"]) if row else 0

    def _validate_as_of_known(self, cconn, as_of, known):
        highest = self.get_highest_day_conn(cconn)
        min_as_of = self._min_as_of(cconn)
        if as_of is None:
            if known is not None:
                return 422, err("validation_failed", "invalid known")
            return None
        if not isinstance(as_of, int) or isinstance(as_of,bool) or as_of < 0 or as_of > highest or as_of < min_as_of:
            return 422, err("validation_failed", "invalid as_of")
        if known is None:
            return None
        if not isinstance(known, int) or isinstance(known,bool) or known < as_of or known > highest:
            return 422, err("validation_failed", "invalid known")
        if known < self._min_known(cconn):
            return 422, err("validation_failed", "invalid known")
        return None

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
                    "DELETE FROM advisories","DELETE FROM advisory_events","DELETE FROM scans","DELETE FROM deployment_state","DELETE FROM changes",
                    "DELETE FROM plans","DELETE FROM exposures","DELETE FROM freezes","DELETE FROM acceptances","DELETE FROM request_log","DELETE FROM idempotency","DELETE FROM meta",
                    "DELETE FROM seen_tokens"
                ]:
                    c.execute(stmt)
                c.execute("INSERT INTO meta(k,v) VALUES('highest_day','0')")
                c.execute("INSERT INTO meta(k,v) VALUES('min_as_of','0')")
                c.execute("INSERT INTO meta(k,v) VALUES('min_scan_day','0')")
                c.execute("INSERT INTO meta(k,v) VALUES('min_known','0')")
                c.execute("INSERT INTO meta(k,v) VALUES('seq','0')")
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
                    "format": "exposure-stage4-v1",
                    "meta": q("SELECT k,v FROM meta ORDER BY k"),
                    "teams": q("SELECT team_id,token FROM teams ORDER BY team_id"),
                    "deployments": q("SELECT deployment_id,team_id,criticality,windows FROM deployments ORDER BY deployment_id"),
                    "tokens": q("SELECT role,token FROM tokens ORDER BY role"),
                    "releases": q("SELECT ecosystem,package,version,day,yanked_day,requires_json FROM releases ORDER BY ecosystem,package,version"),
                    "advisories": q("SELECT advisory_id,ecosystem,package,ranges_json,severity,likelihood,published_day,exploited_day,amended_day,withdrawn_day FROM advisories ORDER BY advisory_id"),
                    "advisory_events": q("SELECT advisory_id,kind,day,seq,ranges_json,severity,since_day FROM advisory_events ORDER BY seq"),
                    "scans": q("SELECT deployment_id,day,packages_json,seq,rowid as id FROM scans ORDER BY rowid"),
                    "deployment_state": q("SELECT deployment_id,packages_json,last_scan_day FROM deployment_state ORDER BY deployment_id"),
                    "changes": q("SELECT deployment_id,day,criticality,windows_json,seq FROM changes ORDER BY seq"),
                    "plans": q("SELECT day,slots,upgrades_json FROM plans ORDER BY day"),
                    "exposures": q("SELECT deployment_id,advisory_id,ecosystem,package,version,opened_day,fix_by,closed_day FROM exposures ORDER BY deployment_id,advisory_id,opened_day"),
                    "freezes": q("SELECT deployment_id,from_day,until_day,day,seq FROM freezes ORDER BY seq"),
                    "acceptances": q("SELECT deployment_id,advisory_id,from_day,until_day,day,seq FROM acceptances ORDER BY seq"),
                    "request_log": q("SELECT seq,day FROM request_log ORDER BY seq"),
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
        if fmt not in ("exposure-stage1-v1", "exposure-stage2-v1", "exposure-stage3-v1", "exposure-stage4-v1"):
            return 422, err("validation_failed", "invalid import document")
        if fmt in ("exposure-stage2-v1","exposure-stage4-v1"):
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
                    "DELETE FROM advisories","DELETE FROM advisory_events","DELETE FROM scans","DELETE FROM deployment_state","DELETE FROM changes",
                    "DELETE FROM plans","DELETE FROM exposures","DELETE FROM freezes","DELETE FROM acceptances","DELETE FROM request_log","DELETE FROM idempotency","DELETE FROM meta",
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
                    c.execute("INSERT INTO advisories(advisory_id,ecosystem,package,ranges_json,severity,likelihood,published_day,exploited_day,amended_day,withdrawn_day) VALUES(?,?,?,?,?,?,?,?,?,?)",
                              (r["advisory_id"], eco, r["package"], r["ranges_json"], r["severity"], r["likelihood"], r["published_day"], r["exploited_day"], r.get("amended_day"), r.get("withdrawn_day")))
                for r in doc.get("advisory_events", []):
                    c.execute("INSERT INTO advisory_events(advisory_id,kind,day,seq,ranges_json,severity,since_day) VALUES(?,?,?,?,?,?,?)",
                              (r["advisory_id"], r["kind"], r["day"], r["seq"], r.get("ranges_json"), r.get("severity"), r.get("since_day")))
                for r in doc["scans"]:
                    pkgs = json.loads(r["packages_json"]) if isinstance(r["packages_json"], str) else r["packages_json"]
                    norm=[]
                    for p in pkgs:
                        pp = dict(p)
                        pp.setdefault("ecosystem","plain")
                        norm.append(pp)
                    c.execute("INSERT INTO scans(deployment_id,day,packages_json,seq) VALUES(?,?,?,?)", (r["deployment_id"], r["day"], json.dumps(norm), r.get("seq",0)))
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
                for r in doc.get("acceptances", []):
                    c.execute("INSERT INTO acceptances(deployment_id,advisory_id,from_day,until_day,day,seq) VALUES(?,?,?,?,?,?)",
                              (r["deployment_id"], r["advisory_id"], r["from_day"], r["until_day"], r["day"], r["seq"]))
                for r in doc.get("request_log", []):
                    c.execute("INSERT INTO request_log(seq,day) VALUES(?,?)", (r["seq"], r["day"]))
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
                    c.execute("INSERT OR IGNORE INTO meta(k,v) VALUES('min_scan_day','0')")
                    c.execute("INSERT OR IGNORE INTO meta(k,v) VALUES('min_known','0')")
                elif fmt == "exposure-stage3-v1":
                    c.execute("INSERT OR IGNORE INTO meta(k,v) VALUES('min_as_of','0')")
                    c.execute("INSERT OR REPLACE INTO meta(k,v) VALUES('min_scan_day',?)", (str(imported_highest),))
                    c.execute("INSERT OR REPLACE INTO meta(k,v) VALUES('min_known',?)", (str(imported_highest),))
                else:
                    c.execute("INSERT OR IGNORE INTO meta(k,v) VALUES('min_as_of','0')")
                    c.execute("INSERT OR IGNORE INTO meta(k,v) VALUES('min_scan_day','0')")
                    c.execute("INSERT OR IGNORE INTO meta(k,v) VALUES('min_known','0')")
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
                highest = self.get_highest_day_conn(c)
                day = body["day"]
                min_scan_day = self._min_scan_day(c)
                if day < min_scan_day or day < highest - 14:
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
                seq = self._log_request(c, day)
                c.execute("INSERT INTO scans(deployment_id,day,packages_json,seq) VALUES(?,?,?,?)", (deployment_id, day, json.dumps(pkgs), seq))
                # deployment_state reflects latest scan by day then seq (last_scan_day is highest day among scans)
                row = c.execute("SELECT packages_json, day FROM scans WHERE deployment_id=? ORDER BY day DESC, seq DESC LIMIT 1", (deployment_id,)).fetchone()
                top = c.execute("SELECT MAX(day) as d FROM scans WHERE deployment_id=?", (deployment_id,)).fetchone()
                last_scan_day = int(top['d']) if top and top['d'] is not None else None
                c.execute("INSERT OR REPLACE INTO deployment_state(deployment_id,packages_json,last_scan_day) VALUES(?,?,?)",
                          (deployment_id, row['packages_json'] if row else json.dumps(pkgs), last_scan_day))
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
                self._log_request(c, day)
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
                self._log_request(c, day)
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
                self._log_request(c, day)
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

    def get_exposures(self, caller, deployment_id=None, ecosystem=None, limit=100, after=None, as_of=None, known=None):
        # compatibility: allow old call style (caller, deployment_id=..., limit=..., after=...)
        if isinstance(ecosystem, int):
            after = limit if isinstance(limit, str) or limit is None else after
            limit = ecosystem
            ecosystem = None
        with self.lock:
            c = self._conn()
            try:
                v = self._validate_as_of_known(c, as_of, known)
                if v is not None:
                    return v
                highest = self.get_highest_day_conn(c)
                eval_day = highest if as_of is None else as_of
                cutoff_seq = self._known_cutoff_seq(c, known) if known is not None else None
                # build view state at eval_day using requests known up to known cutoff
                view = self._exposure_view(c, eval_day, cutoff_seq=cutoff_seq, deployment_id=deployment_id, ecosystem=ecosystem, caller=caller, after=after, limit=limit)
                if isinstance(view, tuple):
                    return view
                return 200, view
            finally:
                c.close()


    def _advisory_state_at(self, cconn, advisory_id: str, eval_day: int, cutoff_seq: Optional[int]=None):
        row = cconn.execute("SELECT * FROM advisories WHERE advisory_id=?", (advisory_id,)).fetchone()
        if not row:
            return None
        # if advisory published after eval_day, not visible
        if row["published_day"] > eval_day:
            return None
        # gather events up to eval_day and known cutoff
        q = "SELECT * FROM advisory_events WHERE advisory_id=? AND day<=? "
        params=[advisory_id, eval_day]
        if cutoff_seq is not None:
            q += "AND seq < ? "
            params.append(cutoff_seq)
        q += "ORDER BY day ASC, seq ASC"
        events = cconn.execute(q, params).fetchall()
        if not events:
            # maybe imported stage3 without events
            # use published values if published_day <= eval_day
            if cutoff_seq is not None:
                # cannot know; assume known if published_seq missing? be conservative: include if published_day <= min(eval_day, known?) handled by caller
                pass
            state = {
                "advisory_id": row["advisory_id"], "ecosystem": row["ecosystem"], "package": row["package"],
                "ranges": json.loads(row["published_ranges_json"] or row["ranges_json"]),
                "severity": row["published_severity"] if row["published_severity"] is not None else row["severity"],
                "published_day": row["published_day"], "exploited_day": None, "withdrawn_day": None
            }
        else:
            state = None
            for ev in events:
                if ev["kind"] == "publish":
                    state = {
                        "advisory_id": row["advisory_id"], "ecosystem": row["ecosystem"], "package": row["package"],
                        "ranges": json.loads(ev["ranges_json"]) if ev["ranges_json"] else json.loads(row["ranges_json"]),
                        "severity": ev["severity"] if ev["severity"] is not None else row["severity"],
                        "published_day": row["published_day"], "exploited_day": None, "withdrawn_day": None
                    }
                elif state is None:
                    continue
                elif ev["kind"] == "amend":
                    if ev["ranges_json"]:
                        state["ranges"] = json.loads(ev["ranges_json"])
                    if ev["severity"] is not None:
                        state["severity"] = ev["severity"]
                elif ev["kind"] == "withdraw":
                    state["withdrawn_day"] = ev["day"]
                elif ev["kind"] == "exploited":
                    # since_day is the effective exploited day
                    state["exploited_day"] = ev["since_day"] if ev["since_day"] is not None else ev["day"]
        if state is None:
            # fallback for imported records
            state = {
                "advisory_id": row["advisory_id"], "ecosystem": row["ecosystem"], "package": row["package"],
                "ranges": json.loads(row["ranges_json"]),
                "severity": row["severity"],
                "published_day": row["published_day"], "exploited_day": row["exploited_day"], "withdrawn_day": row["withdrawn_day"]
            }
        # If known cutoff excludes publication, hide advisory
        if cutoff_seq is not None:
            pub = cconn.execute("SELECT seq FROM advisory_events WHERE advisory_id=? AND kind='publish' ORDER BY seq ASC LIMIT 1", (advisory_id,)).fetchone()
            if pub and pub["seq"] >= cutoff_seq:
                return None
            if not pub:
                # imported without events: use published_seq if present
                if row["published_seq"] is not None and row["published_seq"] >= cutoff_seq:
                    return None
                # no seq info: best-effort include only if published_day <= known? caller passes known separately; but we don't have it here.
        # apply withdrawn/exploited visibility by eval_day
        if state.get("withdrawn_day") is not None and state["withdrawn_day"] <= eval_day:
            # withdrawn covers nothing at/after withdrawal moment; but keep state for view? spec says covers nothing after withdrawal
            state["withdrawn_effective"] = True
        else:
            state["withdrawn_effective"] = False
        # exploited_day may be in future relative? no, but since can be <=day
        if state.get("exploited_day") is not None and state["exploited_day"] > eval_day:
            state["exploited_day_visible"] = None
        else:
            state["exploited_day_visible"] = state.get("exploited_day")
        return state

    def _deployment_packages_at(self, cconn, deployment_id: str, eval_day: int, cutoff_seq: Optional[int]=None):
        q = "SELECT packages_json, day, seq FROM scans WHERE deployment_id=? AND day<=? "
        params=[deployment_id, eval_day]
        if cutoff_seq is not None:
            q += "AND seq < ? "
            params.append(cutoff_seq)
        q += "ORDER BY day DESC, seq DESC LIMIT 1"
        row = cconn.execute(q, params).fetchone()
        if not row:
            return [], None
        pkgs = json.loads(row["packages_json"])
        norm=[]
        for p in pkgs:
            pp=dict(p); pp.setdefault("ecosystem","plain"); norm.append(pp)
        # last_scan_day is highest day among deployment scans (visible)
        q2 = "SELECT MAX(day) as d FROM scans WHERE deployment_id=?"
        params2=[deployment_id]
        if cutoff_seq is not None:
            q2 += " AND seq < ?"
            params2.append(cutoff_seq)
        top = cconn.execute(q2, params2).fetchone()
        last_scan_day = int(top["d"]) if top and top["d"] is not None else None
        return norm, last_scan_day

    def _acceptance_covers(self, cconn, deployment_id: str, advisory_id: str, day: int, cutoff_seq: Optional[int]=None):
        q = "SELECT MAX(until_day) as u FROM acceptances WHERE deployment_id=? AND advisory_id=? AND from_day<=? AND until_day>=?"
        params=[deployment_id, advisory_id, day, day]
        if cutoff_seq is not None:
            q += " AND seq < ?"
            params.append(cutoff_seq)
        row = cconn.execute(q, params).fetchone()
        if row and row["u"] is not None:
            return int(row["u"])
        return None

    def _exposure_view(self, cconn, eval_day: int, cutoff_seq: Optional[int]=None, deployment_id=None, ecosystem=None, caller=None, after=None, limit=100):
        # gather deployments
        if deployment_id is not None:
            dep = cconn.execute("SELECT * FROM deployments WHERE deployment_id=?", (deployment_id,)).fetchone()
            if not dep:
                return 404, err("not_found", "not found")
            if caller and caller.get("kind") == "team" and dep["team_id"] != caller.get("team_id"):
                return 404, err("not_found", "not found")
        dep_rows = cconn.execute("SELECT * FROM deployments ORDER BY deployment_id").fetchall()
        adv_rows = cconn.execute("SELECT * FROM advisories ORDER BY advisory_id").fetchall()
        # precompute advisory states
        adv_states = {}
        for a in adv_rows:
            st = self._advisory_state_at(cconn, a["advisory_id"], eval_day, cutoff_seq=cutoff_seq)
            if st is not None:
                adv_states[a["advisory_id"]] = st
        out = []
        for dep in dep_rows:
            dep_id = dep["deployment_id"]
            if deployment_id is not None and dep_id != deployment_id:
                continue
            if caller and caller["kind"] == "team" and dep["team_id"] != caller["team_id"]:
                if deployment_id is not None:
                    return 404, err("not_found", "not found")
                continue
            if deployment_id is not None:
                # access check handled above
                pass
            pkgs, _ = self._deployment_packages_at(cconn, dep_id, eval_day, cutoff_seq=cutoff_seq)
            pkg_map = {(p.get("ecosystem","plain"), p["package"]): p["version"] for p in pkgs}
            for aid, adv in adv_states.items():
                if ecosystem is not None and adv["ecosystem"] != ecosystem:
                    continue
                if adv.get("withdrawn_effective"):
                    continue
                ver = pkg_map.get((adv["ecosystem"], adv["package"]))
                if ver is None:
                    continue
                if not any(version_in_range(adv["ecosystem"], ver, r) for r in adv["ranges"]):
                    continue
                # determine opened_day: first moment rule 2 holds up to eval_day.
                opened_day = self._opened_day_for(cconn, dep_id, adv, eval_day, cutoff_seq=cutoff_seq)
                if opened_day is None or opened_day > eval_day:
                    continue
                fix_by = self._calc_fix_by(opened_day, adv["severity"])
                accepted_until = self._acceptance_covers(cconn, dep_id, aid, eval_day, cutoff_seq=cutoff_seq)
                exploited = adv.get("exploited_day_visible") is not None and adv["exploited_day_visible"] <= eval_day
                overdue = (eval_day > fix_by) and (accepted_until is None)
                via = self._compute_via_at(cconn, dep_id, adv["ecosystem"], adv["package"], eval_day, cutoff_seq=cutoff_seq)
                out.append({
                    "deployment_id": dep_id,
                    "advisory_id": aid,
                    "ecosystem": adv["ecosystem"],
                    "package": adv["package"],
                    "version": ver,
                    "via": via,
                    "opened_day": opened_day,
                    "fix_by": fix_by,
                    "exploited": exploited,
                    "overdue": overdue,
                    "accepted_until": accepted_until,
                })
        # sort and filter
        out.sort(key=lambda x:(x["deployment_id"], x["advisory_id"]))
        if after is not None:
            after_dep, after_adv = after.split("/",1)
            out = [x for x in out if (x["deployment_id"] > after_dep or (x["deployment_id"]==after_dep and x["advisory_id"] > after_adv))]
        has_more = len(out) > limit
        out = out[:limit]
        return {"exposures": out, "has_more": has_more}

    def _opened_day_for(self, cconn, deployment_id: str, adv_state: dict, eval_day: int, cutoff_seq: Optional[int]=None):
        # find earliest day <= eval_day when exposure holds, scanning moments in day order.
        # Moments: scans (by day,seq) and advisory events (publish/amend/withdraw) by day,seq.
        # We approximate by checking each candidate day where either scan or advisory event happened.
        days = set()
        q1 = "SELECT day FROM scans WHERE deployment_id=? AND day<=?"
        p1=[deployment_id, eval_day]
        if cutoff_seq is not None:
            q1 += " AND seq < ?"; p1.append(cutoff_seq)
        for r in cconn.execute(q1,p1).fetchall(): days.add(r["day"])
        q2 = "SELECT day FROM advisory_events WHERE advisory_id=? AND day<=?"
        p2=[adv_state["advisory_id"], eval_day]
        if cutoff_seq is not None:
            q2 += " AND seq < ?"; p2.append(cutoff_seq)
        for r in cconn.execute(q2,p2).fetchall(): days.add(r["day"])
        # also consider publication day
        if adv_state["published_day"] <= eval_day:
            days.add(adv_state["published_day"])
        if not days:
            return None
        for day in sorted(days):
            if self._exposure_holds_at(cconn, deployment_id, adv_state["advisory_id"], day, cutoff_seq=cutoff_seq):
                # but need first moment ever (could be before eval window?) include earlier days too
                pass
        # full scan across all relevant days <= eval_day
        # include all scan days and advisory event days <= eval_day
        all_days=set(days)
        # also earlier days before first scan? no
        first=None
        holding=False
        for day in sorted(all_days):
            holds = self._exposure_holds_at(cconn, deployment_id, adv_state["advisory_id"], day, cutoff_seq=cutoff_seq)
            if holds and not holding:
                # find precise first moment: could be this day; but there might be earlier day not in set? only scan/advisory changes create moments.
                # also initial state before any scan means no exposure.
                first = day if first is None else min(first, day)
                holding=True
            elif not holds and holding:
                holding=False
        # but this finds any holding day; need first-ever open day (continuous interval start that includes eval_day?) spec: "Exposure ... runs from the moment rule 2 starts to hold until the moment it stops. Its opened_day is the day of its first moment." and "An open exposure is one that holds now." so opened_day is first moment of current open interval? Or first ever? "runs from..." implies current interval.
        # recompute current interval start
        # find last transition to holding such that holds through eval_day
        holding=False
        current_open=None
        for day in sorted(all_days):
            holds = self._exposure_holds_at(cconn, deployment_id, adv_state["advisory_id"], day, cutoff_seq=cutoff_seq)
            if holds and not holding:
                current_open = day
                holding=True
            elif not holds and holding:
                holding=False
                current_open=None
        if holding:
            return current_open
        return None

    def _exposure_holds_at(self, cconn, deployment_id: str, advisory_id: str, day: int, cutoff_seq: Optional[int]=None):
        adv = self._advisory_state_at(cconn, advisory_id, day, cutoff_seq=cutoff_seq)
        if not adv:
            return False
        if adv.get("withdrawn_effective"):
            return False
        if adv["published_day"] > day:
            return False
        pkgs,_ = self._deployment_packages_at(cconn, deployment_id, day, cutoff_seq=cutoff_seq)
        ver=None
        for p in pkgs:
            if p.get("ecosystem","plain")==adv["ecosystem"] and p["package"]==adv["package"]:
                ver=p["version"]; break
        if ver is None:
            return False
        return any(version_in_range(adv["ecosystem"], ver, r) for r in adv["ranges"])

    def _compute_via_at(self, cconn, deployment_id: str, ecosystem: str, package: str, as_of_day: int, cutoff_seq: Optional[int]=None):
        pkgs, _ = self._deployment_packages_at(cconn, deployment_id, as_of_day, cutoff_seq=cutoff_seq)
        eco_pkgs = {p["package"]: p["version"] for p in pkgs if p.get("ecosystem","plain") == ecosystem}
        if package not in eco_pkgs:
            return []
        reqs = {}
        for pkg_name, ver in eco_pkgs.items():
            rlist = self._release_requires(cconn, ecosystem, pkg_name, ver)
            deps = []
            for req in rlist:
                rp = req.get("package")
                if rp in eco_pkgs:
                    deps.append(rp)
            reqs[pkg_name] = deps
        required_by_any = set()
        for pkg_name, deps in reqs.items():
            for d in deps:
                required_by_any.add(d)
        top_level = sorted([p for p in eco_pkgs.keys() if p not in required_by_any])
        def can_reach(src, target, seen):
            if src == target:
                return True
            seen.add(src)
            for d in reqs.get(src, []):
                if d in seen: continue
                if can_reach(d, target, seen): return True
            return False
        via = []
        for tl in top_level:
            if can_reach(tl, package, set()):
                via.append(tl)
        return sorted(set(via))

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
                self._log_request(c, day)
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

    def _advisory_view(self, row):
        return {
            "advisory_id": row["advisory_id"],
            "ecosystem": row["ecosystem"] if "ecosystem" in row.keys() else "plain",
            "package": row["package"],
            "ranges": json.loads(row["ranges_json"]),
            "severity": row["severity"],
            "likelihood": row["likelihood"],
            "published_day": row["published_day"],
            "exploited_day": row["exploited_day"],
            "amended_day": row["amended_day"] if "amended_day" in row.keys() else None,
            "withdrawn_day": row["withdrawn_day"] if "withdrawn_day" in row.keys() else None,
        }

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
                highest = self.get_highest_day_conn(c)
                if day < highest:
                    resp = (409, err("stale_time", "stale time"))
                    self.store_idempotency(c, caller, key, path, body, resp[0], resp[1]); c.execute("COMMIT"); return resp
                row = c.execute("SELECT 1 FROM advisories WHERE advisory_id=?", (body["advisory_id"],)).fetchone()
                if row:
                    resp = (409, err("already_exists", "already exists"))
                    self.store_idempotency(c, caller, key, path, body, resp[0], resp[1]); c.execute("COMMIT"); return resp
                seq = self._log_request(c, day)
                c.execute("""INSERT INTO advisories(advisory_id,ecosystem,package,ranges_json,severity,likelihood,published_day,exploited_day,amended_day,withdrawn_day,published_ranges_json,published_severity,published_seq)
                             VALUES(?,?,?,?,?,?,?,NULL,NULL,NULL,?,?,?)""",
                          (body["advisory_id"], eco, body["package"], json.dumps(body["ranges"]), body["severity"], body["likelihood"], day, json.dumps(body["ranges"]), body["severity"], seq))
                c.execute("INSERT INTO advisory_events(advisory_id,kind,day,seq,ranges_json,severity,since_day) VALUES(?,?,?,?,?,?,NULL)",
                          (body["advisory_id"], "publish", day, seq, json.dumps(body["ranges"]), body["severity"]))
                self._recompute_exposures_conn(c, event_day=day)
                row = c.execute("SELECT * FROM advisories WHERE advisory_id=?", (body["advisory_id"],)).fetchone()
                resp = (201, {"advisory": self._advisory_view(row)})
                self.store_idempotency(c, caller, key, path, body, resp[0], resp[1])
                self._bump_day_on_success(c, day, 201)
                c.execute("COMMIT")
                return resp
            except Exception:
                c.execute("ROLLBACK"); raise
            finally:
                c.close()

    def amend_advisory(self, caller, key, path, advisory_id, body):
        with self.lock:
            c = self._conn()
            try:
                c.execute("BEGIN IMMEDIATE")
                idem = self._lookup_idem_conn(c, caller, key, path, body)
                if idem is not None:
                    c.execute("ROLLBACK"); return idem
                day = body["day"]
                highest = self.get_highest_day_conn(c)
                if day < highest:
                    resp = (409, err("stale_time", "stale time"))
                    self.store_idempotency(c, caller, key, path, body, resp[0], resp[1]); c.execute("COMMIT"); return resp
                row = c.execute("SELECT * FROM advisories WHERE advisory_id=?", (advisory_id,)).fetchone()
                if not row:
                    c.execute("ROLLBACK"); return 404, err("not_found", "not found")
                if row["withdrawn_day"] is not None:
                    resp = (409, err("withdrawn", "withdrawn"))
                    self.store_idempotency(c, caller, key, path, body, resp[0], resp[1]); c.execute("COMMIT"); return resp
                ranges = body.get("ranges")
                severity = body.get("severity")
                new_ranges = json.dumps(ranges) if ranges is not None else row["ranges_json"]
                new_severity = severity if severity is not None else row["severity"]
                seq = self._log_request(c, day)
                c.execute("UPDATE advisories SET ranges_json=?, severity=?, amended_day=? WHERE advisory_id=?",
                          (new_ranges, new_severity, day, advisory_id))
                c.execute("INSERT INTO advisory_events(advisory_id,kind,day,seq,ranges_json,severity,since_day) VALUES(?,?,?,?,?,?,NULL)",
                          (advisory_id, "amend", day, seq, new_ranges, new_severity))
                self._recompute_exposures_conn(c, event_day=day)
                row = c.execute("SELECT * FROM advisories WHERE advisory_id=?", (advisory_id,)).fetchone()
                resp = (200, {"advisory": self._advisory_view(row)})
                self.store_idempotency(c, caller, key, path, body, resp[0], resp[1])
                self._bump_day_on_success(c, day, 200)
                c.execute("COMMIT")
                return resp
            except Exception:
                c.execute("ROLLBACK"); raise
            finally:
                c.close()

    def withdraw_advisory(self, caller, key, path, advisory_id, body):
        with self.lock:
            c = self._conn()
            try:
                c.execute("BEGIN IMMEDIATE")
                idem = self._lookup_idem_conn(c, caller, key, path, body)
                if idem is not None:
                    c.execute("ROLLBACK"); return idem
                day = body["day"]
                highest = self.get_highest_day_conn(c)
                if day < highest:
                    resp = (409, err("stale_time", "stale time"))
                    self.store_idempotency(c, caller, key, path, body, resp[0], resp[1]); c.execute("COMMIT"); return resp
                row = c.execute("SELECT * FROM advisories WHERE advisory_id=?", (advisory_id,)).fetchone()
                if not row:
                    c.execute("ROLLBACK"); return 404, err("not_found", "not found")
                if row["withdrawn_day"] is not None:
                    resp = (409, err("withdrawn", "withdrawn"))
                    self.store_idempotency(c, caller, key, path, body, resp[0], resp[1]); c.execute("COMMIT"); return resp
                seq = self._log_request(c, day)
                c.execute("UPDATE advisories SET withdrawn_day=? WHERE advisory_id=?", (day, advisory_id))
                c.execute("INSERT INTO advisory_events(advisory_id,kind,day,seq,ranges_json,severity,since_day) VALUES(?,?,?,?,NULL,NULL,NULL)",
                          (advisory_id, "withdraw", day, seq))
                self._recompute_exposures_conn(c, event_day=day)
                row = c.execute("SELECT * FROM advisories WHERE advisory_id=?", (advisory_id,)).fetchone()
                resp = (200, {"advisory": self._advisory_view(row)})
                self.store_idempotency(c, caller, key, path, body, resp[0], resp[1])
                self._bump_day_on_success(c, day, 200)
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
                    c.execute("ROLLBACK"); return 404, err("not_found", "not found")
                if row["withdrawn_day"] is not None:
                    resp = (409, err("withdrawn", "withdrawn"))
                    self.store_idempotency(c, caller, key, path, body, resp[0], resp[1]); c.execute("COMMIT"); return resp
                day = body["day"]
                since = body.get("since", day)
                highest = self.get_highest_day_conn(c)
                if day < highest:
                    resp = (409, err("stale_time", "stale time"))
                    self.store_idempotency(c, caller, key, path, body, resp[0], resp[1]); c.execute("COMMIT"); return resp
                if not isinstance(since, int) or isinstance(since,bool) or since < 0 or since > day:
                    resp = (422, err("validation_failed", "invalid since"))
                    self.store_idempotency(c, caller, key, path, body, resp[0], resp[1]); c.execute("COMMIT"); return resp
                if since < row["published_day"]:
                    resp = (409, err("before_publication", "before publication"))
                    self.store_idempotency(c, caller, key, path, body, resp[0], resp[1]); c.execute("COMMIT"); return resp
                if row["exploited_day"] is not None:
                    resp = (409, err("already_exploited", "already exploited"))
                    self.store_idempotency(c, caller, key, path, body, resp[0], resp[1]); c.execute("COMMIT"); return resp
                seq = self._log_request(c, day)
                c.execute("UPDATE advisories SET exploited_day=? WHERE advisory_id=?", (since, advisory_id))
                c.execute("INSERT INTO advisory_events(advisory_id,kind,day,seq,ranges_json,severity,since_day) VALUES(?,?,?,?,NULL,NULL,?)",
                          (advisory_id, "exploited", day, seq, since))
                row2 = c.execute("SELECT * FROM advisories WHERE advisory_id=?", (advisory_id,)).fetchone()
                resp = (200, {"advisory": self._advisory_view(row2)})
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
                return 200, {"advisory": self._advisory_view(row)}
            finally:
                c.close()

    def create_acceptance(self, caller, key, path, body):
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
                highest = self.get_highest_day_conn(c)
                if day < highest:
                    resp = (409, err("stale_time", "stale time"))
                    self.store_idempotency(c, caller_key, key, path, body, resp[0], resp[1]); c.execute("COMMIT"); return resp
                dep = c.execute("SELECT * FROM deployments WHERE deployment_id=?", (body["deployment_id"],)).fetchone()
                if not dep:
                    resp = (404, err("not_found", "not found"))
                    self.store_idempotency(c, caller_key, key, path, body, resp[0], resp[1]); c.execute("COMMIT"); return resp
                # auth/team ownership checked by route, but enforce here too
                caller_kind = caller.get("kind") if isinstance(caller, dict) else None
                caller_team = caller.get("team_id") if isinstance(caller, dict) else None
                if caller_kind == "team" and dep["team_id"] != caller_team:
                    resp = (404, err("not_found", "not found"))
                    self.store_idempotency(c, caller_key, key, path, body, resp[0], resp[1]); c.execute("COMMIT"); return resp
                adv = c.execute("SELECT * FROM advisories WHERE advisory_id=?", (body["advisory_id"],)).fetchone()
                # unknown advisory or no open exposure => 409 not_exposed
                if not adv:
                    resp = (409, err("not_exposed", "not exposed"))
                    self.store_idempotency(c, caller_key, key, path, body, resp[0], resp[1]); c.execute("COMMIT"); return resp
                # check open exposure now (current knowledge, not historical known filter)
                view = self._exposure_view(c, self.get_highest_day_conn(c) if False else day, cutoff_seq=None, deployment_id=body["deployment_id"], ecosystem=None, caller={"kind":"ops"}, after=None, limit=10**9)
                exposed = False
                if isinstance(view, dict):
                    for ex in view["exposures"]:
                        if ex["deployment_id"] == body["deployment_id"] and ex["advisory_id"] == body["advisory_id"]:
                            exposed = True
                            break
                if not exposed:
                    resp = (409, err("not_exposed", "not exposed"))
                    self.store_idempotency(c, caller_key, key, path, body, resp[0], resp[1]); c.execute("COMMIT"); return resp
                seq = self._log_request(c, day)
                c.execute("INSERT INTO acceptances(deployment_id,advisory_id,from_day,until_day,day,seq) VALUES(?,?,?,?,?,?)",
                          (body["deployment_id"], body["advisory_id"], day, body["until"], day, seq))
                resp = (201, {"acceptance": {"deployment_id": body["deployment_id"], "advisory_id": body["advisory_id"], "from": day, "until": body["until"]}})
                self.store_idempotency(c, caller_key, key, path, body, resp[0], resp[1])
                self._bump_day_on_success(c, day, 201)
                c.execute("COMMIT")
                return resp
            except Exception:
                c.execute("ROLLBACK"); raise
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
                self._log_request(c, day)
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
                self._log_request(c, day)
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
            view = self._exposure_view(cconn, day, cutoff_seq=None, deployment_id=None, ecosystem=None, caller={"kind":"ops"}, after=None, limit=10**9)
            rows = []
            if isinstance(view, dict):
                for ex in view["exposures"]:
                    if ex.get("accepted_until") is not None:
                        continue
                    a = cconn.execute("SELECT * FROM advisories WHERE advisory_id=?", (ex["advisory_id"],)).fetchone()
                    e = cconn.execute("SELECT * FROM exposures WHERE deployment_id=? AND advisory_id=? AND opened_day=? ORDER BY opened_day DESC LIMIT 1", (ex["deployment_id"], ex["advisory_id"], ex["opened_day"])).fetchone()
                    if not a or not e: 
                        continue
                    rr = dict(e)
                    rr["severity"]=a["severity"]; rr["likelihood"]=a["likelihood"]; rr["exploited_day"]=a["exploited_day"]; rr["ranges_json"]=a["ranges_json"]; rr["published_day"]=a["published_day"]
                    rows.append(rr)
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

    def get_summary(self, caller, as_of: Optional[int] = None, known: Optional[int] = None):
        with self.lock:
            c = self._conn()
            try:
                v = self._validate_as_of_known(c, as_of, known)
                if v is not None:
                    return v
                highest = self.get_highest_day_conn(c)
                eval_day = highest if as_of is None else as_of
                cutoff_seq = self._known_cutoff_seq(c, known) if known is not None else None
                view = self._exposure_view(c, eval_day, cutoff_seq=cutoff_seq, deployment_id=None, ecosystem=None, caller=caller, after=None, limit=10**9)
                if isinstance(view, tuple):
                    return view
                open_exposures = 0
                overdue = 0
                exploited_open = 0
                risk = 0
                for r in view["exposures"]:
                    open_exposures += 1
                    if r["overdue"]:
                        overdue += 1
                    if r["exploited"]:
                        exploited_open += 1
                    if r.get("accepted_until") is not None:
                        continue
                    dep = self._effective_deployment(c, r["deployment_id"], eval_day)
                    crit = dep["criticality"] if dep else 0
                    adv_state = self._advisory_state_at(c, r["advisory_id"], eval_day, cutoff_seq=cutoff_seq)
                    sev = adv_state["severity"] if adv_state else 0
                    adv_row = c.execute("SELECT likelihood FROM advisories WHERE advisory_id=?", (r["advisory_id"],)).fetchone()
                    lik = adv_row["likelihood"] if adv_row else 0
                    weight = 2 if r["exploited"] else 1
                    risk += sev * lik * crit * weight
                return 200, {"day": eval_day, "open_exposures": open_exposures, "overdue": overdue, "exploited_open": exploited_open, "risk": risk}
            finally:
                c.close()

