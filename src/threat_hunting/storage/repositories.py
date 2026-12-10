"""Dépôts SQLite. Seul module (avec database.py et migrations.py) qui contient du SQL."""

from __future__ import annotations

import hashlib
import ipaddress
import re
import sqlite3
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, Mapping

import orjson

from .database import Database

SEVERITY_ORDER = {"none": 0, "info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
ALERT_STATUSES = {"open", "acknowledged", "resolved", "false_positive"}
SOURCE_STATUSES = {"unknown", "healthy", "degraded", "error", "disabled"}
RUN_STATUSES = {"success", "partial", "failed"}
SECRET_KEY_RE = re.compile(r"(password|passwd|secret|token|api[_-]?key|credential)", re.I)
INSERT_CHUNK = 500


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def to_iso(value: datetime | str | None) -> str | None:
    """datetime -> ISO UTC (naïf = UTC). Les chaînes sont supposées déjà normalisées en UTC par le parseur."""
    if value is None or isinstance(value, str):
        return value
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat()


def dumps(obj: Any) -> str:
    return orjson.dumps(obj, default=str).decode()


def loads(text: str | None, default: Any = None) -> Any:
    if not text:
        return default
    try:
        return orjson.loads(text)
    except orjson.JSONDecodeError:
        return default


def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _page(limit: int, offset: int, max_limit: int = 500) -> tuple[int, int]:
    return max(1, min(int(limit), max_limit)), max(0, int(offset))


def redact_secrets(obj: Any) -> Any:
    """Copie récursive où toute valeur dont la clé ressemble à un secret est remplacée (journal d'audit)."""
    if isinstance(obj, Mapping):
        return {k: ("***" if SECRET_KEY_RE.search(str(k)) and not str(k).lower().endswith("_env") else redact_secrets(v))
                for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [redact_secrets(v) for v in obj]
    return obj


# Sources
def reject_inline_secrets(config: Mapping[str, Any]) -> None:
    """Les secrets passent par l'environnement : la config contient `password_env: "NOM_VARIABLE"`, jamais la valeur."""
    for key, value in config.items():
        if isinstance(value, Mapping):
            reject_inline_secrets(value)
        elif SECRET_KEY_RE.search(key) and not key.lower().endswith("_env") and value not in (None, ""):
            raise ValueError(f"Secret en clair interdit dans la configuration ({key}) : utiliser '{key}_env' "
                             "avec le nom d'une variable d'environnement.")


class SqliteSourceRepo:
    def __init__(self, db: Database):
        self.db = db

    @staticmethod
    def _row(r: sqlite3.Row) -> dict:
        return {"id": r["id"], "name": r["name"], "type": r["type"], "config": loads(r["config_json"], {}),
                "enabled": bool(r["enabled"]), "status": r["status"], "last_error": r["last_error"],
                "last_success_at": r["last_success_at"], "checkpoint": loads(r["checkpoint_json"], {}),
                "created_at": r["created_at"], "updated_at": r["updated_at"]}

    def create(self, name: str, type: str, config: Mapping[str, Any] | None = None, enabled: bool = True) -> dict:
        name, type = name.strip(), type.strip()
        if not name or not type:
            raise ValueError("name et type sont obligatoires.")
        config = dict(config or {})
        reject_inline_secrets(config)
        if type == "syslog":
            config = normalize_syslog_config(config)

        sid, ts = uuid.uuid4().hex[:12], now_iso()
        with self.db.transaction() as c:
            if type == "syslog" and enabled:
                self._validate_syslog_endpoint(c, name, config, exclude_id=None)
            try:
                c.execute("INSERT INTO sources(id,name,type,config_json,enabled,status,created_at,updated_at) "
                          "VALUES (?,?,?,?,?,?,?,?)",
                          (sid, name, type, dumps(config), int(enabled), "unknown" if enabled else "disabled", ts, ts))
            except sqlite3.IntegrityError:
                raise ValueError(f"Une source nommée '{name}' existe déjà.") from None
        return self.get(sid)  # type: ignore[return-value]

    def get(self, source_id: str) -> dict | None:
        r = self.db.read().execute("SELECT * FROM sources WHERE id=?", (source_id,)).fetchone()
        return self._row(r) if r else None

    def list(self, enabled_only: bool = False) -> list[dict]:
        sql = "SELECT * FROM sources" + (" WHERE enabled=1" if enabled_only else "") + " ORDER BY name"
        return [self._row(r) for r in self.db.read().execute(sql)]

    def _validate_syslog_endpoint(self, c: sqlite3.Connection, name: str, config: Mapping[str, Any], exclude_id: str | None) -> None:
        endpoint = normalize_syslog_config(config)
        for row in c.execute("SELECT id,name,type,config_json,enabled FROM sources"):
            if not bool(row["enabled"]) or row["type"] != "syslog" or row["id"] == exclude_id:
                continue
            existing_config = normalize_syslog_config(loads(row["config_json"], {}))
            if syslog_endpoints_conflict(endpoint, existing_config):
                raise ValueError(
                    f"Endpoint Syslog {endpoint['protocol'].upper()} "
                    f"{endpoint['host']}:{endpoint['port']} déjà utilisé par la source '{row['name']}'."
                )

    def update(self, source_id: str, **fields: Any) -> dict | None:
        allowed = {"name", "config", "enabled"}
        unknown = set(fields) - allowed
        if unknown:
            raise ValueError(f"Champs non modifiables : {', '.join(sorted(unknown))}")

        with self.db.transaction() as c:
            row = c.execute("SELECT * FROM sources WHERE id=?", (source_id,)).fetchone()
            if row is None:
                return None

            current = self._row(row)
            name = str(fields.get("name", current["name"])).strip()
            if not name:
                raise ValueError("Le nom de la source est obligatoire.")

            config = dict(fields["config"]) if "config" in fields else dict(current["config"])
            enabled = bool(fields["enabled"]) if "enabled" in fields else bool(current["enabled"])

            reject_inline_secrets(config)
            if current["type"] == "syslog":
                config = normalize_syslog_config(config)
                if enabled:
                    self._validate_syslog_endpoint(c, name, config, exclude_id=source_id)

            sets = []
            params = []
            if "name" in fields:
                sets.append("name=?")
                params.append(name)
            if "config" in fields:
                sets.append("config_json=?")
                params.append(dumps(config))
            if "enabled" in fields:
                sets.append("enabled=?")
                params.append(int(enabled))
                sets.append("status=CASE WHEN ?=0 THEN 'disabled' WHEN status='disabled' THEN 'unknown' ELSE status END")
                params.append(int(enabled))
            if not sets:
                return current

            sets.append("updated_at=?")
            params.append(now_iso())
            try:
                cur = c.execute(f"UPDATE sources SET {', '.join(sets)} WHERE id=?", (*params, source_id))
            except sqlite3.IntegrityError:
                raise ValueError("Nom de source déjà utilisé.") from None
            if cur.rowcount == 0:
                return None
        return self.get(source_id)

    def delete(self, source_id: str) -> bool:
        with self.db.transaction() as c:
            return c.execute("DELETE FROM sources WHERE id=?", (source_id,)).rowcount > 0

    def get_checkpoint(self, source_id: str) -> dict:
        r = self.db.read().execute("SELECT checkpoint_json FROM sources WHERE id=?", (source_id,)).fetchone()
        return loads(r["checkpoint_json"], {}) if r else {}

    def update_checkpoint(self, source_id: str, checkpoint: Mapping[str, Any]) -> None:
        with self.db.transaction() as c:
            c.execute("UPDATE sources SET checkpoint_json=?, updated_at=? WHERE id=?",
                      (dumps(dict(checkpoint)), now_iso(), source_id))

    def set_health(self, source_id: str, status: str, error: str | None = None, success: bool = False) -> None:
        if status not in SOURCE_STATUSES:
            raise ValueError(f"Statut de source invalide : {status}")
        ts = now_iso()
        with self.db.transaction() as c:
            c.execute("UPDATE sources SET status=?, last_error=?, updated_at=?, "
                      "last_success_at=CASE WHEN ? THEN ? ELSE last_success_at END WHERE id=?",
                      (status, (error or None) and error[:500], ts, int(success), ts, source_id))


# Fichiers importés et PCAP (métadonnées uniquement)
class SqliteFileRepo:
    """Métadonnées des fichiers importés et des PCAP. Les binaires restent sur disque."""

    def __init__(self, db: Database):
        self.db = db

    def add_import(self, filename: str, stored_path: str | None, size_bytes: int, sha256: str | None = None,
                   detected_format: str | None = None, import_id: str | None = None) -> dict:
        iid = import_id or uuid.uuid4().hex[:12]
        with self.db.transaction() as c:
            c.execute("INSERT INTO imports(id,filename,stored_path,size_bytes,sha256,detected_format,created_at) "
                      "VALUES (?,?,?,?,?,?,?)", (iid, filename[:255], stored_path, size_bytes, sha256, detected_format, now_iso()))
        return self.get_import(iid)  # type: ignore[return-value]

    def finish_import(self, import_id: str, status: str, events_total: int = 0, events_new: int = 0,
                      detected_format: str | None = None, error: str | None = None) -> None:
        if status not in {"parsed", "failed", "unsupported"}:
            raise ValueError("Statut d'import invalide.")
        with self.db.transaction() as c:
            c.execute("UPDATE imports SET status=?, events_total=?, events_new=?, "
                      "detected_format=COALESCE(?, detected_format), error=? WHERE id=?",
                      (status, events_total, events_new, detected_format, (error or None) and error[:500], import_id))

    def get_import(self, import_id: str) -> dict | None:
        r = self.db.read().execute("SELECT * FROM imports WHERE id=?", (import_id,)).fetchone()
        return dict(r) if r else None

    def list_imports(self, limit: int = 50, offset: int = 0) -> tuple[list[dict], int]:
        limit, offset = _page(limit, offset)
        c = self.db.read()
        total = c.execute("SELECT COUNT(*) FROM imports").fetchone()[0]
        rows = c.execute("SELECT * FROM imports ORDER BY created_at DESC LIMIT ? OFFSET ?", (limit, offset)).fetchall()
        return [dict(r) for r in rows], total

    def add_pcap(self, filename: str, stored_path: str, size_bytes: int, sha256: str | None = None,
                 fmt: str | None = None, capture_source: str | None = None, zeek_job_id: str | None = None,
                 source_id: str | None = None, pcap_id: str | None = None) -> dict:
        pid = pcap_id or uuid.uuid4().hex[:12]
        with self.db.transaction() as c:
            c.execute("INSERT INTO pcap_files(id,filename,stored_path,size_bytes,sha256,format,capture_source,"
                      "zeek_job_id,source_id,created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                      (pid, filename[:255], stored_path, size_bytes, sha256, fmt, capture_source, zeek_job_id, source_id, now_iso()))
        return self.get_pcap(pid)  # type: ignore[return-value]

    def get_pcap(self, pcap_id: str) -> dict | None:
        r = self.db.read().execute("SELECT * FROM pcap_files WHERE id=?", (pcap_id,)).fetchone()
        return dict(r) if r else None

    def find_pcap_by_sha256(self, sha256: str) -> dict | None:
        r = self.db.read().execute("SELECT * FROM pcap_files WHERE sha256=? ORDER BY created_at LIMIT 1", (sha256,)).fetchone()
        return dict(r) if r else None


# Événements
@dataclass
class InsertResult:
    inserted: int = 0
    duplicates: int = 0


@dataclass
class EventFilters:
    start: datetime | str | None = None
    end: datetime | str | None = None          # borne exclusive
    source_id: str | None = None
    source_type: str | None = None
    event_type: str | None = None
    severity: str | None = None
    ip: str | None = None                      # source OU destination
    source_ip: str | None = None
    destination_ip: str | None = None
    hostname: str | None = None
    username: str | None = None
    import_id: str | None = None
    text: str | None = None                    # recherche dans la description


def fallback_fingerprint(event: Mapping[str, Any], source_id: str | None) -> str:
    """Empreinte de secours si l'appelant n'en fournit pas : source + type + contenu brut canonique."""
    raw = event.get("raw_event")
    basis = {"s": source_id or "", "t": event.get("source_type"), "r": raw if raw is not None else dict(event)}
    return hashlib.sha256(orjson.dumps(basis, option=orjson.OPT_SORT_KEYS, default=str)).hexdigest()


def _opt_int(value: Any) -> int | None:
    try:
        return None if value is None or isinstance(value, bool) else int(value)
    except (TypeError, ValueError):
        return None


class SqliteEventRepo:
    FILTER_COLUMNS = ("source_id", "source_type", "event_type", "severity", "source_ip",
                      "destination_ip", "hostname", "username", "import_id")
    GROUPABLE = {"severity", "source_type", "event_type", "source_id", "protocol", "hostname"}

    def __init__(self, db: Database):
        self.db = db

    def insert_many(self, events: Iterable[Mapping[str, Any]], source_id: str | None = None,
                    import_id: str | None = None) -> InsertResult:
        """Insère par lots dans une seule transaction ; les doublons (même fingerprint) sont ignorés."""
        result, batch = InsertResult(), []
        ingested = now_iso()

        def flush(conn: sqlite3.Connection) -> None:
            if not batch:
                return
            before = conn.total_changes
            conn.executemany(
                "INSERT OR IGNORE INTO events(id,fingerprint,source_id,import_id,source_type,event_type,timestamp,"
                "ingested_at,severity,source_ip,destination_ip,source_port,destination_port,protocol,hostname,"
                "username,description,raw_event,normalized_fields) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                batch)
            added = conn.total_changes - before
            result.inserted += added
            result.duplicates += len(batch) - added
            batch.clear()

        with self.db.transaction() as conn:
            for ev in events:
                sid = ev.get("source_id") or source_id
                raw = ev.get("raw_event")
                batch.append((
                    str(ev.get("event_id") or uuid.uuid4().hex),
                    str(ev.get("fingerprint") or fallback_fingerprint(ev, sid)),
                    sid, ev.get("import_id") or import_id,
                    str(ev.get("source_type") or "unknown"), str(ev.get("event_type") or "unknown"),
                    to_iso(ev.get("timestamp")), ingested, str(ev.get("severity") or "unknown"),
                    ev.get("source_ip"), ev.get("destination_ip"),
                    _opt_int(ev.get("source_port")), _opt_int(ev.get("destination_port")),
                    ev.get("protocol"), ev.get("hostname"), ev.get("username"), ev.get("description"),
                    raw if isinstance(raw, str) else dumps(raw if raw is not None else {}),
                    dumps(ev.get("normalized_fields") or {}),
                ))
                if len(batch) >= INSERT_CHUNK:
                    flush(conn)
            flush(conn)
        return result

    @staticmethod
    def _row(r: sqlite3.Row) -> dict:
        d = dict(r)
        d["normalized_fields"] = loads(d.pop("normalized_fields"), {})
        d["raw_event"] = loads(d["raw_event"], d["raw_event"])   # JSON si possible, sinon texte brut conservé
        return d

    def get(self, event_id: str) -> dict | None:
        r = self.db.read().execute("SELECT * FROM events WHERE id=?", (event_id,)).fetchone()
        return self._row(r) if r else None

    def _where(self, f: EventFilters) -> tuple[str, list[Any]]:
        conds, params = [], []
        if f.start is not None:
            conds.append("timestamp >= ?"); params.append(to_iso(f.start))
        if f.end is not None:
            conds.append("timestamp < ?"); params.append(to_iso(f.end))
        for col in self.FILTER_COLUMNS:
            val = getattr(f, col)
            if val:
                conds.append(f"{col} = ?"); params.append(val)
        if f.ip:
            conds.append("(source_ip = ? OR destination_ip = ?)"); params += [f.ip, f.ip]
        if f.text:
            conds.append("description LIKE ? ESCAPE '\\'"); params.append(f"%{_escape_like(f.text)}%")
        return (" WHERE " + " AND ".join(conds)) if conds else "", params

    def query(self, filters: EventFilters | None = None, limit: int = 100, offset: int = 0,
              newest_first: bool = True) -> tuple[list[dict], int]:
        f = filters or EventFilters()
        limit, offset = _page(limit, offset, 1000)
        where, params = self._where(f)
        c = self.db.read()
        total = c.execute(f"SELECT COUNT(*) FROM events{where}", params).fetchone()[0]
        order = "DESC" if newest_first else "ASC"
        rows = c.execute(f"SELECT * FROM events{where} ORDER BY timestamp IS NULL, timestamp {order}, ingested_at {order} "
                         "LIMIT ? OFFSET ?", (*params, limit, offset)).fetchall()
        return [self._row(r) for r in rows], total

    def count(self, filters: EventFilters | None = None) -> int:
        where, params = self._where(filters or EventFilters())
        return self.db.read().execute(f"SELECT COUNT(*) FROM events{where}", params).fetchone()[0]

    def count_by(self, column: str, filters: EventFilters | None = None) -> dict[str, int]:
        if column not in self.GROUPABLE:
            raise ValueError(f"Regroupement non autorisé : {column}")
        where, params = self._where(filters or EventFilters())
        rows = self.db.read().execute(f"SELECT COALESCE({column}, 'unknown') AS k, COUNT(*) AS n FROM events{where} "
                                      "GROUP BY k ORDER BY n DESC", params)
        return {r["k"]: r["n"] for r in rows}

    def delete_older_than(self, days: int) -> int:
        """Supprime les événements ingérés il y a plus de `days` jours."""
        if days < 1:
            raise ValueError("days doit être >= 1.")
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
        with self.db.transaction() as c:
            return c.execute("DELETE FROM events WHERE ingested_at < ?", (cutoff,)).rowcount


# Historique de collecte
class SqliteRunRepo:
    def __init__(self, db: Database):
        self.db = db

    def start(self, source_id: str, checkpoint_before: Mapping[str, Any] | None = None) -> int:
        with self.db.transaction() as c:
            return c.execute("INSERT INTO collection_runs(source_id,started_at,status,checkpoint_before) "
                             "VALUES (?,?,'running',?)",
                             (source_id, now_iso(), dumps(dict(checkpoint_before or {})))).lastrowid

    def finish(self, run_id: int, status: str, fetched: int = 0, new: int = 0, duplicates: int = 0,
               error: str | None = None, checkpoint_after: Mapping[str, Any] | None = None) -> None:
        if status not in RUN_STATUSES:
            raise ValueError(f"Statut de collecte invalide : {status}")
        with self.db.transaction() as c:
            c.execute("UPDATE collection_runs SET finished_at=?, status=?, events_fetched=?, events_new=?, "
                      "events_duplicate=?, error=?, checkpoint_after=? WHERE id=? AND status='running'",
                      (now_iso(), status, fetched, new, duplicates, (error or None) and error[:500],
                       dumps(dict(checkpoint_after)) if checkpoint_after is not None else None, run_id))

    def fail_stale(self, older_than_seconds: int = 900) -> int:
        """Marque en échec les collectes restées 'running' (crash du processus). Retourne le nombre corrigé."""
        cutoff = datetime.fromtimestamp(datetime.now(timezone.utc).timestamp() - older_than_seconds, timezone.utc).isoformat()
        with self.db.transaction() as c:
            return c.execute("UPDATE collection_runs SET status='failed', finished_at=?, error='interrompue (processus arrêté)' "
                             "WHERE status='running' AND started_at < ?", (now_iso(), cutoff)).rowcount

    def has_running(self, source_id: str) -> bool:
        return self.db.read().execute("SELECT 1 FROM collection_runs WHERE source_id=? AND status='running' LIMIT 1",
                                      (source_id,)).fetchone() is not None

    def list(self, source_id: str | None = None, status: str | None = None, limit: int = 50,
             offset: int = 0) -> tuple[list[dict], int]:
        limit, offset = _page(limit, offset)
        conds, params = [], []
        if source_id:
            conds.append("source_id=?"); params.append(source_id)
        if status:
            conds.append("status=?"); params.append(status)
        where = (" WHERE " + " AND ".join(conds)) if conds else ""
        c = self.db.read()
        total = c.execute(f"SELECT COUNT(*) FROM collection_runs{where}", params).fetchone()[0]
        rows = c.execute(f"SELECT * FROM collection_runs{where} ORDER BY started_at DESC, id DESC LIMIT ? OFFSET ?",
                         (*params, limit, offset)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["checkpoint_before"] = loads(d["checkpoint_before"], {})
            d["checkpoint_after"] = loads(d["checkpoint_after"], None)
            out.append(d)
        return out, total

    def delete_older_than(self, days: int) -> int:
        """Supprime l'historique de collecte terminé depuis plus de `days` jours."""
        if days < 1:
            raise ValueError("days doit être >= 1.")
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
        with self.db.transaction() as c:
            return c.execute(
                "DELETE FROM collection_runs WHERE status != 'running' AND started_at < ?",
                (cutoff,),
            ).rowcount


# Investigations (API identique à l'ancien InvestigationStore JSON)
class DuplicateInvestigation(Exception):
    """Une investigation active existe déjà pour la même activité (dedup_key)."""

    def __init__(self, existing_id: str):
        super().__init__(f"Investigation déjà active : {existing_id}")
        self.existing_id = existing_id


def _alert_title(a: Mapping[str, Any]) -> str:
    return str(a.get("title") or a.get("rule") or a.get("behavior") or "alerte")[:200]


class SqliteInvestigationRepo:
    def __init__(self, db: Database):
        self.db = db

    @staticmethod
    def _row(r: sqlite3.Row) -> dict:
        return {"id": r["id"], "mode": r["mode"], "status": r["status"], "source": loads(r["source_json"], {}),
                "created_at": r["created_at"], "updated_at": r["updated_at"], "current_step": r["current_step"],
                "steps": loads(r["steps_json"], []), "alert_count": r["alert_count"],
                "highest_severity": r["highest_severity"], "behaviors": loads(r["behaviors_json"], []),
                "confidence": r["confidence"], "error": r["error"]}

    def create(self, mode: str, source: dict, steps: list[str], inv_id: str | None = None,
               dedup_key: str | None = None, time_range: tuple[Any, Any] | None = None) -> dict:
        inv_id, ts = inv_id or uuid.uuid4().hex[:12], now_iso()
        step_objs = [{"name": s, "status": "pending", "started_at": None, "finished_at": None} for s in steps]
        start, end = (to_iso(time_range[0]), to_iso(time_range[1])) if time_range else (None, None)
        with self.db.transaction() as c:
            try:
                c.execute("INSERT INTO investigations(id,mode,status,source_json,created_at,updated_at,steps_json,"
                          "dedup_key,time_range_start,time_range_end) VALUES (?,?,?,?,?,?,?,?,?,?)",
                          (inv_id, mode, "queued", dumps(source), ts, ts, dumps(step_objs), dedup_key, start, end))
            except sqlite3.IntegrityError:
                row = c.execute("SELECT id FROM investigations WHERE dedup_key=? AND status IN ('queued','running')",
                                (dedup_key,)).fetchone() if dedup_key else None
                if row:
                    raise DuplicateInvestigation(row["id"]) from None
                raise ValueError(f"Identifiant d'investigation déjà utilisé : {inv_id}") from None
        return self.get(inv_id)  # type: ignore[return-value]

    def get(self, inv_id: str, with_report: bool = False) -> dict | None:
        c = self.db.read()
        r = c.execute("SELECT * FROM investigations WHERE id=?", (inv_id,)).fetchone()
        if r is None:
            return None
        rec = self._row(r)
        if with_report:
            rr = c.execute("SELECT report_json FROM investigation_reports WHERE investigation_id=?", (inv_id,)).fetchone()
            rec["report"] = loads(rr["report_json"]) if rr else None
        return rec

    def _update(self, inv_id: str, mutate) -> None:
        with self.db.transaction() as c:
            r = c.execute("SELECT * FROM investigations WHERE id=?", (inv_id,)).fetchone()
            if r is None:
                return
            rec = self._row(r)
            mutate(rec)
            c.execute("UPDATE investigations SET status=?, current_step=?, steps_json=?, alert_count=?, "
                      "highest_severity=?, behaviors_json=?, confidence=?, error=?, updated_at=? WHERE id=?",
                      (rec["status"], rec["current_step"], dumps(rec["steps"]), rec["alert_count"],
                       rec["highest_severity"], dumps(rec["behaviors"]), rec["confidence"], rec["error"],
                       now_iso(), inv_id))

    def set_status(self, inv_id: str, status: str) -> None:
        self._update(inv_id, lambda r: r.update(status=status))

    def set_step(self, inv_id: str, name: str, status: str) -> None:
        def fn(rec: dict) -> None:
            for s in rec["steps"]:
                if s["name"] == name:
                    s["status"] = status
                    if status == "running":
                        s["started_at"], rec["current_step"] = now_iso(), name
                    elif status in ("done", "failed"):
                        s["finished_at"] = now_iso()
        self._update(inv_id, fn)

    def complete(self, inv_id: str, report: dict) -> None:
        """Dans UNE transaction : rapport, métadonnées et alertes sont écrits ensemble ou pas du tout."""
        alerts = [a for a in report.get("alerts", []) if isinstance(a, Mapping)]
        with self.db.transaction() as c:
            if c.execute("SELECT 1 FROM investigations WHERE id=?", (inv_id,)).fetchone() is None:
                return
            c.execute("INSERT OR REPLACE INTO investigation_reports(investigation_id, report_json) VALUES (?,?)",
                      (inv_id, dumps(report)))
            previous = c.execute("SELECT id, rule, description, status, is_read, read_at FROM alerts "
                                 "WHERE investigation_id=?", (inv_id,)).fetchall()
            c.execute("DELETE FROM alerts WHERE investigation_id=?", (inv_id,))
            ts = now_iso()
            recs = report.get("recommendations") if isinstance(report.get("recommendations"), list) else []
            c.executemany(
                "INSERT INTO alerts(id,investigation_id,severity,title,description,behavior,rule,status,"
                "recommended_json,alert_json,created_at,updated_at) VALUES (?,?,?,?,?,?,?,'open',?,?,?,?)",
                [(f"{inv_id}-{i:04d}", inv_id, str(a.get("severity", "low")), _alert_title(a),
                  str(a.get("description") or ""), a.get("behavior"), a.get("rule"),
                  dumps(a.get("recommended_steps") or recs), dumps(a), ts, ts) for i, a in enumerate(alerts)])

            c.executemany(
                "UPDATE alerts SET status=?, is_read=?, read_at=? WHERE id=? AND rule IS ? AND description=?",
                [(p["status"], p["is_read"], p["read_at"], p["id"], p["rule"], p["description"]) for p in previous])

        def fn(rec: dict) -> None:
            rec.update(status="completed", current_step=None, alert_count=len(report.get("alerts", [])),
                       highest_severity=report.get("highest_severity", "none"),
                       behaviors=[b["behavior"] for b in report.get("suspicious_behaviors", []) if "behavior" in b],
                       confidence=report.get("confidence"))
            for s in rec["steps"]:
                if s["status"] in ("pending", "running"):
                    s["status"] = "done"
        self._update(inv_id, fn)

    def fail(self, inv_id: str, error: str) -> None:
        def fn(rec: dict) -> None:
            rec.update(status="failed", error=error[:500], current_step=None)
            for s in rec["steps"]:
                if s["status"] == "running":
                    s["status"] = "failed"
        self._update(inv_id, fn)

    def list(self) -> list[dict]:
        """Toutes les investigations, plus récentes d'abord (compatibilité avec l'ancien store)."""
        rows = self.db.read().execute("SELECT * FROM investigations ORDER BY created_at DESC, id DESC")
        return [self._row(r) for r in rows]

    def list_page(self, mode: str | None = None, status: str | None = None, severity: str | None = None,
                  limit: int = 50, offset: int = 0) -> tuple[list[dict], int]:
        limit, offset = _page(limit, offset, 200)
        conds, params = [], []
        for col, val in (("mode", mode), ("status", status), ("highest_severity", severity)):
            if val:
                conds.append(f"{col}=?"); params.append(val)
        where = (" WHERE " + " AND ".join(conds)) if conds else ""
        c = self.db.read()
        total = c.execute(f"SELECT COUNT(*) FROM investigations{where}", params).fetchone()[0]
        rows = c.execute(f"SELECT * FROM investigations{where} ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?",
                         (*params, limit, offset)).fetchall()
        return [self._row(r) for r in rows], total

    def delete(self, inv_id: str) -> bool:
        with self.db.transaction() as c:
            return c.execute("DELETE FROM investigations WHERE id=?", (inv_id,)).rowcount > 0   # cascade : rapport, alertes, preuves

    def add_evidence(self, inv_id: str, kind: str, ref: str | None = None, summary: str | None = None,
                     data: Mapping[str, Any] | None = None, event_id: str | None = None,
                     alert_id: str | None = None) -> int:
        with self.db.transaction() as c:
            return c.execute("INSERT INTO investigation_evidence(investigation_id,alert_id,event_id,kind,ref,summary,"
                             "data_json,created_at) VALUES (?,?,?,?,?,?,?,?)",
                             (inv_id, alert_id, event_id, kind, ref, summary, dumps(dict(data or {})), now_iso())).lastrowid

    def list_evidence(self, inv_id: str) -> list[dict]:
        rows = self.db.read().execute("SELECT * FROM investigation_evidence WHERE investigation_id=? ORDER BY id", (inv_id,))
        out = []
        for r in rows:
            d = dict(r)
            d["data"] = loads(d.pop("data_json"), {})
            out.append(d)
        return out


# Alertes
@dataclass
class AlertFilters:
    severity: str | None = None
    status: str | None = None
    behavior: str | None = None
    investigation_id: str | None = None
    source_id: str | None = None
    is_read: bool | None = None


class SqliteAlertRepo:
    def __init__(self, db: Database):
        self.db = db

    @staticmethod
    def _row(r: sqlite3.Row) -> dict:
        d = dict(r)
        d["recommended_steps"] = loads(d.pop("recommended_json"), [])
        d["alert"] = loads(d.pop("alert_json"), {})
        d["is_read"] = bool(d.get("is_read", 0))
        d["unread"] = not d["is_read"]
        return d

    def get(self, alert_id: str) -> dict | None:
        r = self.db.read().execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()
        return self._row(r) if r else None

    def list(self, filters: AlertFilters | None = None, limit: int = 50, offset: int = 0) -> tuple[list[dict], int]:
        f = filters or AlertFilters()
        limit, offset = _page(limit, offset)
        conds, params = [], []
        for col in ("severity", "status", "behavior", "investigation_id", "source_id"):
            val = getattr(f, col)
            if val:
                conds.append(f"{col}=?")
                params.append(val)
        if f.is_read is not None:
            conds.append("is_read=?")
            params.append(1 if f.is_read else 0)
        where = (" WHERE " + " AND ".join(conds)) if conds else ""
        c = self.db.read()
        total = c.execute(f"SELECT COUNT(*) FROM alerts{where}", params).fetchone()[0]
        rows = c.execute(f"SELECT * FROM alerts{where} ORDER BY created_at DESC, id LIMIT ? OFFSET ?",
                         (*params, limit, offset)).fetchall()
        return [self._row(r) for r in rows], total

    def count_unread(self) -> int:
        row = self.db.read().execute("SELECT COUNT(*) AS n FROM alerts WHERE is_read=0").fetchone()
        return int(row["n"] if row else 0)

    def mark_read(self, alert_id: str, read: bool = True) -> dict | None:
        ts = now_iso()
        with self.db.transaction() as c:
            if c.execute("UPDATE alerts SET is_read=?, read_at=CASE WHEN ? THEN COALESCE(read_at, ?) END, "
                         "updated_at=? WHERE id=?", (int(read), int(read), ts, ts, alert_id)).rowcount == 0:
                return None
        return self.get(alert_id)

    def mark_all_read(self) -> int:
        """Mark every alert-backed notification as read atomically."""
        ts = now_iso()
        with self.db.transaction() as c:
            return c.execute(
                "UPDATE alerts SET is_read=1, read_at=COALESCE(read_at, ?), updated_at=? WHERE is_read=0",
                (ts, ts),
            ).rowcount

    def severity_distribution(self) -> dict[str, int]:
        rows = self.db.read().execute("SELECT severity, COUNT(*) AS n FROM alerts GROUP BY severity")
        return {r["severity"]: r["n"] for r in rows}

    def set_status(self, alert_id: str, status: str) -> dict | None:
        if status not in ALERT_STATUSES:
            raise ValueError(f"Statut d'alerte invalide : {status}")
        with self.db.transaction() as c:
            if c.execute("UPDATE alerts SET status=?, updated_at=? WHERE id=?",
                         (status, now_iso(), alert_id)).rowcount == 0:
                return None
        return self.get(alert_id)


# Audit
class SqliteAuditRepo:
    def __init__(self, db: Database):
        self.db = db

    def record(self, actor: str, action: str, target_type: str | None = None, target_id: str | None = None,
               details: Mapping[str, Any] | None = None, client_ip: str | None = None) -> int:
        details = redact_secrets(dict(details or {}))
        with self.db.transaction() as c:
            return c.execute("INSERT INTO audit_logs(ts,actor,action,target_type,target_id,details_json,client_ip) "
                             "VALUES (?,?,?,?,?,?,?)",
                             (now_iso(), actor, action, target_type, target_id, dumps(details), client_ip)).lastrowid

    def list(self, actor: str | None = None, action: str | None = None, limit: int = 100,
             offset: int = 0) -> tuple[list[dict], int]:
        limit, offset = _page(limit, offset)
        conds, params = [], []
        for col, val in (("actor", actor), ("action", action)):
            if val:
                conds.append(f"{col}=?"); params.append(val)
        where = (" WHERE " + " AND ".join(conds)) if conds else ""
        c = self.db.read()
        total = c.execute(f"SELECT COUNT(*) FROM audit_logs{where}", params).fetchone()[0]
        rows = c.execute(f"SELECT * FROM audit_logs{where} ORDER BY id DESC LIMIT ? OFFSET ?", (*params, limit, offset)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["details"] = loads(d.pop("details_json"), {})
            out.append(d)
        return out, total

    def delete_older_than(self, days: int) -> int:
        """Supprime l'historique de collecte terminé depuis plus de `days` jours."""
        if days < 1:
            raise ValueError("days doit être >= 1.")
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
        with self.db.transaction() as c:
            return c.execute(
                "DELETE FROM collection_runs WHERE status != 'running' AND started_at < ?",
                (cutoff,),
            ).rowcount


SYSLOG_WILDcards = {"0.0.0.0", "::", ""}


def normalize_syslog_config(config: Mapping[str, Any] | None) -> dict:
    """Normalise une configuration Syslog sans modifier ses autres clés."""
    normalized = dict(config or {})
    protocol = str(normalized.get("protocol", "udp")).lower().strip()
    if protocol not in {"udp", "tcp"}:
        raise ValueError("Le protocole Syslog doit être udp ou tcp.")

    host = str(normalized.get("host") or "127.0.0.1").strip().lower()
    if not host:
        host = "127.0.0.1"

    port_value = normalized.get("port", 5514)
    if isinstance(port_value, bool):
        raise ValueError("Port Syslog invalide.")
    try:
        port = int(port_value)
    except (TypeError, ValueError):
        raise ValueError("Port Syslog invalide.") from None
    if not 1 <= port <= 65535:
        raise ValueError("Port Syslog invalide.")

    normalized.update(protocol=protocol, host=host, port=port)
    return normalized


def _normalized_ip(host: str):
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def syslog_hosts_conflict(first: str, second: str) -> bool:
    """Détecte un chevauchement réel, notamment entre wildcard et adresse spécifique."""
    first = str(first or "127.0.0.1").strip().lower() or "127.0.0.1"
    second = str(second or "127.0.0.1").strip().lower() or "127.0.0.1"

    if first == second:
        return True

    first_ip = _normalized_ip(first)
    second_ip = _normalized_ip(second)
    if first_ip is not None and first_ip.is_unspecified:
        if second_ip is not None:
            return first_ip.version == second_ip.version
        return True
    if second_ip is not None and second_ip.is_unspecified:
        if first_ip is not None:
            return second_ip.version == first_ip.version
        return True
    return False


def syslog_endpoints_conflict(first: Mapping[str, Any], second: Mapping[str, Any]) -> bool:
    first_protocol = str(first.get("protocol", "udp")).lower()
    second_protocol = str(second.get("protocol", "udp")).lower()
    if first_protocol != second_protocol:
        return False
    if int(first["port"]) != int(second["port"]):
        return False
    return syslog_hosts_conflict(str(first["host"]), str(second["host"]))
