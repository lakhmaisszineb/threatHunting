"""Import unique des investigations JSON existantes (data/investigations/*.json) vers SQLite.

- Les fichiers JSON ne sont ni modifiés ni supprimés (retour arrière possible).
- Idempotent : les identifiants déjà présents sont ignorés.
- Exécuté une seule fois par base (marqueur app_meta), pour qu'une investigation supprimée via l'API
  ne réapparaisse pas au redémarrage. `force=True` relance l'import.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from pathlib import Path

import orjson

from .database import Database
from .repositories import SqliteAuditRepo, dumps, now_iso

logger = logging.getLogger(__name__)

ID_RE = re.compile(r"^[0-9a-f]{12}$")
MARKER = "legacy_json_import_done"
META_KEYS = ("id", "mode", "status", "source", "created_at", "updated_at", "current_step", "steps",
             "alert_count", "highest_severity", "behaviors", "confidence", "error")


@dataclass
class LegacyImportResult:
    imported: int = 0
    skipped_existing: int = 0
    errors: list[str] = field(default_factory=list)
    already_done: bool = False


def import_legacy_investigations(db: Database, legacy_dir: str | Path, force: bool = False) -> LegacyImportResult:
    result = LegacyImportResult()
    legacy = Path(legacy_dir)
    conn = db.read()
    if not force and conn.execute("SELECT 1 FROM app_meta WHERE key=?", (MARKER,)).fetchone():
        result.already_done = True
        return result
    files = sorted(p for p in legacy.glob("*.json") if legacy.is_dir() and not p.name.endswith(".report.json")) \
        if legacy.is_dir() else []
    for meta_path in files:
        inv_id = meta_path.stem
        if not ID_RE.fullmatch(inv_id):
            result.errors.append(f"{meta_path.name}: identifiant invalide")
            continue
        try:
            meta = orjson.loads(meta_path.read_bytes())
            if not isinstance(meta, dict) or meta.get("id") != inv_id:
                raise ValueError("métadonnées incohérentes")
            report_path = meta_path.with_name(f"{inv_id}.report.json")
            report = orjson.loads(report_path.read_bytes()) if report_path.exists() else None
            if _insert(db, inv_id, meta, report):
                result.imported += 1
            else:
                result.skipped_existing += 1
        except (OSError, ValueError, orjson.JSONDecodeError) as exc:
            logger.warning("Import legacy ignoré pour %s : %s", meta_path.name, exc)
            result.errors.append(f"{meta_path.name}: {exc}"[:200])
    with db.transaction() as c:
        c.execute("INSERT OR REPLACE INTO app_meta(key,value) VALUES (?,?)", (MARKER, now_iso()))
    SqliteAuditRepo(db).record("system", "legacy_import", "investigations", None,
                               {"imported": result.imported, "skipped": result.skipped_existing,
                                "errors": len(result.errors)})
    return result


def _insert(db: Database, inv_id: str, meta: dict, report: dict | None) -> bool:
    """Retourne False si l'investigation existe déjà. Tout est écrit dans une seule transaction."""
    steps = meta.get("steps") if isinstance(meta.get("steps"), list) else []
    status = meta.get("status") if meta.get("status") in {"queued", "running", "completed", "failed"} else "failed"
    error = meta.get("error")
    if status in ("queued", "running"):          # un job interrompu par l'arrêt de l'ancien serveur ne reprendra jamais
        status, error = "failed", "interrompue avant la migration vers SQLite"
    created = str(meta.get("created_at") or now_iso())
    alerts = [a for a in (report or {}).get("alerts", []) if isinstance(a, dict)]
    recs = (report or {}).get("recommendations")
    recs = recs if isinstance(recs, list) else []
    with db.transaction() as c:
        if c.execute("SELECT 1 FROM investigations WHERE id=?", (inv_id,)).fetchone():
            return False
        c.execute("INSERT INTO investigations(id,mode,status,source_json,created_at,updated_at,current_step,steps_json,"
                  "alert_count,highest_severity,behaviors_json,confidence,error) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                  (inv_id, str(meta.get("mode") or "unknown"), status, dumps(meta.get("source") or {}), created,
                   str(meta.get("updated_at") or created), None, dumps(steps), int(meta.get("alert_count") or 0),
                   str(meta.get("highest_severity") or "none"), dumps(meta.get("behaviors") or []),
                   meta.get("confidence"), error))
        if report is not None:
            c.execute("INSERT INTO investigation_reports(investigation_id, report_json) VALUES (?,?)", (inv_id, dumps(report)))
            c.executemany(
                "INSERT INTO alerts(id,investigation_id,severity,title,description,behavior,rule,status,recommended_json,"
                "alert_json,created_at,updated_at) VALUES (?,?,?,?,?,?,?,'open',?,?,?,?)",
                [(f"{inv_id}-{i:04d}", inv_id, str(a.get("severity", "low")),
                  str(a.get("title") or a.get("rule") or a.get("behavior") or "alerte")[:200],
                  str(a.get("description") or ""), a.get("behavior"), a.get("rule"),
                  dumps(a.get("recommended_steps") or recs), dumps(a), created, created) for i, a in enumerate(alerts)])
    return True