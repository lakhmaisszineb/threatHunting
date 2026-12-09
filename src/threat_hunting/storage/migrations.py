"""Migrations versionnées et transactionnelles.

Règles d'évolution :
- Ne jamais modifier une migration déjà publiée : en ajouter une nouvelle (version + 1).
- Chaque migration est exécutée dans une transaction avec l'enregistrement de sa version.
- Avant d'appliquer des migrations sur une base existante, une sauvegarde <db>.bak-v<N> est créée.
- Pour changer une colonne (SQLite) : créer la nouvelle table, copier, supprimer, renommer, dans une migration.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timezone

from .database import Database

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class Migration:
    version: int
    name: str
    sql: str


MIGRATION_1 = Migration(1, "initial_schema", """
CREATE TABLE sources (
    id               TEXT PRIMARY KEY,
    name             TEXT NOT NULL UNIQUE,
    type             TEXT NOT NULL,
    config_json      TEXT NOT NULL DEFAULT '{}',       -- jamais de secret en clair : uniquement des noms de variables d'environnement
    enabled          INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    status           TEXT NOT NULL DEFAULT 'unknown',  -- unknown | healthy | degraded | error | disabled
    last_error       TEXT,
    last_success_at  TEXT,
    checkpoint_json  TEXT NOT NULL DEFAULT '{}',       -- curseur spécifique à chaque connecteur
    created_at       TEXT NOT NULL,
    updated_at       TEXT NOT NULL
);

CREATE TABLE imports (
    id               TEXT PRIMARY KEY,
    filename         TEXT NOT NULL,                    -- nom d'origine, assaini
    stored_path      TEXT,                             -- chemin relatif au répertoire de données (jamais le contenu en base)
    size_bytes       INTEGER NOT NULL DEFAULT 0,
    sha256           TEXT,
    detected_format  TEXT,
    status           TEXT NOT NULL DEFAULT 'pending',  -- pending | parsed | failed | unsupported
    events_total     INTEGER NOT NULL DEFAULT 0,
    events_new       INTEGER NOT NULL DEFAULT 0,
    error            TEXT,
    created_at       TEXT NOT NULL
);

CREATE TABLE pcap_files (
    id               TEXT PRIMARY KEY,
    filename         TEXT NOT NULL,
    stored_path      TEXT NOT NULL,                    -- référence de fichier ; le binaire reste sur disque
    size_bytes       INTEGER NOT NULL,
    sha256           TEXT,
    format           TEXT,                             -- pcap | pcapng
    capture_source   TEXT,                             -- wireshark, tcpdump, arkime, inconnu...
    first_packet_ts  TEXT,
    last_packet_ts   TEXT,
    packet_count     INTEGER,
    zeek_job_id      TEXT,
    source_id        TEXT REFERENCES sources(id) ON DELETE SET NULL,
    created_at       TEXT NOT NULL
);
CREATE INDEX idx_pcap_sha ON pcap_files(sha256);

CREATE TABLE events (
    id                TEXT PRIMARY KEY,
    fingerprint       TEXT NOT NULL UNIQUE,            -- anti-doublon ; calculé par le modèle d'événement
    source_id         TEXT REFERENCES sources(id) ON DELETE SET NULL,
    import_id         TEXT REFERENCES imports(id) ON DELETE SET NULL,
    source_type       TEXT NOT NULL,
    event_type        TEXT NOT NULL DEFAULT 'unknown',
    timestamp         TEXT,                            -- ISO-8601 UTC ; NULL si l'horodatage est absent ou invalide
    ingested_at       TEXT NOT NULL,
    severity          TEXT NOT NULL DEFAULT 'unknown',
    source_ip         TEXT,
    destination_ip    TEXT,
    source_port       INTEGER,
    destination_port  INTEGER,
    protocol          TEXT,
    hostname          TEXT,
    username          TEXT,
    description       TEXT,
    raw_event         TEXT NOT NULL,                   -- événement d'origine, intégral
    normalized_fields TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX idx_events_ts        ON events(timestamp);
CREATE INDEX idx_events_src_ts    ON events(source_id, timestamp);
CREATE INDEX idx_events_sip       ON events(source_ip, timestamp);
CREATE INDEX idx_events_dip       ON events(destination_ip, timestamp);
CREATE INDEX idx_events_host      ON events(hostname, timestamp);
CREATE INDEX idx_events_user      ON events(username, timestamp);
CREATE INDEX idx_events_type      ON events(event_type);
CREATE INDEX idx_events_sev       ON events(severity);
CREATE INDEX idx_events_ingested  ON events(ingested_at);
CREATE INDEX idx_events_import    ON events(import_id);

CREATE TABLE collection_runs (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    source_id        TEXT NOT NULL REFERENCES sources(id) ON DELETE CASCADE,
    started_at       TEXT NOT NULL,
    finished_at      TEXT,
    status           TEXT NOT NULL DEFAULT 'running',  -- running | success | partial | failed
    events_fetched   INTEGER NOT NULL DEFAULT 0,
    events_new       INTEGER NOT NULL DEFAULT 0,
    events_duplicate INTEGER NOT NULL DEFAULT 0,
    error            TEXT,
    checkpoint_before TEXT,
    checkpoint_after  TEXT
);
CREATE INDEX idx_runs_source ON collection_runs(source_id, started_at);
CREATE INDEX idx_runs_status ON collection_runs(status);

CREATE TABLE investigations (
    id               TEXT PRIMARY KEY,
    mode             TEXT NOT NULL,                    -- proactive_hunting | alert_triggered | on_demand ...
    status           TEXT NOT NULL DEFAULT 'queued',   -- queued | running | completed | failed
    source_json      TEXT NOT NULL DEFAULT '{}',
    created_at       TEXT NOT NULL,
    updated_at       TEXT NOT NULL,
    current_step     TEXT,
    steps_json       TEXT NOT NULL DEFAULT '[]',
    alert_count      INTEGER NOT NULL DEFAULT 0,
    highest_severity TEXT NOT NULL DEFAULT 'none',
    behaviors_json   TEXT NOT NULL DEFAULT '[]',
    confidence       TEXT,
    error            TEXT,
    dedup_key        TEXT,                             -- identifie une activité ; évite les investigations en double
    time_range_start TEXT,
    time_range_end   TEXT
);
CREATE INDEX idx_inv_created ON investigations(created_at);
CREATE INDEX idx_inv_status  ON investigations(status);
CREATE INDEX idx_inv_mode    ON investigations(mode);
CREATE UNIQUE INDEX uq_inv_active_dedup ON investigations(dedup_key)
    WHERE dedup_key IS NOT NULL AND status IN ('queued', 'running');

CREATE TABLE investigation_reports (
    investigation_id TEXT PRIMARY KEY REFERENCES investigations(id) ON DELETE CASCADE,
    report_json      TEXT NOT NULL
);

CREATE TABLE alerts (
    id               TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    source_id        TEXT REFERENCES sources(id) ON DELETE SET NULL,
    severity         TEXT NOT NULL DEFAULT 'low',
    title            TEXT NOT NULL,
    description      TEXT NOT NULL DEFAULT '',
    behavior         TEXT,
    rule             TEXT,
    status           TEXT NOT NULL DEFAULT 'open',     -- open | acknowledged | resolved | false_positive
    recommended_json TEXT NOT NULL DEFAULT '[]',
    alert_json       TEXT NOT NULL,                    -- alerte complète d'origine
    created_at       TEXT NOT NULL,
    updated_at       TEXT NOT NULL
);
CREATE INDEX idx_alerts_inv      ON alerts(investigation_id);
CREATE INDEX idx_alerts_sev      ON alerts(severity);
CREATE INDEX idx_alerts_status   ON alerts(status);
CREATE INDEX idx_alerts_created  ON alerts(created_at);
CREATE INDEX idx_alerts_behavior ON alerts(behavior);

CREATE TABLE investigation_evidence (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    alert_id         TEXT REFERENCES alerts(id) ON DELETE SET NULL,
    event_id         TEXT REFERENCES events(id) ON DELETE SET NULL,
    kind             TEXT NOT NULL,                    -- event | pcap | ioc | external | note
    ref              TEXT,
    summary          TEXT,
    data_json        TEXT NOT NULL DEFAULT '{}',
    created_at       TEXT NOT NULL
);
CREATE INDEX idx_evid_inv   ON investigation_evidence(investigation_id);
CREATE INDEX idx_evid_event ON investigation_evidence(event_id);

CREATE TABLE audit_logs (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    ts               TEXT NOT NULL,
    actor            TEXT NOT NULL,
    action           TEXT NOT NULL,
    target_type      TEXT,
    target_id        TEXT,
    details_json     TEXT NOT NULL DEFAULT '{}',
    client_ip        TEXT
);
CREATE INDEX idx_audit_ts     ON audit_logs(ts);
CREATE INDEX idx_audit_action ON audit_logs(action);
CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit_logs
BEGIN SELECT RAISE(ABORT, 'audit_logs est en ajout seul'); END;

CREATE TABLE app_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
""")

MIGRATION_2 = Migration(2, "alert_read_state", """
ALTER TABLE alerts ADD COLUMN is_read INTEGER NOT NULL DEFAULT 0;
ALTER TABLE alerts ADD COLUMN read_at TEXT;
CREATE INDEX idx_alerts_is_read ON alerts(is_read);
""")

MIGRATIONS: list[Migration] = [MIGRATION_1, MIGRATION_2]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class MigrationError(RuntimeError):
    """Une migration a échoué ; la base est restée à la version précédente."""


def current_version(db: Database) -> int:
    conn = db.read()
    exists = conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='schema_migrations'").fetchone()
    if not exists:
        return 0
    row = conn.execute("SELECT MAX(version) AS v FROM schema_migrations").fetchone()
    return row["v"] or 0


def migrate(db: Database, migrations: list[Migration] | None = None, backup: bool = True) -> int:
    """Applique les migrations manquantes dans l'ordre. Retourne la version finale."""
    migrations = sorted(migrations if migrations is not None else MIGRATIONS, key=lambda m: m.version)
    versions = [m.version for m in migrations]
    if len(set(versions)) != len(versions):
        raise MigrationError("Versions de migration en double.")
    conn = db.connection()
    conn.execute("CREATE TABLE IF NOT EXISTS schema_migrations "
                 "(version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL)")
    start = current_version(db)
    pending = [m for m in migrations if m.version > start]
    if not pending:
        return start
    if backup and start > 0:
        dest = db.backup(db.path.with_name(f"{db.path.name}.bak-v{start}"))
        logger.info("Sauvegarde avant migration : %s", dest)
    for m in pending:
        logger.info("Migration %d (%s)", m.version, m.name)
        script = (f"BEGIN IMMEDIATE;\n{m.sql}\n"
                  f"INSERT INTO schema_migrations(version, name, applied_at) "
                  f"VALUES ({m.version}, '{m.name}', '{_now()}');\nCOMMIT;")
        try:
            conn.executescript(script)
        except Exception as exc:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise MigrationError(f"Migration {m.version} ({m.name}) en échec : {exc}") from exc
    return current_version(db)