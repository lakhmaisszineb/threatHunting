"""Couche de stockage : SQLite aujourd'hui, interfaces prêtes pour PostgreSQL demain."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from .database import Database
from .legacy_import import LegacyImportResult, import_legacy_investigations
from .migrations import MigrationError, current_version, migrate
from .repositories import (AlertFilters, DuplicateInvestigation, EventFilters, InsertResult, SqliteAlertRepo,
                           SqliteAuditRepo, SqliteEventRepo, SqliteFileRepo, SqliteInvestigationRepo,
                           SqliteRunRepo, SqliteSourceRepo)


@dataclass
class Storage:
    """Point d'accès unique aux dépôts. Un futur PostgresStorage exposera les mêmes attributs."""
    db: Database
    sources: SqliteSourceRepo
    events: SqliteEventRepo
    runs: SqliteRunRepo
    investigations: SqliteInvestigationRepo
    alerts: SqliteAlertRepo
    audit: SqliteAuditRepo
    files: SqliteFileRepo

    def cleanup_old_data(self, retention_days: int = 30) -> dict[str, int]:
        """Applique la politique de rétention sur les événements et l'historique de collecte."""
        events_deleted = self.events.delete_older_than(retention_days)
        runs_deleted = self.runs.delete_older_than(retention_days)
        self.audit.record(
            "system",
            "retention_cleanup",
            "storage",
            None,
            {"retention_days": retention_days, "events_deleted": events_deleted, "runs_deleted": runs_deleted},
        )
        return {"events_deleted": events_deleted, "runs_deleted": runs_deleted}


def open_storage(data_dir: str | Path, db_path: str | Path | None = None, import_legacy: bool = True) -> Storage:
    """Ouvre (et migre) la base ; importe une fois les anciens JSON de <data_dir>/investigations."""
    data = Path(data_dir)
    path = Path(db_path or os.environ.get("THREATHUNT_DB_PATH") or data / "threathunt.db")
    db = Database(path)
    migrate(db)
    if import_legacy:
        import_legacy_investigations(db, data / "investigations")
    return Storage(db, SqliteSourceRepo(db), SqliteEventRepo(db), SqliteRunRepo(db),
                   SqliteInvestigationRepo(db), SqliteAlertRepo(db), SqliteAuditRepo(db), SqliteFileRepo(db))


__all__ = ["Storage", "open_storage", "Database", "migrate", "current_version", "MigrationError",
           "import_legacy_investigations", "LegacyImportResult", "DuplicateInvestigation", "EventFilters",
           "AlertFilters", "InsertResult"]