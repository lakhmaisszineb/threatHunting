"""Interfaces (ports) que la logique métier utilise. SQLite et un futur PostgreSQL les implémentent.

La logique métier (agents, scheduler, API) dépend de ces Protocols, jamais de sqlite3.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Iterable, Mapping, Protocol


class SourceRepo(Protocol):
    def create(self, name: str, type: str, config: Mapping[str, Any] | None = None, enabled: bool = True) -> dict:
        """Crée une source ; refuse les secrets en clair dans la configuration."""

    def get(self, source_id: str) -> dict | None:
        """Retourne la source ou None."""

    def list(self, enabled_only: bool = False) -> list[dict]:
        """Liste les sources."""

    def update(self, source_id: str, **fields: Any) -> dict | None:
        """Met à jour name, config, enabled."""

    def delete(self, source_id: str) -> bool:
        """Supprime la source (les événements sont conservés, source_id passe à NULL)."""

    def get_checkpoint(self, source_id: str) -> dict:
        """Curseur courant du connecteur."""

    def update_checkpoint(self, source_id: str, checkpoint: Mapping[str, Any]) -> None:
        """Remplace le curseur."""

    def set_health(self, source_id: str, status: str, error: str | None = None, success: bool = False) -> None:
        """Met à jour l'état de santé."""


class EventRepo(Protocol):
    def insert_many(self, events: Iterable[Mapping[str, Any]], source_id: str | None = None,
                    import_id: str | None = None) -> "InsertResult":
        """Insère en dédupliquant par fingerprint."""

    def get(self, event_id: str) -> dict | None:
        """Retourne un événement."""

    def query(self, filters: "EventFilters", limit: int = 100, offset: int = 0) -> tuple[list[dict], int]:
        """Retourne (page, total)."""


class InvestigationRepo(Protocol):
    def create(self, mode: str, source: dict, steps: list[str], inv_id: str | None = None,
               dedup_key: str | None = None) -> dict:
        """Crée une investigation en file d'attente."""

    def get(self, inv_id: str, with_report: bool = False) -> dict | None:
        """Retourne l'investigation (avec rapport si demandé)."""

    def complete(self, inv_id: str, report: dict) -> None:
        """Marque terminée, stocke le rapport et matérialise les alertes."""


class AlertRepo(Protocol):
    def list(self, filters: "AlertFilters", limit: int = 50, offset: int = 0) -> tuple[list[dict], int]:
        """Retourne (page, total)."""

    def set_status(self, alert_id: str, status: str) -> dict | None:
        """Change le statut d'une alerte."""


class AuditRepo(Protocol):
    def record(self, actor: str, action: str, target_type: str | None = None, target_id: str | None = None,
               details: Mapping[str, Any] | None = None, client_ip: str | None = None) -> int:
        """Ajoute une entrée d'audit (jamais de secret dans details)."""


class InsertResult(Protocol):
    inserted: int
    duplicates: int


class EventFilters(Protocol):
    start: datetime | None
    end: datetime | None
    source_id: str | None


class AlertFilters(Protocol):
    severity: str | None
    status: str | None