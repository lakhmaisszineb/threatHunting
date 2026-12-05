
"""Service commun pour enregistrer les données des connecteurs dans SQLite."""

from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from typing import Any, Mapping

from threat_hunting.core.event_model import NormalizedEvent
from threat_hunting.connectors.base import ConnectorBatch


@dataclass
class IngestionResult:
    source_id: str
    fetched: int
    inserted: int
    duplicates: int
    run_id: int


class IngestionError(RuntimeError):
    """Erreur pendant l'ingestion des événements."""


class IngestionService:
    def __init__(self, storage):
        self.storage = storage

    def register_source(
        self,
        name: str,
        source_type: str,
        config: Mapping[str, Any] | None = None,
        enabled: bool = True,
    ) -> dict:
        """Enregistre une source dans SQLite."""
        return self.storage.sources.create(
            name=name,
            type=source_type,
            config=config or {},
            enabled=enabled,
        )

    @staticmethod
    def _wazuh_to_event(
        record: Mapping[str, Any],
        source_id: str,
    ) -> NormalizedEvent:
        """Convertit une alerte Wazuh au format canonique du projet."""
        evidence = record.get("evidence")
        evidence = evidence if isinstance(evidence, dict) else {}

        return NormalizedEvent(
            source_type="wazuh",
            event_type="alert",
            event_id=str(record.get("id") or ""),
            source_id=source_id,
            timestamp=record.get("timestamp"),
            severity=record.get("severity", "unknown"),
            source_ip=record.get("src_ip"),
            destination_ip=record.get("dst_ip"),
            source_port=evidence.get("src_port"),
            destination_port=evidence.get("dst_port"),
            hostname=(evidence.get("agent") or {}).get("name")
            if isinstance(evidence.get("agent"), dict)
            else None,
            description=record.get("description"),
            raw_event=dict(record),
            normalized_fields={
                "rule": record.get("rule"),
                "behavior": record.get("behavior"),
                "confidence": record.get("confidence"),
                "score": record.get("score"),
                "criteria": record.get("criteria"),
                "evidence": evidence,
                "limitations": record.get("limitations", []),
            },
        )

    @classmethod
    def _normalize_record(
        cls,
        record: Mapping[str, Any],
        source_type: str,
        source_id: str,
    ) -> dict:
        """Convertit un enregistrement en dictionnaire NormalizedEvent."""
        if source_type == "wazuh" and "src_ip" in record:
            event = cls._wazuh_to_event(record, source_id)
        else:
            if not record.get("source_type") or not record.get("event_type"):
                raise IngestionError(
                    "Enregistrement non normalisé ou format non supporté."
                )

            event = NormalizedEvent.from_mapping(
                record,
                source_id=source_id,
            )

        return event.to_dict()

    def ingest_batch(
        self,
        batch: ConnectorBatch,
        checkpoint_after: Mapping[str, Any] | None = None,
    ) -> IngestionResult:
        """Normalise, déduplique et enregistre un lot d'événements."""
        source = self.storage.sources.get(batch.source_id)

        if source is None:
            raise IngestionError(
                f"Source inconnue dans SQLite : {batch.source_id}"
            )

        if not source["enabled"]:
            raise IngestionError("Cette source est désactivée.")

        checkpoint_before = self.storage.sources.get_checkpoint(
            batch.source_id
        )

        run_id = self.storage.runs.start(
            batch.source_id,
            checkpoint_before=checkpoint_before,
        )

        try:
            normalized = [
                self._normalize_record(
                    record,
                    batch.source_type,
                    batch.source_id,
                )
                for record in batch.records
            ]

            result = self.storage.events.insert_many(
                normalized,
                source_id=batch.source_id,
            )

            if checkpoint_after is not None:
                self.storage.sources.update_checkpoint(
                    batch.source_id,
                    checkpoint_after,
                )

            self.storage.sources.set_health(
                batch.source_id,
                status="healthy",
                success=True,
            )

            self.storage.runs.finish(
                run_id,
                status="success",
                fetched=len(batch.records),
                new=result.inserted,
                duplicates=result.duplicates,
                checkpoint_after=checkpoint_after,
            )

            return IngestionResult(
                source_id=batch.source_id,
                fetched=len(batch.records),
                inserted=result.inserted,
                duplicates=result.duplicates,
                run_id=run_id,
            )

        except Exception as exc:
            self.storage.sources.set_health(
                batch.source_id,
                status="error",
                error=str(exc),
            )

            self.storage.runs.finish(
                run_id,
                status="failed",
                fetched=len(batch.records),
                error=str(exc),
            )

            raise IngestionError(
                f"Échec de l'ingestion : {exc}"
            ) from exc

    def import_file(self, connector) -> IngestionResult:
        """Importe un fichier et conserve ses métadonnées dans SQLite."""
        path = Path(connector.path)

        if not path.is_file():
            raise IngestionError("Fichier introuvable.")

        source = self.storage.sources.get(connector.source_id)

        if source is None:
            raise IngestionError(
                f"Source inconnue : {connector.source_id}"
            )

        digest = sha256()

        with path.open("rb") as file:
            for chunk in iter(lambda: file.read(1024 * 1024), b""):
                digest.update(chunk)

        imported = self.storage.files.add_import(
            filename=path.name,
            stored_path=str(path),
            size_bytes=path.stat().st_size,
            sha256=digest.hexdigest(),
        )

        import_id = imported["id"]

        try:
            batch = connector.collect(import_id=import_id)

            result = self.ingest_batch(batch)

            self.storage.files.finish_import(
                import_id,
                status="parsed",
                events_total=result.fetched,
                events_new=result.inserted,
                detected_format=batch.metadata.get("parser"),
            )

            return result

        except Exception as exc:
            self.storage.files.finish_import(
                import_id,
                status="failed",
                error=str(exc),
            )
            raise
