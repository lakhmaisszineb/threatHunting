"""Service commun pour enregistrer les données des connecteurs dans SQLite."""

import logging
import sqlite3
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from typing import Any, Callable, Mapping

from threat_hunting.connectors.base import ConnectorBatch
from threat_hunting.core.event_model import NormalizedEvent

logger = logging.getLogger(__name__)


@dataclass
class IngestionResult:
    source_id: str
    fetched: int
    inserted: int
    duplicates: int
    run_id: int
    errors: int = 0
    error_samples: list[str] = field(default_factory=list)
    import_id: str | None = None
    detected_format: str | None = None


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
        if not isinstance(record, Mapping):
            raise IngestionError("Chaque enregistrement doit être un dictionnaire.")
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

    def _insert_with_retry(self, records: list[dict], source_id: str, retries: int = 3):
        last_exc: Exception | None = None
        for attempt in range(retries):
            try:
                return self.storage.events.insert_many(records, source_id=source_id)
            except sqlite3.OperationalError as exc:
                last_exc = exc
                if "locked" in str(exc).lower() and attempt < retries - 1:
                    time.sleep(0.05 * (attempt + 1))
                    continue
                raise
        raise last_exc  # pragma: no cover

    def _normalize_records_isolated(
        self,
        records: list[dict[str, Any]],
        source_type: str,
        source_id: str,
        allow_partial: bool,
    ) -> tuple[list[dict], list[str]]:
        normalized: list[dict] = []
        errors: list[str] = []
        for idx, record in enumerate(records):
            try:
                normalized.append(
                    self._normalize_record(record, source_type, source_id)
                )
            except (IngestionError, ValueError, TypeError) as exc:
                msg = f"record[{idx}]: {exc}"
                if not allow_partial:
                    raise IngestionError(msg) from exc
                logger.warning("Événement ignoré lors de l'ingestion (%s): %s", source_id, msg)
                errors.append(msg[:200])
        return normalized, errors

    def ingest_batch(
        self,
        batch: ConnectorBatch,
        checkpoint_after: Mapping[str, Any] | None = None,
        allow_partial: bool = True,
    ) -> IngestionResult:
        """Normalise, déduplique et enregistre un lot d'événements avec isolation des erreurs."""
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
            normalized, errors = self._normalize_records_isolated(
                batch.records,
                batch.source_type,
                batch.source_id,
                allow_partial=allow_partial,
            )

            if batch.records and not normalized:
                raise IngestionError(errors[0] if errors else "Aucun événement valide dans le lot.")

            result = self._insert_with_retry(normalized, source_id=batch.source_id)

            if checkpoint_after is not None:
                self.storage.sources.update_checkpoint(
                    batch.source_id,
                    checkpoint_after,
                )

            run_status = "partial" if errors else "success"
            if errors:
                self.storage.sources.set_health(
                    batch.source_id,
                    status="degraded",
                    error=f"{len(errors)} événement(s) invalide(s) ignoré(s) : {errors[0]}",
                    success=True,
                )
            else:
                self.storage.sources.set_health(
                    batch.source_id,
                    status="healthy",
                    success=True,
                )

            self.storage.runs.finish(
                run_id,
                status=run_status,
                fetched=len(batch.records),
                new=result.inserted,
                duplicates=result.duplicates,
                error=f"{len(errors)} erreur(s)" if errors else None,
                checkpoint_after=checkpoint_after,
            )

            return IngestionResult(
                source_id=batch.source_id,
                fetched=len(batch.records),
                inserted=result.inserted,
                duplicates=result.duplicates,
                run_id=run_id,
                errors=len(errors),
                error_samples=errors[:10],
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

    @staticmethod
    def _file_sha256(path: Path) -> str:
        digest = sha256()
        with path.open("rb") as file:
            for chunk in iter(lambda: file.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()

    def import_file(self, connector, batch_size: int = 500) -> IngestionResult:
        """Importe un fichier en streaming par lots et conserve ses métadonnées dans SQLite."""
        path = Path(connector.path)

        if not path.is_file():
            raise IngestionError("Fichier introuvable.")

        source = self.storage.sources.get(connector.source_id)

        if source is None:
            raise IngestionError(
                f"Source inconnue : {connector.source_id}"
            )
        if not source["enabled"]:
            raise IngestionError("Cette source est désactivée.")

        imported = self.storage.files.add_import(
            filename=path.name,
            stored_path=str(path),
            size_bytes=path.stat().st_size,
            sha256=self._file_sha256(path),
        )

        import_id = imported["id"]

        if hasattr(connector, "iter_batches"):
            checkpoint_before = self.storage.sources.get_checkpoint(connector.source_id)
            run_id = self.storage.runs.start(connector.source_id, checkpoint_before=checkpoint_before)
            fetched = inserted = duplicates = 0
            detected_format: str | None = None
            try:
                for batch in connector.iter_batches(import_id=import_id, batch_size=batch_size):
                    detected_format = detected_format or batch.metadata.get("parser")
                    fetched += len(batch.records)
                    res = self._insert_with_retry(batch.records, source_id=connector.source_id)
                    inserted += res.inserted
                    duplicates += res.duplicates

                self.storage.sources.set_health(connector.source_id, status="healthy", success=True)
                self.storage.runs.finish(
                    run_id, status="success", fetched=fetched, new=inserted, duplicates=duplicates,
                )
                self.storage.files.finish_import(
                    import_id,
                    status="parsed",
                    events_total=fetched,
                    events_new=inserted,
                    detected_format=detected_format,
                )
                return IngestionResult(
                    source_id=connector.source_id,
                    fetched=fetched,
                    inserted=inserted,
                    duplicates=duplicates,
                    run_id=run_id,
                    import_id=import_id,
                    detected_format=detected_format,
                )
            except Exception as exc:
                self.storage.sources.set_health(connector.source_id, status="error", error=str(exc))
                self.storage.runs.finish(run_id, status="failed", fetched=fetched, error=str(exc))
                self.storage.files.finish_import(import_id, status="failed", error=str(exc))
                raise

        try:
            batch = connector.collect(import_id=import_id)
            result = self.ingest_batch(batch)
            result.import_id = import_id
            result.detected_format = batch.metadata.get("parser")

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

    def import_pcap(
        self,
        pcap_path: str | Path,
        source_id: str,
        logs_root: str | Path,
        zeek_runner: Callable | None = None,
        max_pcap_mb: int = 200,
    ) -> IngestionResult:
        """Valide un PCAP/PCAPNG, exécute Zeek et ingère les logs Zeek produits dans SQLite."""
        from threat_hunting import config
        from threat_hunting.connectors.file_import import FileImportConnector
        from threat_hunting.core.zeek_runner import PCAP_MAGICS, run_zeek, validate_pcap

        source = self.storage.sources.get(source_id)
        if source is None:
            raise IngestionError(f"Source inconnue : {source_id}")
        if not source["enabled"]:
            raise IngestionError("Cette source est désactivée.")

        pcap = validate_pcap(pcap_path, max_pcap_mb)
        with pcap.open("rb") as fh:
            magic = fh.read(4)
        fmt = "pcapng" if magic == bytes.fromhex("0a0d0d0a") else ("pcap" if magic in PCAP_MAGICS else "unknown")

        job_id = uuid.uuid4().hex[:12]
        out_dir = Path(logs_root) / job_id
        runner = zeek_runner or run_zeek
        runner(pcap, out_dir, config.ZEEK_BIN, config.ZEEK_TIMEOUT)

        self.storage.files.add_pcap(
            filename=pcap.name,
            stored_path=str(pcap),
            size_bytes=pcap.stat().st_size,
            sha256=self._file_sha256(pcap),
            fmt=fmt,
            zeek_job_id=job_id,
            source_id=source_id,
        )

        total_fetched = total_inserted = total_duplicates = 0
        last_run_id = 0
        for log_file in sorted(out_dir.glob("*.log")):
            conn = FileImportConnector(log_file, source_id=source_id)
            try:
                res = self.import_file(conn)
                total_fetched += res.fetched
                total_inserted += res.inserted
                total_duplicates += res.duplicates
                last_run_id = res.run_id
            except Exception as exc:
                logger.info("Log Zeek ignoré (%s) : %s", log_file.name, exc)

        return IngestionResult(
            source_id=source_id,
            fetched=total_fetched,
            inserted=total_inserted,
            duplicates=total_duplicates,
            run_id=last_run_id,
            detected_format=fmt,
        )
