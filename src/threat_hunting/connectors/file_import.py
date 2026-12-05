"""Connecteur d'import de fichiers (Zeek, Suricata, Firewall, CSV, JSON/JSONL, Wazuh, Syslog)."""

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, Mapping

from threat_hunting.core.parser_registry import (
    ParserRegistry,
    ParseError,
    UnsupportedFormatError,
    create_default_registry,
)

from .base import ConnectorBatch, ConnectorError


class FileImportConnector:
    name = "file_import"

    def __init__(
        self,
        path: str | Path,
        source_id: str = "file-import",
        registry: ParserRegistry | None = None,
        field_mapping: Mapping[str, str] | None = None,
    ):
        self.path = Path(path)
        self.source_id = source_id
        self.registry = registry or create_default_registry(
            firewall_field_mapping=field_mapping
        )

    def test_connection(self) -> dict[str, Any]:
        if not self.path.is_file():
            raise ConnectorError(
                self.name,
                f"Fichier introuvable : {self.path}",
            )

        if not self.path.stat().st_size:
            raise ConnectorError(
                self.name,
                f"Fichier vide : {self.path.name}",
            )

        return {
            "connected": True,
            "source": self.name,
            "file": self.path.name,
        }

    def iter_batches(
        self,
        import_id: str | None = None,
        batch_size: int = 500,
    ) -> Iterator[ConnectorBatch]:
        """Lit le fichier en streaming par lots bornés pour éviter de saturer la RAM."""
        try:
            parser = self.registry.detect(self.path)
            iterator = self.registry.parse_file(
                self.path,
                source_id=self.source_id,
                import_id=import_id,
            )
            chunk: list[dict[str, Any]] = []
            source_type = parser.name

            for event in iterator:
                record = event.to_dict()
                source_type = record["source_type"]
                chunk.append(record)
                if len(chunk) >= batch_size:
                    yield ConnectorBatch(
                        source_id=self.source_id,
                        source_type=source_type,
                        records=chunk,
                        collected_at=datetime.now(timezone.utc).isoformat(),
                        metadata={
                            "file": self.path.name,
                            "parser": parser.name,
                            "import_id": import_id,
                            "record_count": len(chunk),
                        },
                    )
                    chunk = []

            if chunk:
                yield ConnectorBatch(
                    source_id=self.source_id,
                    source_type=source_type,
                    records=chunk,
                    collected_at=datetime.now(timezone.utc).isoformat(),
                    metadata={
                        "file": self.path.name,
                        "parser": parser.name,
                        "import_id": import_id,
                        "record_count": len(chunk),
                    },
                )
        except (
            OSError,
            ParseError,
            UnsupportedFormatError,
        ) as exc:
            raise ConnectorError(self.name, str(exc)) from exc

    def collect(
        self,
        import_id: str | None = None,
    ) -> ConnectorBatch:
        try:
            parser = self.registry.detect(self.path)

            events = self.registry.parse_file(
                self.path,
                source_id=self.source_id,
                import_id=import_id,
            )

            records = [event.to_dict() for event in events]

        except (
            OSError,
            ParseError,
            UnsupportedFormatError,
        ) as exc:
            raise ConnectorError(self.name, str(exc)) from exc

        source_type = (
            records[0]["source_type"]
            if records
            else parser.name
        )

        return ConnectorBatch(
            source_id=self.source_id,
            source_type=source_type,
            records=records,
            collected_at=datetime.now(timezone.utc).isoformat(),
            metadata={
                "file": self.path.name,
                "parser": parser.name,
                "import_id": import_id,
                "record_count": len(records),
            },
        )
