
"""Connecteur d'import de fichiers Zeek et Suricata."""

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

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
    ):
        self.path = Path(path)
        self.source_id = source_id
        self.registry = registry or create_default_registry()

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
