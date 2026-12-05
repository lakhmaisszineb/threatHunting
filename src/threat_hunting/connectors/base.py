
"""Interface commune pour les connecteurs de sources."""

from dataclasses import dataclass, field
from typing import Any, Protocol


@dataclass
class ConnectorBatch:
    """Résultat d'une collecte depuis une source."""
    source_id: str
    source_type: str
    records: list[dict[str, Any]]
    collected_at: str
    metadata: dict[str, Any] = field(default_factory=dict)


class SourceConnector(Protocol):
    """Contrat que chaque connecteur doit respecter."""

    name: str

    def test_connection(self) -> dict[str, Any]:
        ...

    def collect(self, **options: Any) -> ConnectorBatch:
        ...


class ConnectorError(Exception):
    """Erreur générique d'un connecteur."""

    def __init__(self, source: str, message: str):
        super().__init__(message)
        self.source = source
