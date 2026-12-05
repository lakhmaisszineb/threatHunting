
"""Connecteur de collecte des alertes Wazuh."""

from datetime import datetime, timezone
from typing import Any

from threat_hunting.tools.wazuh import WazuhClient, WazuhError

from .base import ConnectorBatch, ConnectorError


class WazuhAlertsConnector:
    name = "wazuh"

    def __init__(
        self,
        client: WazuhClient,
        source_id: str = "wazuh-default",
    ):
        self.client = client
        self.source_id = source_id

    def test_connection(self) -> dict[str, Any]:
        try:
            info = self.client.ping()
            return {
                "connected": True,
                "source": self.name,
                "details": info,
            }
        except WazuhError as exc:
            raise ConnectorError(self.name, str(exc)) from exc

    def collect(
        self,
        limit: int = 50,
        min_level: int = 3,
        hours: int = 24,
    ) -> ConnectorBatch:
        try:
            alerts = self.client.fetch_alerts(
                limit=limit,
                min_level=min_level,
                hours=hours,
            )
        except WazuhError as exc:
            raise ConnectorError(self.name, str(exc)) from exc

        return ConnectorBatch(
            source_id=self.source_id,
            source_type=self.name,
            records=alerts,
            collected_at=datetime.now(timezone.utc).isoformat(),
            metadata={
                "limit": limit,
                "min_level": min_level,
                "hours": hours,
                "record_count": len(alerts),
            },
        )
