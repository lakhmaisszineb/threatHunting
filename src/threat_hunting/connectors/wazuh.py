
"""Connecteur de collecte des alertes Wazuh."""

from threat_hunting.connectors.secrets import source_secret
from datetime import datetime, timezone
from typing import Any, Mapping

from threat_hunting import config as app_config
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

    @classmethod
    def from_source(cls, source: Mapping[str, Any]) -> "WazuhAlertsConnector":
        """Construit un connecteur depuis une source SQLite (secrets lus depuis os.environ)."""
        cfg = source.get("config") or {}
        url = str(cfg.get("url") or app_config.SIEM_URL or "").strip()
        user_env = cfg.get("user_env")
        password_env = cfg.get("password_env")
        user = source_secret(user_env) if user_env else (cfg.get("user") or app_config.SIEM_USER)
        password = source_secret(password_env) if password_env else app_config.SIEM_PASSWORD
        index = str(cfg.get("index") or app_config.SIEM_INDEX or "wazuh-alerts-*")
        verify_tls = cfg.get("verify_tls", app_config.SIEM_VERIFY_TLS)
        ca_cert = cfg.get("ca_cert") or app_config.SIEM_CA_CERT
        timeout = int(cfg.get("timeout") or app_config.SIEM_TIMEOUT)
        if not (url and user and password):
            raise ConnectorError(
                cls.name,
                "Configuration Wazuh incomplète (url, user/user_env, password_env).",
            )
        client = WazuhClient(
            url=url,
            user=str(user),
            password=str(password),
            index=index,
            verify=ca_cert or bool(verify_tls),
            timeout=timeout,
        )
        return cls(client=client, source_id=str(source.get("id") or "wazuh-default"))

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
        after_timestamp: str | None = None,
    ) -> ConnectorBatch:
        try:
            kwargs: dict[str, Any] = {
                "limit": limit,
                "min_level": min_level,
                "hours": hours,
            }
            if after_timestamp:
                kwargs["after_timestamp"] = after_timestamp
            alerts = self.client.fetch_alerts(**kwargs)
        except WazuhError as exc:
            raise ConnectorError(self.name, str(exc)) from exc

        timestamps = [a.get("timestamp") for a in alerts if a.get("timestamp")]
        latest_ts = max(timestamps) if timestamps else after_timestamp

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
                "latest_timestamp": latest_ts,
            },
        )
