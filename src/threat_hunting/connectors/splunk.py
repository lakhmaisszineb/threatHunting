"""Connecteur de collecte des événements depuis Splunk."""

import json
from threat_hunting.connectors.secrets import source_secret
from datetime import datetime, timezone
from typing import Any, Mapping

import requests

from threat_hunting.core.event_model import NormalizedEvent

from .base import ConnectorBatch, ConnectorError


class SplunkConnector:
    name = "splunk"

    def __init__(
        self,
        base_url: str,
        token: str,
        source_id: str = "splunk-default",
        verify_ssl: bool = True,
        timeout: int = 30,
    ):
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.source_id = source_id
        self.verify_ssl = verify_ssl
        self.timeout = timeout

        if not self.base_url or not self.token:
            raise ValueError("Splunk URL et token sont obligatoires.")

        self.session = requests.Session()
        self.session.headers.update({
            "Authorization": f"Bearer {self.token}",
            "Accept": "application/json",
        })

    @classmethod
    def from_source(cls, source: Mapping[str, Any]) -> "SplunkConnector":
        """Construit un connecteur depuis une source SQLite (token lu depuis os.environ)."""
        cfg = source.get("config") or {}
        base_url = str(cfg.get("base_url") or cfg.get("url") or "").strip()
        token_env = cfg.get("token_env") or "SPLUNK_TOKEN"
        token = source_secret(token_env).strip()
        if not base_url or not token:
            raise ConnectorError(
                cls.name,
                f"Configuration Splunk incomplète (url et variable d'environnement '{token_env}' requis).",
            )
        return cls(
            base_url=base_url,
            token=token,
            source_id=str(source.get("id") or "splunk-default"),
            verify_ssl=bool(cfg.get("verify_ssl", cfg.get("verify_tls", True))),
            timeout=int(cfg.get("timeout", 30)),
        )

    def _request(self, query: str, **params):
        url = f"{self.base_url}/services/search/jobs/export"

        try:
            response = self.session.post(
                url,
                data={
                    "search": query,
                    "output_mode": "json",
                    **params,
                },
                verify=self.verify_ssl,
                timeout=self.timeout,
            )
            response.raise_for_status()
            return response

        except requests.RequestException as exc:
            raise ConnectorError(
                self.name,
                f"Erreur de communication avec Splunk : {exc}",
            ) from exc

    def test_connection(self) -> dict[str, Any]:
        response = self._request(
            "| makeresults | head 1"
        )

        try:
            first_line = next(
                line for line in response.text.splitlines()
                if line.strip()
            )
            result = __import__("json").loads(first_line)

            if "result" not in result:
                raise ValueError("Réponse Splunk inattendue.")

        except (StopIteration, ValueError, TypeError) as exc:
            raise ConnectorError(
                self.name,
                "Splunk a répondu, mais le format de réponse est invalide.",
            ) from exc

        return {
            "connected": True,
            "source": self.name,
        }

    @staticmethod
    def _get(record: dict, *keys):
        for key in keys:
            value = record.get(key)
            if value not in (None, ""):
                return value
        return None

    def _normalize(self, record: dict) -> dict:
        event = NormalizedEvent(
            source_type="splunk",
            event_type=str(
                self._get(record, "event_type", "sourcetype", "source")
                or "splunk_event"
            ),
            source_id=self.source_id,
            timestamp=self._get(record, "_time", "timestamp", "@timestamp"),
            severity=str(
                self._get(record, "severity", "priority") or "unknown"
            ).lower(),
            source_ip=self._get(
                record, "source_ip", "src_ip", "src", "srcip"
            ),
            destination_ip=self._get(
                record, "destination_ip", "dest_ip", "dst", "dstip"
            ),
            source_port=self._get(
                record, "source_port", "src_port", "srcport"
            ),
            destination_port=self._get(
                record, "destination_port", "dest_port", "dstport"
            ),
            protocol=self._get(record, "protocol", "proto"),
            hostname=self._get(record, "host", "hostname"),
            username=self._get(record, "user", "username"),
            description=self._get(
                record, "message", "description", "signature", "_raw"
            ),
            raw_event=record,
            normalized_fields={
                key: value
                for key, value in record.items()
                if key not in {
                    "_time", "timestamp", "@timestamp",
                    "source_ip", "src_ip", "src", "srcip",
                    "destination_ip", "dest_ip", "dst", "dstip",
                    "source_port", "src_port", "srcport",
                    "destination_port", "dest_port", "dstport",
                    "protocol", "proto", "host", "hostname",
                    "user", "username", "message", "description",
                    "signature", "_raw", "severity", "priority",
                    "event_type", "sourcetype", "source",
                }
            },
        )

        return event.to_dict()

    def collect(
        self,
        query: str = "search index=*",
        earliest_time: str = "-24h",
        latest_time: str = "now",
        limit: int = 500,
    ) -> ConnectorBatch:

        if not query.strip():
            raise ConnectorError(self.name, "La requête Splunk est vide.")

        if not 1 <= limit <= 10000:
            raise ConnectorError(
                self.name,
                "La limite doit être comprise entre 1 et 10000.",
            )

        final_query = f"{query} | head {limit}"

        response = self._request(
            final_query,
            earliest_time=earliest_time,
            latest_time=latest_time,
        )

        records = []

        try:
            for line in response.text.splitlines():
                if not line.strip():
                    continue

                import json
                item = json.loads(line)
                raw_record = item.get("result")

                if not isinstance(raw_record, dict):
                    continue

                records.append(self._normalize(raw_record))

        except (ValueError, TypeError) as exc:
            raise ConnectorError(
                self.name,
                "Impossible de lire les résultats JSON de Splunk.",
            ) from exc

        timestamps = [r.get("timestamp") for r in records if r.get("timestamp")]
        latest_ts = max(timestamps) if timestamps else earliest_time

        return ConnectorBatch(
            source_id=self.source_id,
            source_type="splunk",
            records=records,
            collected_at=datetime.now(timezone.utc).isoformat(),
            metadata={
                "query": query,
                "earliest_time": earliest_time,
                "latest_time": latest_time,
                "record_count": len(records),
                "latest_timestamp": latest_ts,
            },
        )