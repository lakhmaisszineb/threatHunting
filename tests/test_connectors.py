
import pytest

from threat_hunting.connectors import (
    ConnectorError,
    WazuhAlertsConnector,
)
from threat_hunting.tools.wazuh import WazuhError


class FakeWazuhClient:
    def ping(self):
        return {
            "cluster_name": "test-cluster",
            "version": "4.9.0",
        }

    def fetch_alerts(self, limit=50, min_level=3, hours=24):
        return [
            {
                "id": "wazuh-001",
                "source": "wazuh",
                "rule": "wazuh_5710",
                "severity": "high",
                "src_ip": "192.168.1.20",
            }
        ]


class FailingWazuhClient:
    def ping(self):
        raise WazuhError("unreachable", "Indexer unavailable")

    def fetch_alerts(self, **kwargs):
        raise WazuhError("timeout", "Request timeout")


def test_wazuh_connection():
    connector = WazuhAlertsConnector(FakeWazuhClient())

    result = connector.test_connection()

    assert result["connected"] is True
    assert result["source"] == "wazuh"
    assert result["details"]["cluster_name"] == "test-cluster"


def test_wazuh_collect():
    connector = WazuhAlertsConnector(
        FakeWazuhClient(),
        source_id="soc-wazuh-01",
    )

    batch = connector.collect(
        limit=20,
        min_level=5,
        hours=12,
    )

    assert batch.source_id == "soc-wazuh-01"
    assert batch.source_type == "wazuh"
    assert len(batch.records) == 1
    assert batch.records[0]["src_ip"] == "192.168.1.20"
    assert batch.metadata["limit"] == 20
    assert batch.metadata["record_count"] == 1
    assert batch.collected_at


def test_wazuh_connection_error():
    connector = WazuhAlertsConnector(FailingWazuhClient())

    with pytest.raises(ConnectorError):
        connector.test_connection()


def test_wazuh_collection_error():
    connector = WazuhAlertsConnector(FailingWazuhClient())

    with pytest.raises(ConnectorError):
        connector.collect()
