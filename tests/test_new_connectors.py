import json

from unittest.mock import Mock

from threat_hunting.connectors import (
    FileImportConnector,
    SplunkConnector,
)


def test_import_firewall_jsonl(tmp_path):
    path = tmp_path / "firewall.jsonl"

    record = {
        "timestamp": "2025-01-01T10:00:00Z",
        "src_ip": "192.168.1.20",
        "dst_ip": "8.8.8.8",
        "src_port": 50000,
        "dst_port": 53,
        "protocol": "udp",
        "action": "blocked",
        "device_name": "firewall-01",
    }

    path.write_text(
        json.dumps(record) + "\n",
        encoding="utf-8",
    )

    connector = FileImportConnector(path, source_id="fw-01")
    batch = connector.collect()

    assert batch.source_type == "firewall"
    assert batch.metadata["parser"] == "firewall_jsonl"
    assert len(batch.records) == 1

    event = batch.records[0]

    assert event["source_ip"] == "192.168.1.20"
    assert event["destination_ip"] == "8.8.8.8"
    assert event["destination_port"] == 53
    assert event["hostname"] == "firewall-01"
    assert event["description"] == "blocked"


def test_splunk_normalize_result():
    connector = SplunkConnector(
        base_url="https://splunk.example.com:8089",
        token="test-token",
    )

    record = {
        "_time": "2025-01-01T10:00:00Z",
        "src_ip": "10.0.0.5",
        "dest_ip": "192.0.2.10",
        "dest_port": "443",
        "protocol": "tcp",
        "host": "server-01",
        "message": "Connection detected",
        "sourcetype": "firewall",
    }

    event = connector._normalize(record)

    assert event["source_type"] == "splunk"
    assert event["source_ip"] == "10.0.0.5"
    assert event["destination_ip"] == "192.0.2.10"
    assert event["destination_port"] == 443
    assert event["hostname"] == "server-01"
    assert event["description"] == "Connection detected"


def test_splunk_collect(monkeypatch):
    connector = SplunkConnector(
        base_url="https://splunk.example.com:8089",
        token="test-token",
    )

    response = Mock()
    response.text = (
        '{"preview":false,"result":{'
        '"_time":"2025-01-01T10:00:00Z",'
        '"src_ip":"10.0.0.5",'
        '"dest_ip":"8.8.8.8"'
        '}}\n'
    )
    response.raise_for_status.return_value = None

    monkeypatch.setattr(
        connector,
        "_request",
        lambda query, **params: response,
    )

    batch = connector.collect(
        query="search index=network",
        earliest_time="-1h",
        latest_time="now",
        limit=100,
    )

    assert batch.source_type == "splunk"
    assert len(batch.records) == 1
    assert batch.records[0]["source_ip"] == "10.0.0.5"
    assert batch.metadata["record_count"] == 1


def test_splunk_rejects_empty_query():
    connector = SplunkConnector(
        base_url="https://splunk.example.com:8089",
        token="test-token",
    )

    try:
        connector.collect(query=" ")
        assert False, "Une requête vide aurait dû être rejetée."
    except Exception as exc:
        assert "vide" in str(exc)