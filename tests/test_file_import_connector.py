
import json

import pytest

from threat_hunting.connectors import (
    ConnectorError,
    FileImportConnector,
)


def test_import_zeek_file(tmp_path):
    path = tmp_path / "conn.log"

    record = {
        "ts": 1735689600,
        "id.orig_h": "192.168.1.10",
        "id.resp_h": "8.8.8.8",
        "id.orig_p": 50000,
        "id.resp_p": 53,
        "proto": "udp",
    }

    path.write_text(json.dumps(record) + "\n", encoding="utf-8")

    connector = FileImportConnector(
        path,
        source_id="sensor-01",
    )

    status = connector.test_connection()
    batch = connector.collect(import_id="import-01")

    assert status["connected"] is True
    assert batch.source_id == "sensor-01"
    assert batch.source_type == "zeek"
    assert batch.metadata["parser"] == "zeek_jsonl"
    assert batch.metadata["import_id"] == "import-01"
    assert len(batch.records) == 1
    assert batch.records[0]["source_ip"] == "192.168.1.10"


def test_import_suricata_file(tmp_path):
    path = tmp_path / "eve.json"

    record = {
        "timestamp": "2025-01-01T00:00:00.000000+0000",
        "event_type": "alert",
        "src_ip": "10.0.0.5",
        "dest_ip": "192.0.2.10",
        "src_port": 45000,
        "dest_port": 443,
        "proto": "TCP",
        "alert": {
            "signature": "Test alert",
            "severity": 1,
        },
    }

    path.write_text(json.dumps(record) + "\n", encoding="utf-8")

    connector = FileImportConnector(path)
    batch = connector.collect()

    assert batch.source_type == "suricata"
    assert batch.metadata["parser"] == "suricata_eve"
    assert len(batch.records) == 1
    assert batch.records[0]["event_type"] == "alert"


def test_missing_file():
    connector = FileImportConnector("missing-file.json")

    with pytest.raises(ConnectorError):
        connector.test_connection()


def test_unknown_file_format(tmp_path):
    path = tmp_path / "unknown.json"
    path.write_text(
        json.dumps({"hello": "world"}) + "\n",
        encoding="utf-8",
    )

    connector = FileImportConnector(path)

    with pytest.raises(ConnectorError):
        connector.collect()


def test_empty_file(tmp_path):
    path = tmp_path / "conn.log"
    path.write_text("", encoding="utf-8")

    connector = FileImportConnector(path)

    with pytest.raises(ConnectorError):
        connector.test_connection()
