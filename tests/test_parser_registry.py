
import json

import pytest

from threat_hunting.core.parser_registry import (
    ParseError,
    ParserRegistry,
    UnsupportedFormatError,
    create_default_registry,
)


def write_jsonl(path, record):
    path.write_text(
        json.dumps(record) + "\n",
        encoding="utf-8",
    )


def test_detect_and_parse_zeek_conn(tmp_path):
    path = tmp_path / "conn.log"
    write_jsonl(path, {
        "ts": 1735689600,
        "id.orig_h": "192.168.1.10",
        "id.resp_h": "8.8.8.8",
        "id.orig_p": 51000,
        "id.resp_p": 53,
        "proto": "udp",
        "duration": 0.2,
    })

    registry = create_default_registry()
    parser = registry.detect(path)

    assert parser.name == "zeek_jsonl"

    events = list(registry.parse_file(
        path,
        source_id="sensor-1",
        import_id="import-1",
    ))

    assert len(events) == 1
    assert events[0].source_type == "zeek"
    assert events[0].event_type == "connection"
    assert events[0].source_ip == "192.168.1.10"
    assert events[0].destination_ip == "8.8.8.8"
    assert events[0].source_port == 51000
    assert events[0].source_id == "sensor-1"
    assert events[0].import_id == "import-1"


def test_detect_and_parse_suricata(tmp_path):
    path = tmp_path / "eve.json"
    write_jsonl(path, {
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
    })

    registry = create_default_registry()
    parser = registry.detect(path)

    assert parser.name == "suricata_eve"

    events = list(registry.parse_file(path))

    assert len(events) == 1
    assert events[0].source_type == "suricata"
    assert events[0].event_type == "alert"
    assert events[0].severity == "high"
    assert events[0].description == "Test alert"
    assert events[0].destination_port == 443


def test_unknown_json_is_not_guessed(tmp_path):
    path = tmp_path / "unknown.json"
    write_jsonl(path, {
        "name": "some data",
        "value": 123,
    })

    registry = create_default_registry()

    with pytest.raises(UnsupportedFormatError):
        registry.detect(path)


def test_invalid_json_line_raises_parse_error(tmp_path):
    path = tmp_path / "conn.log"
    path.write_text(
        json.dumps({
            "ts": 1735689600,
            "id.orig_h": "192.168.1.10",
            "id.resp_h": "8.8.8.8",
        }) + "\n" + "{invalid json}\n",
        encoding="utf-8",
    )

    registry = create_default_registry()

    with pytest.raises(ParseError):
        list(registry.parse_file(path))


def test_duplicate_parser_name_is_rejected():
    registry = ParserRegistry()
    registry.register(create_default_registry()._parsers[0])

    with pytest.raises(ValueError):
        registry.register(create_default_registry()._parsers[0])
