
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



@pytest.mark.parametrize(
    "filename, record, expected_type",
    [
        (
            "http.log",
            {
                "ts": 1735689600,
                "id.orig_h": "192.168.1.10",
                "id.resp_h": "192.168.1.20",
                "id.orig_p": 51000,
                "id.resp_p": 80,
                "proto": "tcp",
                "method": "GET",
                "host": "example.test",
                "uri": "/login",
                "status_code": 200,
            },
            "http",
        ),
        (
            "ssl.log",
            {
                "ts": 1735689600,
                "id.orig_h": "192.168.1.10",
                "id.resp_h": "192.168.1.20",
                "id.orig_p": 51000,
                "id.resp_p": 443,
                "proto": "tcp",
                "server_name": "example.test",
                "version": "TLSv13",
                "cipher": "TLS_AES_128_GCM_SHA256",
            },
            "ssl",
        ),
        (
            "notice.log",
            {
                "ts": 1735689600,
                "note": "Scan::Port_Scan",
                "msg": "Possible port scan detected",
                "src": "192.168.1.10",
                "dst": "192.168.1.20",
                "p": 443,
            },
            "notice",
        ),
        (
            "files.log",
            {
                "ts": 1735689600,
                "fuid": "Fabc123",
                "mime_type": "application/pdf",
                "filename": "report.pdf",
                "seen_bytes": 2048,
            },
            "file",
        ),
    ],
)
def test_detect_and_parse_additional_zeek_logs(
    tmp_path,
    filename,
    record,
    expected_type,
):
    path = tmp_path / filename
    write_jsonl(path, record)

    registry = create_default_registry()
    parser = registry.detect(path)

    assert parser.name == "zeek_jsonl"

    events = list(
        registry.parse_file(
            path,
            source_id="zeek-sensor-1",
            import_id="import-zeek-1",
        )
    )

    assert len(events) == 1

    event = events[0]

    assert event.source_type == "zeek"
    assert event.event_type == expected_type
    assert event.source_id == "zeek-sensor-1"
    assert event.import_id == "import-zeek-1"
    assert event.raw_event == record
    assert event.timestamp is not None

    if filename == "http.log":
        assert event.source_ip == "192.168.1.10"
        assert event.destination_ip == "192.168.1.20"
        assert event.destination_port == 80
        assert "GET" in event.description
        assert event.normalized_fields["status_code"] == 200

    elif filename == "ssl.log":
        assert event.destination_port == 443
        assert event.hostname == "example.test"
        assert event.normalized_fields["version"] == "TLSv13"

    elif filename == "notice.log":
        assert event.source_ip == "192.168.1.10"
        assert event.destination_ip == "192.168.1.20"
        assert event.description == "Possible port scan detected"

    elif filename == "files.log":
        assert event.description == "report.pdf"
        assert event.source_ip is None
        assert event.normalized_fields["mime_type"] == "application/pdf"


def test_detect_and_parse_ftp_log_preserves_commands_and_filename(tmp_path):
    path = tmp_path / "ftp.log"
    record = {
        "ts": 1735689600,
        "uid": "CFTP01",
        "id.orig_h": "10.2.3.101",
        "id.resp_h": "162.241.123.75",
        "id.orig_p": 54049,
        "id.resp_p": 21,
        "proto": "tcp",
        "command": "STOR",
        "arg": "Contacts_Thunderbird.txt",
        "reply_code": 226,
    }
    write_jsonl(path, record)

    registry = create_default_registry()
    event = list(registry.parse_file(path))[0]

    assert event.event_type == "ftp"
    assert event.source_ip == "10.2.3.101"
    assert event.destination_ip == "162.241.123.75"
    assert event.destination_port == 21
    assert event.description == "STOR Contacts_Thunderbird.txt reply=226"
    assert event.normalized_fields["command"] == "STOR"
