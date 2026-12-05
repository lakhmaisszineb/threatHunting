
from datetime import datetime, timezone

import pytest

from threat_hunting.core.event_model import (
    NormalizedEvent,
    normalize_timestamp,
)


def test_create_normalized_event():
    event = NormalizedEvent(
        source_type="suricata",
        event_type="alert",
        timestamp="2026-12-05T10:30:00Z",
        severity="high",
        source_ip="10.0.0.5",
        destination_ip="8.8.8.8",
        destination_port="53",
        protocol="UDP",
        raw_event={"alert": {"signature": "DNS query"}},
    )

    assert event.source_type == "suricata"
    assert event.event_type == "alert"
    assert event.severity == "high"
    assert event.destination_port == 53
    assert event.timestamp.tzinfo == timezone.utc
    assert len(event.fingerprint) == 64


def test_timestamp_is_converted_to_utc():
    timestamp = normalize_timestamp("2026-12-05T12:00:00+02:00")

    assert timestamp == datetime(
        2026, 12, 5, 10, 0, 0, tzinfo=timezone.utc
    )


def test_naive_datetime_is_treated_as_utc():
    timestamp = normalize_timestamp(datetime(2026, 12, 5, 10, 0))

    assert timestamp == datetime(
        2026, 12, 5, 10, 0, tzinfo=timezone.utc
    )


def test_unix_timestamp_in_seconds():
    timestamp = normalize_timestamp(1764930600)

    assert timestamp is not None
    assert timestamp.tzinfo == timezone.utc


def test_unix_timestamp_in_milliseconds():
    timestamp = normalize_timestamp(1764930600000)

    assert timestamp is not None
    assert timestamp.tzinfo == timezone.utc


def test_invalid_timestamp_is_rejected():
    with pytest.raises(ValueError):
        normalize_timestamp("not-a-date")


def test_invalid_port_is_rejected():
    with pytest.raises(ValueError):
        NormalizedEvent(
            source_type="zeek",
            event_type="connection",
            source_port=70000,
        )


def test_invalid_port_string_is_rejected():
    with pytest.raises(ValueError):
        NormalizedEvent(
            source_type="zeek",
            event_type="connection",
            destination_port="abc",
        )


def test_unknown_severity_becomes_unknown():
    event = NormalizedEvent(
        source_type="wazuh",
        event_type="alert",
        severity="very_dangerous",
    )

    assert event.severity == "unknown"


def test_fingerprint_is_stable():
    raw = {"id": 123, "message": "test"}

    first = NormalizedEvent(
        source_type="suricata",
        event_type="alert",
        timestamp="2026-12-05T10:00:00Z",
        source_id="sensor-1",
        raw_event=raw,
    )

    second = NormalizedEvent(
        source_type="suricata",
        event_type="alert",
        timestamp="2026-12-05T10:00:00Z",
        source_id="sensor-1",
        raw_event=raw,
    )

    assert first.fingerprint == second.fingerprint


def test_fingerprint_changes_when_source_changes():
    raw = {"id": 123}

    first = NormalizedEvent(
        source_type="suricata",
        event_type="alert",
        source_id="sensor-1",
        raw_event=raw,
    )

    second = NormalizedEvent(
        source_type="suricata",
        event_type="alert",
        source_id="sensor-2",
        raw_event=raw,
    )

    assert first.fingerprint != second.fingerprint


def test_from_mapping_preserves_unknown_fields():
    raw = {
        "source_type": "zeek",
        "event_type": "connection",
        "id.orig_h": "10.0.0.5",
        "id.resp_h": "8.8.8.8",
        "proto": "udp",
    }

    event = NormalizedEvent.from_mapping(raw, source_id="zeek-1")

    assert event.source_id == "zeek-1"
    assert event.raw_event == raw
    assert event.normalized_fields["id.orig_h"] == "10.0.0.5"
    assert event.normalized_fields["id.resp_h"] == "8.8.8.8"
    assert event.normalized_fields["proto"] == "udp"


def test_to_dict_is_compatible_with_event_repository():
    event = NormalizedEvent(
        source_type="suricata",
        event_type="alert",
        timestamp="2026-12-05T10:00:00Z",
        severity="high",
        source_ip="10.0.0.5",
        destination_ip="8.8.8.8",
        raw_event={"test": True},
    )

    data = event.to_dict()

    expected_fields = {
        "event_id",
        "fingerprint",
        "source_id",
        "import_id",
        "source_type",
        "event_type",
        "timestamp",
        "severity",
        "source_ip",
        "destination_ip",
        "source_port",
        "destination_port",
        "protocol",
        "hostname",
        "username",
        "description",
        "raw_event",
        "normalized_fields",
    }

    assert expected_fields.issubset(data.keys())
    assert isinstance(data["timestamp"], str)
    assert isinstance(data["raw_event"], dict)
