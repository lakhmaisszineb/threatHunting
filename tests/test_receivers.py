
import hashlib
import hmac

import pytest

from threat_hunting.receivers import (
    parse_syslog_message,
    verify_webhook_signature,
)


def test_parse_rfc3164():
    message = "<34>Oct 11 22:14:15 my-server sshd: Failed login"

    event = parse_syslog_message(message, "192.168.1.10")

    assert event["source_type"] == "syslog"
    assert event["event_type"] == "syslog_message"
    assert event["severity"] == "critical"
    assert event["hostname"] == "my-server"
    assert event["source_ip"] == "192.168.1.10"
    assert "Failed login" in event["description"]


def test_parse_rfc5424():
    message = (
        "<34>1 2026-12-05T10:00:00Z "
        "server01 sshd 1234 ID47 - Invalid password"
    )

    event = parse_syslog_message(message)

    assert event["hostname"] == "server01"
    assert event["severity"] == "critical"
    assert "Invalid password" in event["description"]


def test_parse_syslog_without_pri():
    event = parse_syslog_message("Application started")

    assert event["severity"] == "unknown"
    assert event["description"] == "Application started"


def test_reject_invalid_pri():
    with pytest.raises(ValueError):
        parse_syslog_message("<192>Invalid priority")


def test_reject_empty_message():
    with pytest.raises(ValueError):
        parse_syslog_message("   ")


def test_valid_webhook_signature():
    secret = "test-secret"
    body = b'{"event_type":"login","username":"admin"}'

    signature = "sha256=" + hmac.new(
        secret.encode(),
        body,
        hashlib.sha256,
    ).hexdigest()

    assert verify_webhook_signature(body, signature, secret)


def test_invalid_webhook_signature():
    assert not verify_webhook_signature(
        b'{"event":"test"}',
        "sha256=invalid",
        "secret",
    )


def test_missing_webhook_signature():
    assert not verify_webhook_signature(
        b'{"event":"test"}',
        None,
        "secret",
    )
