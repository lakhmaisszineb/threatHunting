
from datetime import datetime, timezone
import json

import pytest

from threat_hunting.storage import open_storage
from threat_hunting.connectors import (
    ConnectorBatch,
    FileImportConnector,
    IngestionError,
    IngestionService,
)


def create_service(tmp_path):
    storage = open_storage(tmp_path / "data", import_legacy=False)
    service = IngestionService(storage)

    source = service.register_source(
        name="Test Zeek",
        source_type="zeek",
    )

    return storage, service, source


def test_ingest_normalized_event(tmp_path):
    storage, service, source = create_service(tmp_path)

    record = {
        "source_type": "zeek",
        "event_type": "connection",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source_ip": "192.168.1.10",
        "destination_ip": "8.8.8.8",
        "protocol": "udp",
        "raw_event": {"uid": "test-001"},
    }

    batch = ConnectorBatch(
        source_id=source["id"],
        source_type="zeek",
        records=[record],
        collected_at=datetime.now(timezone.utc).isoformat(),
    )

    result = service.ingest_batch(batch)

    assert result.fetched == 1
    assert result.inserted == 1
    assert result.duplicates == 0
    assert storage.events.count() == 1

    storage.db.close_all()


def test_ingest_deduplicates_events(tmp_path):
    storage, service, source = create_service(tmp_path)

    record = {
        "source_type": "zeek",
        "event_type": "connection",
        "timestamp": "2025-01-01T00:00:00+00:00",
        "source_ip": "192.168.1.10",
        "destination_ip": "8.8.8.8",
        "raw_event": {"uid": "same-event"},
    }

    batch = ConnectorBatch(
        source_id=source["id"],
        source_type="zeek",
        records=[record],
        collected_at="2025-01-01T00:00:00+00:00",
    )

    first = service.ingest_batch(batch)
    second = service.ingest_batch(batch)

    assert first.inserted == 1
    assert second.inserted == 0
    assert second.duplicates == 1
    assert storage.events.count() == 1

    storage.db.close_all()


def test_unknown_source_is_rejected(tmp_path):
    storage = open_storage(
        tmp_path / "data",
        import_legacy=False,
    )
    service = IngestionService(storage)

    batch = ConnectorBatch(
        source_id="unknown-source",
        source_type="zeek",
        records=[],
        collected_at="2025-01-01T00:00:00+00:00",
    )

    with pytest.raises(IngestionError):
        service.ingest_batch(batch)

    storage.db.close_all()


def test_checkpoint_updated_after_success(tmp_path):
    storage, service, source = create_service(tmp_path)

    batch = ConnectorBatch(
        source_id=source["id"],
        source_type="zeek",
        records=[],
        collected_at="2025-01-01T00:00:00+00:00",
    )

    checkpoint = {"last_timestamp": "2025-01-01T00:00:00Z"}

    service.ingest_batch(
        batch,
        checkpoint_after=checkpoint,
    )

    assert storage.sources.get_checkpoint(source["id"]) == checkpoint

    storage.db.close_all()


def test_file_import_is_saved_in_sqlite(tmp_path):
    storage, service, source = create_service(tmp_path)

    file_path = tmp_path / "conn.log"

    zeek_record = {
        "ts": 1735689600,
        "id.orig_h": "192.168.1.10",
        "id.resp_h": "8.8.8.8",
        "id.orig_p": 50000,
        "id.resp_p": 53,
        "proto": "udp",
    }

    file_path.write_text(
        json.dumps(zeek_record) + "\n",
        encoding="utf-8",
    )

    connector = FileImportConnector(
        path=file_path,
        source_id=source["id"],
    )

    result = service.import_file(connector)

    assert result.fetched == 1
    assert result.inserted == 1
    assert result.duplicates == 0

    events, total_events = storage.events.query()

    assert total_events == 1
    assert events[0]["source_type"] == "zeek"
    assert events[0]["event_type"] == "connection"
    assert events[0]["source_ip"] == "192.168.1.10"
    assert events[0]["destination_ip"] == "8.8.8.8"
    assert events[0]["import_id"] is not None

    imports, total_imports = storage.files.list_imports()

    assert total_imports == 1
    assert imports[0]["filename"] == "conn.log"
    assert imports[0]["status"] == "parsed"
    assert imports[0]["events_total"] == 1
    assert imports[0]["events_new"] == 1

    storage.db.close_all()
