"""Tests de la couche de stockage SQLite : migrations, événements, investigations, alertes, audit, import legacy."""

import sqlite3
import threading
from datetime import datetime, timedelta, timezone

import orjson
import pytest

from threat_hunting.storage import (AlertFilters, Database, DuplicateInvestigation, EventFilters, MigrationError,
                                    current_version, import_legacy_investigations, migrate, open_storage)
from threat_hunting.storage.migrations import MIGRATIONS, Migration


@pytest.fixture
def st(tmp_path):
    s = open_storage(tmp_path)
    yield s
    s.db.close_all()


def ev(i=0, **kw):
    base = {"source_type": "suricata", "event_type": "alert", "timestamp": datetime(2026, 1, 1, 12, 0, i % 60, tzinfo=timezone.utc),
            "severity": "high", "source_ip": "10.0.0.5", "destination_ip": "45.33.32.156", "destination_port": 443,
            "description": f"evt {i}", "raw_event": {"n": i}, "fingerprint": f"fp-{i}"}
    base.update(kw)
    return base


#  migrations 
def test_migrate_creates_schema_and_is_idempotent(tmp_path):
    db = Database(tmp_path / "a.db")
    assert migrate(db) == len(MIGRATIONS) and migrate(db) == len(MIGRATIONS)
    tables = {r[0] for r in db.read().execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"sources", "events", "collection_runs", "investigations", "alerts", "audit_logs",
            "investigation_evidence", "pcap_files", "imports"} <= tables
    assert db.read().execute("PRAGMA foreign_keys").fetchone()[0] == 1


def test_failed_migration_rolls_back_and_keeps_backup(tmp_path):
    db = Database(tmp_path / "b.db")
    migrate(db)
    bad = Migration(99, "bad", "CREATE TABLE ok_table(x INTEGER); INSERT INTO table_that_does_not_exist VALUES (1);")
    with pytest.raises(MigrationError):
        migrate(db, MIGRATIONS + [bad])
    assert current_version(db) == 2
    assert not db.read().execute("SELECT 1 FROM sqlite_master WHERE name='ok_table'").fetchone()
    assert (tmp_path / "b.db.bak-v2").exists()


def test_memory_db_rejected(tmp_path):
    with pytest.raises(ValueError):
        Database(":memory:")


#  événements 
def test_insert_dedup_and_repeated_import(st):
    r1 = st.events.insert_many([ev(1), ev(2), ev(2)])
    assert (r1.inserted, r1.duplicates) == (2, 1)
    r2 = st.events.insert_many([ev(1), ev(2), ev(3)])         # ré-import
    assert (r2.inserted, r2.duplicates) == (1, 2)
    assert st.events.count() == 3


def test_distinct_events_sharing_ips_are_kept(st):
    st.events.insert_many([ev(1, raw_event={"a": 1}, fingerprint=None), ev(2, raw_event={"a": 2}, fingerprint=None)])
    assert st.events.count() == 2


def test_fallback_fingerprint_dedups_identical_raw_and_separates_sources(st):
    a = ev(1, fingerprint=None, raw_event={"x": 1})
    st.events.insert_many([a, dict(a)])
    assert st.events.count() == 1
    s1 = st.sources.create("s1", "wazuh")
    st.events.insert_many([dict(a)], source_id=s1["id"])       # même contenu, autre source : distinct
    assert st.events.count() == 2


def test_missing_timestamp_and_unknown_fields_are_stored_safely(st):
    st.events.insert_many([{"raw_event": "ligne syslog brute", "fingerprint": "x1", "source_port": "abc"}])
    items, total = st.events.query()
    e = items[0]
    assert total == 1 and e["timestamp"] is None and e["source_type"] == "unknown"
    assert e["event_type"] == "unknown" and e["source_port"] is None and e["raw_event"] == "ligne syslog brute"


def test_raw_event_and_normalized_fields_roundtrip(st):
    st.events.insert_many([ev(1, raw_event={"vendor": {"deep": [1, 2]}}, normalized_fields={"rule_id": "5710"})])
    e = st.events.query()[0][0]
    assert e["raw_event"] == {"vendor": {"deep": [1, 2]}} and e["normalized_fields"] == {"rule_id": "5710"}
    assert st.events.get(e["id"])["fingerprint"] == "fp-1"


def test_query_filters_time_range_pagination_and_order(st):
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    st.events.insert_many([ev(i, timestamp=base + timedelta(minutes=i), source_ip=f"10.0.0.{i % 2}") for i in range(10)])
    st.events.insert_many([ev(99, timestamp=None, fingerprint="nots")])
    items, total = st.events.query(EventFilters(start=base + timedelta(minutes=2), end=base + timedelta(minutes=6)))
    assert total == 4 and [i["description"] for i in items] == ["evt 5", "evt 4", "evt 3", "evt 2"]
    page, total = st.events.query(EventFilters(source_ip="10.0.0.0"), limit=2, offset=2)
    assert total == 5 and len(page) == 2
    assert st.events.query(EventFilters(ip="45.33.32.156"))[1] == 11
    assert st.events.query(EventFilters(text="evt_9"))[1] == 0         # '_' échappé, pas un joker
    assert st.events.query(newest_first=True)[0][-1]["timestamp"] is None   # sans horodatage en dernier
    assert st.events.count_by("severity") == {"high": 11}
    with pytest.raises(ValueError):
        st.events.count_by("raw_event; DROP TABLE events")


def test_sql_injection_in_filters_is_harmless(st):
    st.events.insert_many([ev(1)])
    assert st.events.query(EventFilters(hostname="x' OR '1'='1"))[1] == 0
    assert st.events.count() == 1


def test_concurrent_inserts_from_many_threads(st):
    errors = []

    def work(t):
        try:
            for k in range(5):
                st.events.insert_many([ev(t * 1000 + k * 20 + j, fingerprint=f"t{t}-{k}-{j}") for j in range(20)])
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=work, args=(t,)) for t in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert not errors and st.events.count() == 8 * 5 * 20


def test_transaction_rollback_and_nesting(st):
    with pytest.raises(RuntimeError):
        with st.db.transaction() as c:
            c.execute("INSERT INTO app_meta VALUES ('k','v')")
            raise RuntimeError("boom")
    assert st.db.read().execute("SELECT COUNT(*) FROM app_meta WHERE key='k'").fetchone()[0] == 0
    with st.db.transaction() as c:
        c.execute("INSERT INTO app_meta VALUES ('outer','1')")
        with pytest.raises(RuntimeError):
            with st.db.transaction() as c2:
                c2.execute("INSERT INTO app_meta VALUES ('inner','1')")
                raise RuntimeError("inner")
    keys = {r[0] for r in st.db.read().execute("SELECT key FROM app_meta")}
    assert "outer" in keys and "inner" not in keys


#  sources, collecte 
def test_sources_crud_checkpoint_health_and_secret_rejection(st):
    s = st.sources.create("wazuh-prod", "wazuh", {"url": "https://w:9200", "password_env": "WAZUH_PASSWORD"})
    assert s["status"] == "unknown" and s["enabled"]
    with pytest.raises(ValueError):
        st.sources.create("bad", "wazuh", {"password": "hunter2"})
    with pytest.raises(ValueError):
        st.sources.create("wazuh-prod", "wazuh")                       # nom déjà pris
    st.sources.update_checkpoint(s["id"], {"last_ts": "2026-01-01T00:00:00+00:00"})
    assert st.sources.get_checkpoint(s["id"]) == {"last_ts": "2026-01-01T00:00:00+00:00"}
    st.sources.set_health(s["id"], "healthy", success=True)
    got = st.sources.get(s["id"])
    assert got["status"] == "healthy" and got["last_success_at"]
    st.sources.set_health(s["id"], "error", error="timeout")
    got = st.sources.get(s["id"])
    assert got["last_error"] == "timeout" and got["last_success_at"]    # le dernier succès est conservé
    assert st.sources.update(s["id"], enabled=False)["status"] == "disabled"
    assert st.sources.list(enabled_only=True) == []


def test_runs_lifecycle_and_stale_recovery(st):
    s = st.sources.create("z", "zeek")
    rid = st.runs.start(s["id"], {"offset": 0})
    assert st.runs.has_running(s["id"])
    st.runs.finish(rid, "success", fetched=10, new=7, duplicates=3, checkpoint_after={"offset": 10})
    runs, total = st.runs.list(s["id"])
    assert total == 1 and runs[0]["events_new"] == 7 and runs[0]["checkpoint_after"] == {"offset": 10}
    rid2 = st.runs.start(s["id"])
    assert st.runs.fail_stale(older_than_seconds=-1) == 1
    assert st.runs.list(status="failed")[0][0]["id"] == rid2
    with pytest.raises(ValueError):
        st.runs.finish(rid2, "bogus")


def test_deleting_source_keeps_events(st):
    s = st.sources.create("tmp", "suricata")
    st.events.insert_many([ev(1)], source_id=s["id"])
    st.runs.start(s["id"])
    assert st.sources.delete(s["id"])
    assert st.events.count() == 1 and st.events.query()[0][0]["source_id"] is None
    assert st.runs.list()[1] == 0


def test_files_metadata(st):
    imp = st.files.add_import("../../etc/passwd.json", "imports/ab12.json", 10, "sha")
    st.files.finish_import(imp["id"], "parsed", 5, 4, "wazuh_json")
    assert st.files.get_import(imp["id"])["detected_format"] == "wazuh_json"
    p = st.files.add_pcap("c.pcap", "pcaps/x.pcap", 100, sha256="abc", fmt="pcap", capture_source="tcpdump")
    assert st.files.find_pcap_by_sha256("abc")["id"] == p["id"]


#  investigations / alertes 
REPORT = {"highest_severity": "medium", "confidence": "high", "recommendations": ["Vérifier l'hôte."],
          "suspicious_behaviors": [{"behavior": "beaconing"}],
          "alerts": [{"rule": "possible_beaconing", "behavior": "beaconing", "severity": "medium", "description": "d"},
                     {"rule": "dns_tunnel", "behavior": "dns", "severity": "high"}]}


def test_investigation_lifecycle_matches_legacy_shape(st):
    rec = st.investigations.create("proactive_hunting", {"type": "pcap"}, ["zeek", "supervisor"], "aaaaaaaaaaaa")
    assert set(rec) == {"id", "mode", "status", "source", "created_at", "updated_at", "current_step", "steps",
                        "alert_count", "highest_severity", "behaviors", "confidence", "error"}
    st.investigations.set_status("aaaaaaaaaaaa", "running")
    st.investigations.set_step("aaaaaaaaaaaa", "zeek", "running")
    assert st.investigations.get("aaaaaaaaaaaa")["current_step"] == "zeek"
    st.investigations.complete("aaaaaaaaaaaa", REPORT)
    done = st.investigations.get("aaaaaaaaaaaa", with_report=True)
    assert done["status"] == "completed" and done["alert_count"] == 2 and done["behaviors"] == ["beaconing"]
    assert all(s["status"] == "done" for s in done["steps"]) and done["report"] == REPORT


def test_complete_materializes_alerts_and_alert_status(st):
    st.investigations.create("alert_triggered", {}, ["x"], "bbbbbbbbbbbb")
    st.investigations.complete("bbbbbbbbbbbb", REPORT)
    items, total = st.alerts.list(AlertFilters(severity="high"))
    assert total == 1 and items[0]["title"] == "dns_tunnel" and items[0]["recommended_steps"] == ["Vérifier l'hôte."]
    assert st.alerts.set_status(items[0]["id"], "acknowledged")["status"] == "acknowledged"
    assert st.alerts.list(AlertFilters(status="open"))[1] == 1
    with pytest.raises(ValueError):
        st.alerts.set_status(items[0]["id"], "nope")
    assert st.alerts.severity_distribution() == {"medium": 1, "high": 1}


def test_mark_all_alerts_read_is_persistent_and_idempotent(st):
    st.investigations.create("alert_triggered", {}, ["x"], "abababababab")
    st.investigations.complete("abababababab", REPORT)
    assert st.alerts.count_unread() == 2
    assert st.alerts.mark_all_read() == 2
    assert st.alerts.count_unread() == 0
    assert st.alerts.mark_all_read() == 0
    rows, _ = st.alerts.list(AlertFilters(is_read=True))
    assert len(rows) == 2 and all(row["read_at"] for row in rows)


def test_fail_and_delete_cascade(st):
    st.investigations.create("m", {}, ["a"], "cccccccccccc")
    st.investigations.set_step("cccccccccccc", "a", "running")
    st.investigations.fail("cccccccccccc", "x" * 900)
    f = st.investigations.get("cccccccccccc")
    assert f["status"] == "failed" and len(f["error"]) == 500 and f["steps"][0]["status"] == "failed"
    st.investigations.create("m", {}, ["a"], "dddddddddddd")
    st.investigations.complete("dddddddddddd", REPORT)
    st.investigations.add_evidence("dddddddddddd", "pcap", ref="none", summary="Aucun PCAP disponible")
    assert st.investigations.delete("dddddddddddd") and not st.investigations.delete("dddddddddddd")
    assert st.alerts.list()[1] == 0 and st.investigations.list_evidence("dddddddddddd") == []


def test_active_dedup_key_blocks_duplicates_until_finished(st):
    a = st.investigations.create("m", {}, ["a"], dedup_key="ip:10.0.0.5|beacon")
    with pytest.raises(DuplicateInvestigation) as ei:
        st.investigations.create("m", {}, ["a"], dedup_key="ip:10.0.0.5|beacon")
    assert ei.value.existing_id == a["id"]
    st.investigations.complete(a["id"], {"alerts": []})
    assert st.investigations.create("m", {}, ["a"], dedup_key="ip:10.0.0.5|beacon")["status"] == "queued"


def test_list_page_filters(st):
    for i in range(5):
        st.investigations.create("on_demand" if i % 2 else "alert_triggered", {}, ["a"], f"{i:012x}")
    items, total = st.investigations.list_page(mode="on_demand", limit=1)
    assert total == 2 and len(items) == 1


def test_evidence_links_event(st):
    st.events.insert_many([ev(1)])
    eid = st.events.query()[0][0]["id"]
    st.investigations.create("m", {}, ["a"], "eeeeeeeeeeee")
    st.investigations.add_evidence("eeeeeeeeeeee", "event", event_id=eid, data={"why": "même IP"})
    assert st.investigations.list_evidence("eeeeeeeeeeee")[0]["data"] == {"why": "même IP"}


#  audit 
def test_audit_append_only_and_redaction(st):
    st.audit.record("api-key:ab12", "source.create", "source", "s1", {"name": "w", "password": "hunter2", "nested": {"api_key": "k"}}, "127.0.0.1")
    items, total = st.audit.list(action="source.create")
    assert total == 1 and items[0]["details"]["password"] == "***" and items[0]["details"]["nested"]["api_key"] == "***"
    with pytest.raises(sqlite3.DatabaseError):
        with st.db.transaction() as c:
            c.execute("UPDATE audit_logs SET actor='x'")


#  import legacy 
def _legacy(tmp_path, n=2):
    d = tmp_path / "investigations"
    d.mkdir()
    for i in range(n):
        inv = f"{i + 1:012x}"
        meta = {"id": inv, "mode": "proactive_hunting", "status": "completed", "source": {"type": "pcap"},
                "created_at": f"2026-01-0{i + 1}T10:00:00+00:00", "updated_at": f"2026-01-0{i + 1}T10:05:00+00:00",
                "current_step": None, "steps": [{"name": "zeek", "status": "done", "started_at": None, "finished_at": None}],
                "alert_count": 2, "highest_severity": "medium", "behaviors": ["beaconing"], "confidence": "high", "error": None}
        (d / f"{inv}.json").write_bytes(orjson.dumps(meta))
        (d / f"{inv}.report.json").write_bytes(orjson.dumps(REPORT))
    return d


def test_legacy_import_preserves_data_and_files(tmp_path):
    d = _legacy(tmp_path)
    s = open_storage(tmp_path)
    got = s.investigations.get("000000000001", with_report=True)
    assert got["created_at"] == "2026-01-01T10:00:00+00:00" and got["report"] == REPORT
    assert s.alerts.list()[1] == 4 and len(s.investigations.list()) == 2
    assert len(list(d.glob("*.json"))) == 4                                # JSON intacts
    assert s.audit.list(action="legacy_import")[1] == 1
    s.db.close_all()


def test_legacy_import_runs_once_so_deleted_items_stay_deleted(tmp_path):
    _legacy(tmp_path)
    s = open_storage(tmp_path)
    s.investigations.delete("000000000001")
    s.db.close_all()
    s2 = open_storage(tmp_path)
    assert s2.investigations.get("000000000001") is None
    assert import_legacy_investigations(s2.db, tmp_path / "investigations").already_done
    forced = import_legacy_investigations(s2.db, tmp_path / "investigations", force=True)
    assert forced.imported == 1 and forced.skipped_existing == 1            # idempotent
    s2.db.close_all()


def test_legacy_import_skips_corrupt_and_hostile_files(tmp_path):
    d = _legacy(tmp_path, 1)
    (d / "ffffffffffff.json").write_text("{pas du json")
    (d / "..evil.json").write_text("{}")
    (d / "UPPERCASE123.json").write_text("{}")
    running = orjson.loads((d / "000000000001.json").read_bytes())
    running.update(id="abcabcabcabc", status="running")
    (d / "abcabcabcabc.json").write_bytes(orjson.dumps(running))
    s = open_storage(tmp_path, db_path=tmp_path / "x" / "other.db")
    assert s.investigations.get("000000000001") and len(s.investigations.list()) == 2
    stale = s.investigations.get("abcabcabcabc")
    assert stale["status"] == "failed" and "interrompue" in stale["error"]
    s.db.close_all()


def test_legacy_import_without_directory(tmp_path):
    s = open_storage(tmp_path)
    assert s.investigations.list() == []
    s.db.close_all()


def test_syslog_udp_duplicate_endpoint_is_rejected(st):
    first = st.sources.create("UDP Principal", "syslog", {"protocol": "udp", "port": 5514})
    assert first["config"]["host"] == "127.0.0.1"

    with pytest.raises(ValueError, match="UDP Principal"):
        st.sources.create("UDP Doublon", "syslog", {"protocol": "udp", "host": "127.0.0.1", "port": 5514})


def test_syslog_tcp_duplicate_endpoint_is_rejected(st):
    st.sources.create("TCP Principal", "syslog", {"protocol": "tcp", "host": "127.0.0.1", "port": 5514})

    with pytest.raises(ValueError, match="TCP Principal"):
        st.sources.create("TCP Doublon", "syslog", {"protocol": "tcp", "host": "127.0.0.1", "port": 5514})


def test_syslog_tcp_udp_same_port_is_allowed(st):
    tcp = st.sources.create("TCP 5514", "syslog", {"protocol": "tcp", "host": "127.0.0.1", "port": 5514})
    udp = st.sources.create("UDP 5514", "syslog", {"protocol": "udp", "host": "127.0.0.1", "port": 5514})
    assert tcp["id"] != udp["id"]


def test_syslog_different_hosts_same_port_are_allowed(st):
    first = st.sources.create("Host Loopback", "syslog", {"protocol": "udp", "host": "127.0.0.1", "port": 5514})
    second = st.sources.create("Host LAN", "syslog", {"protocol": "udp", "host": "192.168.1.10", "port": 5514})
    assert first["config"]["host"] == "127.0.0.1"
    assert second["config"]["host"] == "192.168.1.10"


def test_syslog_wildcard_and_specific_host_conflict(st):
    wildcard = st.sources.create("Wildcard UDP", "syslog", {"protocol": "udp", "host": "0.0.0.0", "port": 5514})
    assert wildcard["config"]["host"] == "0.0.0.0"

    with pytest.raises(ValueError, match="Wildcard UDP"):
        st.sources.create("UDP Spécifique", "syslog", {"protocol": "udp", "host": "127.0.0.1", "port": 5514})


def test_refused_syslog_creation_is_not_persisted(st):
    st.sources.create("UDP Existant", "syslog", {"protocol": "udp", "host": "127.0.0.1", "port": 5514})
    before = len(st.sources.list())

    with pytest.raises(ValueError):
        st.sources.create("UDP Rejetée", "syslog", {"protocol": "udp", "host": "127.0.0.1", "port": 5514})

    after = len(st.sources.list())
    assert after == before
    assert st.sources.get(next(s["id"] for s in st.sources.list() if s["name"] == "UDP Existant")) is not None
    assert all(s["name"] != "UDP Rejetée" for s in st.sources.list())


def test_syslog_update_cannot_move_to_existing_endpoint(st):
    first = st.sources.create("UDP Un", "syslog", {"protocol": "udp", "host": "127.0.0.1", "port": 5514})
    second = st.sources.create("UDP Deux", "syslog", {"protocol": "udp", "host": "127.0.0.1", "port": 5515})

    with pytest.raises(ValueError, match="UDP Un"):
        st.sources.update(second["id"], config={"protocol": "udp", "host": "127.0.0.1", "port": 5514})

    unchanged = st.sources.get(second["id"])
    assert unchanged["config"] == second["config"]
    assert first["id"] != unchanged["id"]
