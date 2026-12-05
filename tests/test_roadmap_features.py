import json
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from threat_hunting import config
from threat_hunting.agents import ioc_cti, llm, mitre
from threat_hunting.agents.supervisor import supervisor_node
from threat_hunting.api.app import create_app
from threat_hunting.connectors import ConnectorBatch, FileImportConnector, IngestionService
from threat_hunting.core.correlator import EventCorrelator
from threat_hunting.core.detection_engine import DetectionEngine
from threat_hunting.core.detector import SimpleRuleDetector
from threat_hunting.core.event_model import NormalizedEvent
from threat_hunting.core.hunting import hunt_stored_events
from threat_hunting.core.parser_registry import create_default_registry
from threat_hunting.receivers import parse_syslog_message, verify_webhook_token
from threat_hunting.storage import open_storage
from threat_hunting.tools.local_ioc import LocalIOCFeedStore
from threat_hunting.tools.threatfox import ThreatFoxClient
from threat_hunting.tools.wazuh import WazuhClient


class InlineExecutor:
    def submit(self, fn, *a, **kw):
        fn(*a, **kw)


def test_normalized_event_validates_ip_and_protocol():
    ev = NormalizedEvent(
        source_type="zeek",
        event_type="connection",
        source_ip=" 192.168.1.5 ",
        destination_ip="2001:db8::1",
        protocol="TCP",
    )
    assert ev.source_ip == "192.168.1.5"
    assert ev.destination_ip == "2001:db8::1"
    assert ev.protocol == "tcp"

    with pytest.raises(ValueError):
        NormalizedEvent(source_type="zeek", event_type="connection", source_ip="999.999.1.1")


def test_parsers_csv_tsv_json_array_wazuh_and_syslog(tmp_path):
    reg = create_default_registry({"source_ip": "client", "destination_ip": "target"})

    # 1. Firewall CSV with custom mapping
    csv_path = tmp_path / "fw.csv"
    csv_path.write_text(
        "timestamp,client,target,dst_port,protocol,action\n"
        "2026-12-05T10:00:00Z,10.0.0.5,8.8.8.8,53,udp,blocked\n",
        encoding="utf-8",
    )
    assert reg.detect(csv_path).name == "firewall_csv"
    csv_events = list(reg.parse_file(csv_path))
    assert len(csv_events) == 1 and csv_events[0].source_ip == "10.0.0.5" and csv_events[0].destination_ip == "8.8.8.8"

    # 2. Zeek TSV
    tsv_path = tmp_path / "conn.log"
    tsv_path.write_text(
        "#separator \\x09\n"
        "#set_separator\t,\n"
        "#empty_field\t(empty)\n"
        "#unset_field\t-\n"
        "#fields\tts\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tconn_state\n"
        "#types\ttime\taddr\tport\taddr\tport\tstring\tstring\n"
        "1735689600.0\t10.0.0.2\t51234\t1.1.1.1\t443\ttcp\tSF\n",
        encoding="utf-8",
    )
    assert reg.detect(tsv_path).name == "zeek_tsv"
    tsv_events = list(reg.parse_file(tsv_path))
    assert len(tsv_events) == 1 and tsv_events[0].destination_port == 443

    # 3. JSON Array (Suricata)
    arr_path = tmp_path / "eve_array.json"
    arr_path.write_text(
        json.dumps([
            {"timestamp": "2026-12-05T10:00:00Z", "event_type": "dns", "src_ip": "10.0.0.5", "dest_ip": "8.8.8.8", "dns": {"rrname": "a.test"}},
            {"timestamp": "2026-12-05T10:01:00Z", "event_type": "http", "src_ip": "10.0.0.5", "dest_ip": "93.184.216.34", "http": {"hostname": "example.com", "http_method": "GET", "url": "/x"}},
        ]),
        encoding="utf-8",
    )
    assert reg.detect(arr_path).name == "suricata_eve"
    arr_events = list(reg.parse_file(arr_path))
    assert len(arr_events) == 2 and arr_events[1].hostname == "example.com"

    # 4. Wazuh export
    wz_path = tmp_path / "wazuh_alerts.json"
    wz_path.write_text(
        json.dumps([{"timestamp": "2026-12-05T10:00:00Z", "rule": {"id": "5710", "level": 10, "description": "SSH brute"}, "data": {"srcip": "1.2.3.4"}}]),
        encoding="utf-8",
    )
    assert reg.detect(wz_path).name == "wazuh_alerts"
    wz_events = list(reg.parse_file(wz_path))
    assert wz_events[0].source_type == "wazuh" and wz_events[0].source_ip == "1.2.3.4"

    # 5. Syslog text file
    sys_path = tmp_path / "messages.log"
    sys_path.write_text("<34>1 2026-12-05T10:00:00Z host1 sshd 100 ID1 [meta key=\"val\"] Failed login\n", encoding="utf-8")
    assert reg.detect(sys_path).name == "syslog_text"
    sys_events = list(reg.parse_file(sys_path))
    assert sys_events[0].normalized_fields["app_name"] == "sshd"
    assert sys_events[0].normalized_fields["structured_data"] == '[meta key="val"]'


def test_syslog_rfc5424_and_webhook_token():
    parsed = parse_syslog_message('<34>1 2026-12-05T10:00:00Z srv1 app 42 ID9 [ex@32473 a="1" b="2"] Alert msg')
    assert parsed["hostname"] == "srv1"
    assert parsed["description"] == "Alert msg"
    assert parsed["normalized_fields"]["app_name"] == "app"
    assert parsed["normalized_fields"]["structured_data"] == '[ex@32473 a="1" b="2"]'

    assert verify_webhook_token("Bearer secret-tok", None, "secret-tok")
    assert verify_webhook_token(None, "secret-tok", "secret-tok")
    assert not verify_webhook_token("Bearer wrong", None, "secret-tok")


def test_wazuh_pagination():
    class PagedSession:
        def __init__(self):
            self.calls = 0

        def request(self, method, url, **kw):
            self.calls += 1
            body = kw["json"]
            if self.calls == 1:
                hits = [{"_id": f"a{i}", "sort": [1000 - i], "_source": {"rule": {"id": "10", "level": 5}, "timestamp": "2026-12-05T10:00:00Z"}} for i in range(200)]
            else:
                assert body.get("search_after") == [1000 - 199]
                hits = [{"_id": "a200", "sort": [500], "_source": {"rule": {"id": "10", "level": 5}, "timestamp": "2026-12-05T09:00:00Z"}}]

            class R:
                status_code = 200
                def json(self_inner):
                    return {"hits": {"hits": hits}}
            return R()

    client = WazuhClient("https://idx:9200", "u", "p", session=PagedSession())
    alerts = client.fetch_alerts(limit=250)
    assert len(alerts) == 201 and client.session.calls == 2


def test_ingestion_error_isolation_and_retention(tmp_path):
    storage = open_storage(tmp_path / "db", import_legacy=False)
    svc = IngestionService(storage)
    src = svc.register_source("S1", "syslog")

    batch = ConnectorBatch(
        source_id=src["id"],
        source_type="syslog",
        records=[
            {"source_type": "syslog", "event_type": "syslog_message", "source_ip": "10.0.0.1", "raw_event": {"a": 1}},
            {"source_type": "syslog", "event_type": "syslog_message", "source_ip": "bad-ip", "raw_event": {"a": 2}},
            {"source_type": "syslog", "event_type": "syslog_message", "source_ip": "10.0.0.2", "raw_event": {"a": 3}},
        ],
        collected_at=datetime.now(timezone.utc).isoformat(),
    )
    res = svc.ingest_batch(batch)
    assert res.fetched == 3 and res.inserted == 2 and res.errors == 1
    assert storage.sources.get(src["id"])["status"] == "degraded"

    # Retention cleanup
    old_ts = (datetime.now(timezone.utc) - timedelta(days=45)).isoformat()
    with storage.db.transaction() as c:
        c.execute("UPDATE events SET ingested_at=? WHERE source_ip='10.0.0.1'", (old_ts,))
    cleaned = storage.cleanup_old_data(30)
    assert cleaned["events_deleted"] == 1
    assert storage.events.count() == 1
    storage.db.close_all()


def test_horizontal_host_scan_windowing_and_correlation():
    # Horizontal scan: 12 distinct hosts in 10 seconds -> detected
    conns = [
        {"ts": 1000 + i, "id.orig_h": "10.0.0.99", "id.resp_h": f"10.0.1.{i}", "id.resp_p": 22, "proto": "tcp", "conn_state": "REJ"}
        for i in range(12)
    ]
    alerts = SimpleRuleDetector({"host_scan_threshold": 10, "time_window_seconds": 60}).detect({"zeek": {"conn": conns}})
    assert any(a["rule"] == "possible_host_scan" for a in alerts)

    # Spread over 2 hours (> window_seconds=60) -> NOT triggered as burst/scan in 60s window
    spread_conns = [
        {"ts": 1000 + i * 600, "id.orig_h": "10.0.0.50", "id.resp_h": f"10.0.2.{i}", "id.resp_p": 22, "proto": "tcp", "conn_state": "SF"}
        for i in range(12)
    ]
    spread_alerts = SimpleRuleDetector({"host_scan_threshold": 10, "time_window_seconds": 60}).detect({"zeek": {"conn": spread_conns}})
    assert not any(a["rule"] == "possible_host_scan" for a in spread_alerts)

    # Correlator across time windows & domains
    corr = EventCorrelator().find_related(
        {"src_ip": "10.0.0.99", "timestamp": 1005, "evidence": {"parent_domain": "evil.test"}},
        {
            "zeek": {
                "conn": conns,
                "dns": [
                    {"ts": 1002, "id.orig_h": "10.0.0.99", "query": "sub.evil.test"},
                    {"ts": 5000, "id.orig_h": "10.0.0.99", "query": "late.evil.test"},
                ],
                "weird": [],
            }
        },
        window_seconds=60,
    )
    assert corr["summary"]["total_related_conn"] == 12
    assert corr["summary"]["total_related_dns"] == 1


def test_local_ioc_threatfox_hash_url_and_supervisor_categories(tmp_path, monkeypatch):
    feed = LocalIOCFeedStore(tmp_path / "ioc_feeds")
    entry = feed.add_entry("hash", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "malicious", "Empty test")
    assert feed.lookup("hash", entry["value"])["verdict"] == "malicious"

    class FakeTFSession:
        def post(self, url, **kw):
            class R:
                status_code = 200
                def json(self):
                    return {"query_status": "ok", "data": [{"confidence_level": 90, "malware_printable": "CobaltStrike"}]}
            return R()

    tf = ThreatFoxClient(session=FakeTFSession())
    res = tf.lookup("ip", "93.184.216.34")
    assert res["status"] == "enriched" and res["verdict"] == "malicious"

    monkeypatch.setattr(ioc_cti.config, "LOCAL_IOC_DIR", tmp_path / "ioc_feeds")
    monkeypatch.setattr(ioc_cti, "_default_provider", lambda: None)
    state = {
        "alerts": [{"rule": "possible_beaconing", "src_ip": "10.0.0.5", "dst_ip": "93.184.216.34", "confidence": "high"}],
        "normalized_data": {
            "zeek": {
                "conn": [{"id.orig_h": "10.0.0.5", "id.resp_h": "93.184.216.34"}],
                "http": [{"id.orig_h": "10.0.0.5", "host": "bad.test", "uri": "/payload.exe"}],
                "files": [{"id.orig_h": "10.0.0.5", "sha256": entry["value"]}],
            }
        },
    }
    ioc_out = ioc_cti.ioc_cti_agent(state)
    vals = {f["type"]: f for f in ioc_out["ioc_findings"]}
    assert "url" in vals and vals["hash"]["cti_status"] == "enriched"

    # Optional LLM failure never crashes
    monkeypatch.setattr(llm.config, "GROQ_API_KEY", "fake")
    monkeypatch.setattr(llm.config, "LLM_ENABLED", True)
    assert llm.generate_summary_note("hello") is None or isinstance(llm.generate_summary_note("hello"), str)

    sup = supervisor_node({
        **state,
        "hypotheses": [{"id": "H-001", "status": "open", "title": "Beacon", "rule": "possible_beaconing", "source_ip": "10.0.0.5"}],
        "network_analysis": {"analyses": [{"alert_rule": "possible_beaconing", "source_ip": "10.0.0.5", "evidence": {"connection_count": 1}}]},
        "ioc_findings": ioc_out["ioc_findings"],
        "mitre_mappings": [],
    })["final_report"]
    for key in ("confirmed_findings", "suspicious_observations", "unverified_hypotheses", "missing_evidence", "recommended_next_steps"):
        assert key in sup


def test_api_endpoints_sources_events_hunt_monitoring_intel_mitre(tmp_path, monkeypatch):
    monkeypatch.setattr(mitre, "_get_index", lambda: {
        "T1046": {"name": "Network Service Discovery", "tactics": ["discovery"], "description": "Scan services", "url": "https://attack.mitre.org/techniques/T1046", "references": []}
    })
    monkeypatch.setattr(ioc_cti, "_default_provider", lambda: None)

    app = create_app(tmp_path, executor=InlineExecutor())
    client = TestClient(app)

    # 1. File ingestion via API (CSV)
    csv_bytes = b"timestamp,src_ip,dst_ip,dst_port,protocol,action\n2026-12-05T10:00:00Z,10.0.0.5,93.184.216.34,4444,tcp,allowed\n"
    r_up = client.post("/api/ingestion/files", files={"file": ("fw.csv", csv_bytes, "text/csv")})
    assert r_up.status_code == 202 and r_up.json()["inserted"] == 1
    assert client.get("/api/imports").json()["total"] == 1
    assert client.get("/api/events").json()["total"] == 1

    # 2. Mode B On-Demand Hunt over stored telemetry
    r_hunt = client.post("/api/investigations/hunt", json={"ip": "10.0.0.5"})
    assert r_hunt.status_code == 202
    inv_id = r_hunt.json()["id"]
    inv = client.get(f"/api/investigations/{inv_id}").json()
    assert inv["status"] == "completed" and "suspicious_outbound" in inv["behaviors"]
    assert client.get(f"/api/investigations/{inv_id}/report.json").status_code == 200

    # 3. Alert status update
    alerts = client.get("/api/alerts").json()["items"]
    assert len(alerts) >= 1
    patch_r = client.patch(f"/api/alerts/{alerts[0]['id']}", json={"status": "acknowledged"})
    assert patch_r.status_code == 200 and patch_r.json()["status"] == "acknowledged"

    # 4. MITRE & Local IOC feeds
    assert client.get("/api/mitre/techniques?q=discovery").json()["total"] == 1
    assert client.get("/api/mitre/techniques/T1046").status_code == 200
    loc_r = client.post("/api/intel/local-feeds", json={"type": "ip", "value": "93.184.216.34", "verdict": "malicious", "description": "Test C2"})
    assert loc_r.status_code == 201
    assert client.get("/api/intel/local-feeds").json()["total"] == 1
    assert client.delete(f"/api/intel/local-feeds/{loc_r.json()['id']}").status_code == 204

    # 5. Mode C Monitoring tick & status
    mon_st = client.get("/api/monitoring/status").json()
    assert mon_st["running"] is False
    tick1 = client.post("/api/monitoring/tick").json()
    assert tick1["events_scanned"] == 1
    # Second tick scans 0 new events -> no duplicate triggers
    tick2 = client.post("/api/monitoring/tick").json()
    assert tick2["events_scanned"] == 0 and tick2["investigations_triggered"] == []

    # 6. Source test & cleanup
    sources = client.get("/api/sources").json()["items"]
    assert client.post(f"/api/sources/{sources[0]['id']}/test").status_code == 200
    assert client.post("/api/storage/cleanup", json={"retention_days": 30}).status_code == 200


def test_optional_api_key_enforcement(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "API_KEY", "super-secret-key")
    client = TestClient(create_app(tmp_path, executor=InlineExecutor()))

    assert client.get("/api/health").status_code == 200
    assert client.get("/api/settings").status_code == 401
    assert client.get("/api/settings", headers={"X-API-Key": "super-secret-key"}).status_code == 200
