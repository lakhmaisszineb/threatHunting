import json

import pytest
import requests
from fastapi.testclient import TestClient

from threat_hunting import config
from threat_hunting.agents import ioc_cti, mitre
from threat_hunting.api.app import create_app
from threat_hunting.core.graph import AGENT_ORDER, run_investigation
from threat_hunting.tools.wazuh import (WazuhClient, WazuhError, normalize_alert,
                                        parse_alert_documents, severity_from_level)

PCAP = bytes.fromhex("d4c3b2a1") + b"\x00" * 40


class InlineExecutor:
    def submit(self, fn, *a, **kw):
        fn(*a, **kw)


def fake_zeek(scenario="beacon"):
    def run(pcap, out_dir, *_):
        out_dir.mkdir(parents=True, exist_ok=True)
        if scenario == "fail":
            from threat_hunting.core.zeek_runner import ZeekError
            raise ZeekError("Zeek introuvable. Installez-le ou définissez ZEEK_BIN dans .env.")
        rows = [{"ts": 1000 + 60 * i, "id.orig_h": "10.0.0.5", "id.resp_h": "93.184.216.34", "id.resp_p": 443,
                 "proto": "tcp", "conn_state": "SF"} for i in range(20)]
        (out_dir / "conn.log").write_text("\n".join(json.dumps(r) for r in rows))
        return out_dir
    return run


WAZUH_DOC = {"_id": "abc1", "_source": {
    "timestamp": "2026-11-30T10:00:00.000+0000", "id": "1700000000.1",
    "rule": {"id": "5710", "level": 10, "description": "sshd: attempt to login using a non-existent user",
             "groups": ["syslog", "sshd"], "mitre": {"id": ["T1110"]}},
    "agent": {"id": "001", "name": "srv-web"}, "data": {"srcip": "93.184.216.34", "dstip": "10.0.0.5", "srcport": "4444"},
    "full_log": "Failed password for invalid user"}}


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    monkeypatch.setattr(mitre, "_get_index", lambda: {})
    monkeypatch.setattr(ioc_cti, "_default_provider", lambda: None)


def make_client(tmp_path, scenario="beacon", wazuh=None, **kw):
    app = create_app(tmp_path, zeek_runner=fake_zeek(scenario), wazuh_factory=lambda: wazuh,
                     executor=InlineExecutor(), **kw)
    return TestClient(app)


def upload(c, data=PCAP, name="t.pcap"):
    return c.post("/api/investigations/pcap", files={"file": (name, data)})


# ---------- Wazuh : normalisation et client ----------
def test_severity_mapping():
    assert [severity_from_level(l) for l in (0, 6, 7, 11, 12, 14, 15)] == ["low", "low", "medium", "medium", "high", "high", "critical"]


def test_normalize_alert_from_indexer_hit():
    a = normalize_alert(WAZUH_DOC)
    assert a["rule"] == "wazuh_5710" and a["severity"] == "medium" and a["src_ip"] == "93.184.216.34"
    assert a["evidence"]["agent"]["name"] == "srv-web" and a["behavior"] == "siem_alert" and a["limitations"]


def test_normalize_rejects_garbage_and_bad_ips():
    assert normalize_alert("x") is None and normalize_alert({"rule": {}}) is None
    bad = {"rule": {"id": "1", "level": 3}, "data": {"srcip": "not-an-ip"}}
    assert normalize_alert(bad)["src_ip"] is None


def test_parse_ndjson_array_and_search_response():
    nd = "\n".join([json.dumps(WAZUH_DOC["_source"]), "garbage", json.dumps(WAZUH_DOC["_source"])])
    alerts, skipped = parse_alert_documents(nd)
    assert len(alerts) == 2 and skipped == 1
    assert len(parse_alert_documents(json.dumps([WAZUH_DOC]))[0]) == 1
    assert len(parse_alert_documents(json.dumps({"hits": {"hits": [WAZUH_DOC]}}))[0]) == 1


class FakeResp:
    def __init__(self, code=200, body=None, bad_json=False):
        self.status_code, self._b, self._bad = code, body or {}, bad_json

    def json(self):
        if self._bad:
            raise ValueError("no json")
        return self._b


class FakeSession:
    def __init__(self, resp):
        self.resp, self.calls = resp, []

    def request(self, method, url, **kw):
        self.calls.append((method, url, kw))
        if isinstance(self.resp, Exception):
            raise self.resp
        return self.resp


def wz(resp):
    return WazuhClient("https://idx:9200/", "admin", "S3cret!", session=FakeSession(resp))


def test_wazuh_fetch_builds_query_and_normalizes():
    c = wz(FakeResp(200, {"hits": {"hits": [WAZUH_DOC]}}))
    alerts = c.fetch_alerts(limit=500, min_level=7, hours=12)
    method, url, kw = c.session.calls[0]
    assert (method, url) == ("POST", "https://idx:9200/wazuh-alerts-*/_search") and kw["auth"] == ("admin", "S3cret!")
    assert kw["json"]["size"] == 200 and kw["json"]["query"]["bool"]["filter"][0] == {"range": {"rule.level": {"gte": 7}}}
    assert kw["json"]["query"]["bool"]["filter"][1]["range"]["timestamp"]["gte"] == "now-12h" and len(alerts) == 1


@pytest.mark.parametrize("resp,kind", [
    (FakeResp(401), "auth_error"), (FakeResp(404), "index_not_found"), (FakeResp(500), "http_error"),
    (FakeResp(200, bad_json=True), "bad_response"), (FakeResp(200, {"x": 1}), "bad_response"),
    (requests.exceptions.SSLError("cert"), "tls_error"), (requests.exceptions.ConnectTimeout(), "timeout"),
    (requests.exceptions.ConnectionError("S3cret!"), "unreachable"),
])
def test_wazuh_errors_are_typed_and_never_leak_password(resp, kind):
    with pytest.raises(WazuhError) as e:
        wz(resp).fetch_alerts()
    assert e.value.kind == kind and "S3cret!" not in str(e.value)


# ---------- Progression du graphe ----------
def test_graph_progress_order():
    events = []
    run_investigation({"zeek": {}}, [], on_progress=lambda s, st: events.append((s, st)))
    assert [s for s, st in events if st == "done"] == AGENT_ORDER
    assert events[0] == ("hypothesis_agent", "running")


# ---------- API : Mode B ----------
def test_health_and_settings_expose_no_secret(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "VIRUSTOTAL_API_KEY", "VT-SECRET-KEY")
    monkeypatch.setattr(config, "SIEM_URL", "https://user:PASSW0RD@wazuh.local:9200")
    monkeypatch.setattr(config, "SIEM_USER", "admin")
    monkeypatch.setattr(config, "SIEM_PASSWORD", "PASSW0RD")
    c = make_client(tmp_path)
    assert c.get("/api/health").json()["status"] == "ok"
    body = c.get("/api/settings").text
    assert "VT-SECRET-KEY" not in body and "PASSW0RD" not in body
    s = c.get("/api/settings").json()
    assert s["cti"]["virustotal_configured"] is True and s["wazuh"]["configured"] is True and s["wazuh"]["host"] == "wazuh.local:9200"


def test_upload_invalid_and_oversize(tmp_path):
    c = make_client(tmp_path)
    r = upload(c, b"this is definitely not a pcap file at all.....")
    assert r.status_code == 400 and not list((tmp_path / "pcaps").glob("*.pcap"))   # fichier rejeté supprimé
    c2 = make_client(tmp_path / "b", max_pcap_mb=1)
    assert upload(c2, PCAP + b"\x00" * (2 * 1024 * 1024)).status_code == 413


def test_mode_b_end_to_end(tmp_path):
    c = make_client(tmp_path)
    r = upload(c, name="../../evil name.pcap")
    assert r.status_code == 202
    inv = c.get(f"/api/investigations/{r.json()['id']}").json()
    assert inv["status"] == "completed" and inv["mode"] == "proactive_hunting"
    assert inv["source"]["file"] == "evil name.pcap"                    # chemin neutralisé
    assert all(s["status"] == "done" for s in inv["steps"]) and [s["name"] for s in inv["steps"]][:4] == ["validate_pcap", "zeek", "parse", "detect"]
    assert "beaconing" in inv["behaviors"] and inv["report"]["meta"]["mode"] == "proactive_hunting"
    pdf = c.get(f"/api/investigations/{inv['id']}/report.pdf")
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF")


def test_mode_b_failure_is_reported_not_raised(tmp_path):
    c = make_client(tmp_path, scenario="fail")
    inv = c.get(f"/api/investigations/{upload(c).json()['id']}").json()
    assert inv["status"] == "failed" and "Zeek introuvable" in inv["error"]
    assert any(s["status"] == "failed" and s["name"] == "zeek" for s in inv["steps"])
    assert c.get(f"/api/investigations/{inv['id']}/report.pdf").status_code == 409


def test_list_filters_stats_alerts_and_delete(tmp_path):
    c = make_client(tmp_path)
    a, b = upload(c, name="alpha.pcap").json()["id"], upload(c, name="beta.pcap").json()["id"]
    assert c.get("/api/investigations").json()["total"] == 2
    assert [i["id"] for i in c.get("/api/investigations?q=alpha").json()["items"]] == [a]
    assert c.get("/api/investigations?mode=alert_triggered").json()["total"] == 0
    assert c.get("/api/investigations?status=completed&severity=medium").json()["total"] == 2
    st = c.get("/api/stats").json()
    assert st["total_investigations"] == 2 and st["by_mode"] == {"proactive_hunting": 2}
    assert st["behavior_distribution"]["beaconing"] == 2 and len(st["investigations_per_day"]) == 7
    assert c.get("/api/alerts?behavior=beaconing").json()["total"] == 2
    assert c.delete(f"/api/investigations/{b}").status_code == 204
    assert c.get(f"/api/investigations/{b}").status_code == 404
    assert not (tmp_path / "zeek_logs" / b).exists() and not (tmp_path / "pcaps" / f"{b}.pcap").exists()


def test_invalid_ids_are_rejected(tmp_path):
    c = make_client(tmp_path)
    for bad in ("zzz", "..%2F..%2Fetc", "ABCDEF123456"):
        assert c.get(f"/api/investigations/{bad}").status_code == 404
        assert c.delete(f"/api/investigations/{bad}").status_code == 404


# ---------- Réglages de détection ----------
def test_detection_settings_validation_and_effect(tmp_path):
    c = make_client(tmp_path)
    assert c.put("/api/settings/detection", json={"values": {"nope": 1}}).status_code == 422
    assert c.put("/api/settings/detection", json={"values": {"beacon_min_events": "x"}}).status_code == 422
    assert c.put("/api/settings/detection", json={"values": {"beacon_max_cv": 5}}).status_code == 422
    assert c.put("/api/settings/detection", json={"values": {"beacon_min_events": 30}}).status_code == 200
    inv = c.get(f"/api/investigations/{upload(c).json()['id']}").json()
    assert "beaconing" not in inv["behaviors"]                             # 20 connexions < nouveau seuil de 30
    assert c.delete("/api/settings/detection").json()["effective"]["beacon_min_events"] == 8


# ---------- API : Mode A ----------
def test_wazuh_not_configured_is_409_and_mode_b_unaffected(tmp_path):
    c = make_client(tmp_path)
    assert c.get("/api/wazuh/status").json() == {"configured": False, "reachable": None, "error": None}
    r = c.get("/api/wazuh/alerts")
    assert r.status_code == 409 and r.json()["detail"]["kind"] == "not_configured"
    assert upload(c).status_code == 202                                    # Mode B indépendant de Wazuh


def test_wazuh_alerts_and_errors(tmp_path):
    ok = make_client(tmp_path, wazuh=wz(FakeResp(200, {"hits": {"hits": [WAZUH_DOC]}})))
    assert ok.get("/api/wazuh/alerts?min_level=5").json()["alerts"][0]["rule"] == "wazuh_5710"
    bad = make_client(tmp_path / "b", wazuh=wz(FakeResp(401)))
    r = bad.get("/api/wazuh/alerts")
    assert r.status_code == 503 and r.json()["detail"]["kind"] == "auth_error" and "S3cret" not in r.text
    st = bad.get("/api/wazuh/status").json()
    assert st["configured"] and st["reachable"] is False and st["error"]["kind"] == "auth_error"


def test_import_alerts_then_mode_a_with_zeek_context(tmp_path):
    c = make_client(tmp_path)
    ndjson = (json.dumps(WAZUH_DOC["_source"]) + "\n").encode()
    imp = c.post("/api/alerts/import", files={"alerts_file": ("alerts.json", ndjson)}).json()
    assert len(imp["alerts"]) == 1 and imp["skipped"] == 0
    assert c.post("/api/alerts/import", files={"alerts_file": ("x.json", b"garbage")}).status_code == 400

    # Mode A seul : pas de logs réseau -> incohérence signalée, jamais une preuve inventée
    r = c.post("/api/investigations/alerts", json={"alerts": imp["alerts"], "source_type": "import"})
    inv = c.get(f"/api/investigations/{r.json()['id']}").json()
    assert inv["status"] == "completed" and inv["mode"] == "alert_triggered"
    codes = {x["code"] for x in inv["report"]["consistency_checks"]}
    assert "alert_without_evidence" in codes and inv["report"]["meta"]["source"]["type"] == "import"

    # Mode A avec le contexte Zeek d'une investigation Mode B existante
    pcap_id = upload(c).json()["id"]
    alert = {**imp["alerts"][0], "src_ip": "10.0.0.5"}
    r2 = c.post("/api/investigations/alerts", json={"alerts": [alert], "zeek_job_id": pcap_id})
    inv2 = c.get(f"/api/investigations/{r2.json()['id']}").json()
    ev = inv2["report"]["network_analysis"]["analyses"][0]["evidence"]
    assert inv2["status"] == "completed" and ev["connection_count"] == 20


def test_mode_a_validation(tmp_path):
    c = make_client(tmp_path)
    ok_alert = {"rule": "wazuh_1", "src_ip": "10.0.0.5"}
    assert c.post("/api/investigations/alerts", json={"alerts": []}).status_code == 422
    assert c.post("/api/investigations/alerts", json={"alerts": [{"x": 1}]}).status_code == 422
    for bad in ("../etc", "abcdef123456"):
        assert c.post("/api/investigations/alerts", json={"alerts": [ok_alert], "zeek_job_id": bad}).status_code == 422
    assert c.post("/api/investigations/alerts", json={"alerts": [ok_alert], "source_type": "evil"}).status_code == 422


def test_alert_unread_count_and_mark_read_persisted(tmp_path):
    c = make_client(tmp_path)
    upload(c, name="read-state.pcap")
    first = c.get("/api/alerts").json()["items"][0]
    assert c.get("/api/alerts/unread-count").json()["unread"] >= 1
    assert c.get("/api/alerts?unread=true").json()["total"] >= 1

    r = c.patch(f"/api/alerts/{first['id']}/read")
    assert r.status_code == 200
    assert r.json()["is_read"] is True

    unread = c.get("/api/alerts?unread=true").json()
    assert all(item["id"] != first["id"] for item in unread["items"])