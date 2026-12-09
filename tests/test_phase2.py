import os
from pathlib import Path

import orjson
import pytest
import requests

from threat_hunting.agents import ioc_cti, mitre
from threat_hunting.agents.supervisor import supervisor_node
from threat_hunting.core.detection_engine import DetectionEngine
from threat_hunting.core.graph import run_investigation
from threat_hunting.core.mitre_data import build_index, load_attack_index
from threat_hunting.core.rag import retrieve_knowledge
from threat_hunting.reporting.export import save_json, to_pdf_bytes
from threat_hunting.tools.virustotal import VirusTotalClient

EXT = "93.184.216.34"
INDEX = {
    "T1046": {"name": "Network Service Discovery", "tactics": ["discovery"], "url": "u1", "is_subtechnique": False, "stix_id": "a"},
    "T1595": {"name": "Active Scanning", "tactics": ["reconnaissance"], "url": "u2", "is_subtechnique": False, "stix_id": "b"},
    "T1071": {"name": "Application Layer Protocol", "tactics": ["command-and-control"], "url": "u3", "is_subtechnique": False, "stix_id": "c"},
    "T1071.004": {"name": "DNS", "tactics": ["command-and-control"], "url": "u4", "is_subtechnique": True, "stix_id": "d"},
    "T1572": {"name": "Protocol Tunneling", "tactics": ["command-and-control"], "url": "u5", "is_subtechnique": False, "stix_id": "e"},
}


@pytest.fixture
def with_index(monkeypatch):
    monkeypatch.setattr(mitre, "_get_index", lambda: INDEX)


def conn(ts, dst=EXT, port=443, src="10.0.0.5", **kw):
    return {"ts": ts, "id.orig_h": src, "id.resp_h": dst, "id.resp_p": port, "proto": "tcp", "conn_state": "SF", **kw}


# ---------- MITRE ----------
def test_build_index_filters_revoked_and_deprecated(tmp_path):
    def ap(tid, **extra):
        return {"type": "attack-pattern", "id": f"attack-pattern--{tid}", "name": tid,
                "external_references": [{"source_name": "mitre-attack", "external_id": tid, "url": f"https://x/{tid}"}],
                "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "discovery"}], **extra}
    bundle = {"objects": [ap("T1"), ap("T2", revoked=True), ap("T3", x_mitre_deprecated=True),
                          {"type": "malware", "name": "x"}]}
    p = tmp_path / "b.json"
    p.write_bytes(orjson.dumps(bundle))
    idx = load_attack_index(p)
    assert set(idx) == {"T1"} and idx["T1"]["tactics"] == ["discovery"]
    assert (tmp_path / "attack_index.json").exists()           # cache créé


def test_load_index_missing_returns_empty(tmp_path):
    assert load_attack_index(tmp_path / "absent.json") == {}


REAL = Path(os.getenv("MITRE_STIX_PATH", "data/mitre/enterprise-attack.json"))


@pytest.mark.skipif(not REAL.exists(), reason="Bundle STIX officiel non téléchargé")
def test_real_stix_contains_our_techniques():
    idx = load_attack_index(REAL)
    for tid in ("T1046", "T1595", "T1071", "T1071.004", "T1572", "T1571", "T1048"):
        assert tid in idx, tid
    assert idx["T1071.004"]["is_subtechnique"] and "command-and-control" in idx["T1071.004"]["tactics"]


def test_mitre_dns_tunneling_maps_two_techniques(with_index):
    alert = {"rule": "possible_dns_tunneling", "src_ip": "10.0.0.5", "confidence": "high", "evidence": {"txt_null_share": 0.8}}
    out = mitre.mitre_mapping_agent({"alerts": [alert], "normalized_data": {}})["mitre_mappings"]
    assert {m["technique_id"] for m in out} == {"T1071.004", "T1572"}
    assert all(m["attack_data"] == "verified" and m["confidence"] == "medium" for m in out)  # plafonné


def test_mitre_scan_scope_internal_vs_external(with_index):
    alert = {"rule": "possible_port_scan", "src_ip": "10.0.0.5"}
    internal = {"zeek": {"conn": [conn(1, dst="10.0.0.9")]}}
    external = {"zeek": {"conn": [conn(1, dst=EXT)]}}
    assert mitre.mitre_mapping_agent({"alerts": [alert], "normalized_data": internal})["mitre_mappings"][0]["technique_id"] == "T1046"
    assert mitre.mitre_mapping_agent({"alerts": [alert], "normalized_data": external})["mitre_mappings"][0]["technique_id"] == "T1595"


def test_mitre_no_mapping_for_weak_signals(with_index):
    alerts = [{"rule": "connection_burst", "src_ip": "1.1.1.1"}, {"rule": "high_failed_connections", "src_ip": "1.1.1.1"},
              {"rule": "unknown_rule", "src_ip": "1.1.1.1"}]
    assert mitre.mitre_mapping_agent({"alerts": alerts, "normalized_data": {}})["mitre_mappings"] == []


def test_mitre_without_stix_is_flagged_unverified(monkeypatch):
    monkeypatch.setattr(mitre, "_get_index", lambda: {})
    out = mitre.mitre_mapping_agent({"alerts": [{"rule": "possible_beaconing", "src_ip": "10.0.0.5"}], "normalized_data": {}})
    m = out["mitre_mappings"][0]
    assert m["attack_data"] == "stix_unavailable" and m["technique_name"] is None and m["confidence"] == "low"


def test_mitre_technique_missing_from_stix_is_dropped(monkeypatch):
    monkeypatch.setattr(mitre, "_get_index", lambda: {"T9999": INDEX["T1046"]})
    out = mitre.mitre_mapping_agent({"alerts": [{"rule": "possible_beaconing", "src_ip": "x"}], "normalized_data": {}})
    assert out["mitre_mappings"] == []


# ---------- VirusTotal ----------
class FakeResp:
    def __init__(self, code, body=None):
        self.status_code, self._body = code, body or {}

    def json(self):
        return self._body


class FakeSession:
    def __init__(self, *responses):
        self.responses, self.calls = list(responses), []

    def get(self, url, headers=None, timeout=None):
        self.calls.append((url, headers, timeout))
        r = self.responses.pop(0)
        if isinstance(r, Exception):
            raise r
        return r


VT_BODY = {"data": {"attributes": {"last_analysis_stats": {"malicious": 5, "suspicious": 0, "harmless": 60, "undetected": 10},
                                   "reputation": -20, "country": "US", "as_owner": "Example AS"}}}


def vt(*responses, **kw):
    return VirusTotalClient("KEY", session=FakeSession(*responses), sleep=lambda s: None, **kw)


def test_vt_enriched_and_cached():
    c = vt(FakeResp(200, VT_BODY))
    r1 = c.lookup("ip", EXT)
    assert r1["status"] == "enriched" and r1["verdict"] == "malicious" and r1["stats"]["malicious"] == 5
    assert c.lookup("ip", EXT) == r1 and len(c.session.calls) == 1       # cache : pas de 2e appel
    assert c.session.calls[0][1] == {"x-apikey": "KEY"} and c.session.calls[0][2] == 10


@pytest.mark.parametrize("resp,status", [
    (FakeResp(404), "not_found"), (FakeResp(429), "rate_limited"), (FakeResp(401), "auth_error"),
    (FakeResp(500), "error"), (requests.Timeout(), "timeout"), (requests.ConnectionError(), "unavailable"),
])
def test_vt_error_statuses(resp, status):
    assert vt(resp).lookup("domain", "evil.test")["status"] == status


def test_vt_throttles_between_calls():
    waits, t = [], [100.0]
    c = VirusTotalClient("K", session=FakeSession(FakeResp(404), FakeResp(404)), min_interval=15,
                         sleep=waits.append, clock=lambda: t[0])
    c.lookup("ip", "8.8.8.8")
    t[0] += 5
    c.lookup("ip", "8.8.4.4")
    assert waits == [10]


def test_vt_key_never_in_results():
    assert "KEY" not in str(vt(FakeResp(200, VT_BODY)).lookup("ip", EXT))


# ---------- Agent IOC ----------
def ioc_state(alerts=()):
    return {"alerts": list(alerts), "normalized_data": {"zeek": {
        "conn": [conn(1, dst=EXT), conn(2, dst="10.0.0.9")],
        "dns": [{"id.orig_h": "10.0.0.5", "query": "a.evil.test", "answers": ["1.2.3.4"]}]}}}


class FakeProvider:
    def __init__(self, status="enriched"):
        self.status, self.calls = status, []

    def lookup(self, t, v):
        self.calls.append(v)
        if self.status != "enriched":
            return {"status": self.status}
        return {"status": "enriched", "provider": "fake", "verdict": "malicious" if v == EXT else "no_detection",
                "stats": {}, "reputation": 0, "country": "US", "owner": "x"}


def by_value(out):
    return {f["value"]: f for f in out["ioc_findings"]}


def test_ioc_without_key_reports_not_configured(monkeypatch):
    monkeypatch.setattr(ioc_cti, "_default_provider", lambda: None)
    f = by_value(ioc_cti.ioc_cti_agent(ioc_state()))
    assert f[EXT]["cti_status"] == "not_configured" and f["10.0.0.9"]["cti_status"] == "skipped_private"


def test_ioc_enrichment_prioritises_alert_iocs_and_skips_private(monkeypatch):
    prov = FakeProvider()
    monkeypatch.setattr(ioc_cti, "_default_provider", lambda: prov)
    monkeypatch.setattr(ioc_cti.config, "CTI_MAX_LOOKUPS", 1)
    out = by_value(ioc_cti.ioc_cti_agent(ioc_state([{"rule": "r", "src_ip": "10.0.0.5", "dst_ip": EXT}])))
    assert prov.calls == [EXT]                                    # 1 seul appel, sur l'IOC cité par l'alerte
    assert out[EXT]["cti_status"] == "enriched" and out[EXT]["cti"]["verdict"] == "malicious"
    assert out["a.evil.test"]["cti_status"] == "skipped_limit" and out["10.0.0.9"]["cti_status"] == "skipped_private"


def test_ioc_stops_calling_after_rate_limit(monkeypatch):
    prov = FakeProvider("rate_limited")
    monkeypatch.setattr(ioc_cti, "_default_provider", lambda: prov)
    out = by_value(ioc_cti.ioc_cti_agent(ioc_state()))
    assert len(prov.calls) == 1 and "rate_limited" in {f["cti_status"] for f in out.values()}


# ---------- Superviseur / rapport / graphe complet ----------
def full_run(monkeypatch, with_cti=False):
    monkeypatch.setattr(mitre, "_get_index", lambda: INDEX)
    monkeypatch.setattr(ioc_cti, "_default_provider", lambda: FakeProvider() if with_cti else None)
    conns = [conn(1000 + 60 * i) for i in range(20)] + [conn(5 + i, dst="10.0.0.9", port=1000 + i, src="10.0.0.7") for i in range(20)]
    nd = {"summary": {"total_connections": len(conns)}, "zeek": {"conn": conns, "dns": [], "weird": []}}
    alerts = DetectionEngine().detect(nd)
    return run_investigation(nd, alerts, mode="alert_triggered", source={"type": "wazuh"})["final_report"]


def test_report_has_all_required_sections(monkeypatch):
    r = full_run(monkeypatch)
    for key in ("meta", "summary", "suspicious_behaviors", "alerts", "hypotheses", "network_analysis",
                "ioc_findings", "cti_summary", "mitre_mappings", "consistency_checks",
                "conclusion", "confidence", "limitations", "recommendations"):
        assert key in r, key
    assert r["meta"]["mode"] == "alert_triggered" and r["meta"]["source"] == {"type": "wazuh"}
    assert {"beaconing", "port_scanning"} <= {b["behavior"] for b in r["suspicious_behaviors"]}
    assert any("CTI" in l for l in r["limitations"])                # CTI non effectuée => dit explicitement
    assert "ne peut pas être confirmée" in r["conclusion"]
    assert {m["technique_id"] for m in r["mitre_mappings"]} >= {"T1071", "T1046"}


def test_confidence_high_only_with_corroboration(monkeypatch):
    assert full_run(monkeypatch, with_cti=False)["confidence"] == "medium"
    r = full_run(monkeypatch, with_cti=True)
    assert r["cti_summary"]["flagged"] and r["confidence"] == "high"
    assert "ne peut pas être confirmée" in r["conclusion"]          # même en "high", jamais de compromission affirmée


def test_supervisor_flags_alert_without_evidence():
    state = {"alerts": [{"rule": "possible_port_scan", "src_ip": "9.9.9.9"}],
             "hypotheses": [], "ioc_findings": [], "mitre_mappings": [],
             "network_analysis": {"analyses": [{"alert_rule": "possible_port_scan", "source_ip": "9.9.9.9",
                                                "evidence": {"connection_count": 0, "dns_event_count": 0}}]}}
    codes = {c["code"] for c in supervisor_node(state)["final_report"]["consistency_checks"]}
    assert {"alert_without_evidence", "hypothesis_mismatch"} <= codes


def test_no_alert_report_is_low_confidence():
    r = supervisor_node({"alerts": [], "normalized_data": {}})["final_report"]
    assert r["confidence"] == "low" and r["highest_severity"] == "none"


def test_export_json_and_pdf(monkeypatch, tmp_path):
    r = full_run(monkeypatch)
    p = save_json(r, tmp_path / "r" / "x.json")
    assert orjson.loads(p.read_bytes())["meta"]["mode"] == "alert_triggered"
    pdf = to_pdf_bytes(r)
    assert pdf.startswith(b"%PDF") and len(pdf) > 2000


def test_rag_local_knowledge(with_index):
    out = retrieve_knowledge("possible dns tunneling TXT entropy", mitre_index=INDEX)
    assert len(out) > 0
    assert any("dns" in hit["text"].lower() or "dns" in hit["title"].lower() for hit in out)


def test_local_rag_dns_knowledge():
    hits = retrieve_knowledge("dns tunneling entropy TXT exfiltration", limit=3)
    assert hits
    assert any("DNS" in hit["title"] or "tunnel" in hit["text"].lower() or "dns" in hit["text"].lower() for hit in hits)