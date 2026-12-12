"""Tests des corrections : preuves, boucle bornée, RAG, MITRE, alertes, surveillance."""
import json

import orjson
import pytest

from threat_hunting.agents.hypothesis import hypothesis_agent
from threat_hunting.agents.ioc_cti import _CompositeProvider
from threat_hunting.agents.mitre import mitre_mapping_agent
from threat_hunting.agents.network_analysis import network_analysis_agent
from threat_hunting.core.graph import run_investigation
from threat_hunting.core.mitre_data import refresh_stix
from threat_hunting.core.monitoring import ContinuousMonitor
from threat_hunting.core.rag import retrieve_knowledge
from threat_hunting.storage import open_storage

SRC, DST = "10.0.0.5", "8.8.8.8"


def conn(port=443, ts=1000.0, state="SF", dst=DST, **extra):
    return {"id.orig_h": SRC, "id.resp_h": dst, "id.resp_p": port, "ts": ts, "conn_state": state, **extra}


def data(conns, dns=()):
    return {"zeek": {"conn": list(conns), "dns": list(dns)}, "summary": {}}


def analyse(alert, events):
    state = {"normalized_data": data(events), "alerts": [alert]}
    state.update(hypothesis_agent(state))
    state.update(network_analysis_agent(state))
    return state


SCAN = {"rule": "possible_port_scan", "src_ip": SRC, "severity": "medium", "confidence": "medium"}


def test_hypothesis_supported_with_traceable_evidence():
    state = analyse(SCAN, [conn(port=p, state="REJ") for p in range(1, 21)])
    assert state["hypotheses"][0]["status"] == "supported"
    assert state["network_analysis"]["analyses"][0]["supporting_evidence"][0]["event_refs"][0] == "zeek.conn[0]"


def test_hypothesis_refuted_removes_mitre_mapping():
    state = analyse(SCAN, [conn(port=443, ts=1000 + i) for i in range(8)])
    assert state["hypotheses"][0]["status"] == "refuted"
    assert state["network_analysis"]["analyses"][0]["contradicting_evidence"]
    assert mitre_mapping_agent(state)["mitre_mappings"] == []


def test_shared_ip_alone_does_not_raise_confidence():
    state = analyse(SCAN, [conn(), conn(port=80)])
    analysis = state["network_analysis"]["analyses"][0]
    assert analysis["verdict"] == "inconclusive" and analysis["confidence"] == "low"


def test_correlation_respects_peer_port_and_time_window():
    alert = {"rule": "possible_beaconing", "src_ip": SRC, "dst_ip": DST,
             "evidence": {"dst_port": 443, "first_seen": 1000, "last_seen": 1600}}
    events = [conn(ts=1000 + 60 * i, uid=f"C{i}") for i in range(11)]
    events += [conn(port=80), conn(dst="9.9.9.9"), conn(ts=999999)]
    correlation = analyse(alert, events)["network_analysis"]["analyses"][0]["correlation"]
    assert correlation["connections"] == 11 and correlation["sessions"] == 11
    assert correlation["unexamined_events"] == 3


def test_reanalysis_runs_once_on_new_events_without_duplicates():
    alert = {**SCAN, "dst_ip": DST}      # portée stricte : 2 ports ; le reste est ailleurs
    events = [conn(port=1), conn(port=2)] + [conn(port=p, dst="9.9.9.9") for p in range(10, 30)]
    state = run_investigation(data(events), [alert])
    runs = [m for m in state["messages"] if m.startswith("[network_agent]")]
    assert len(runs) == 2 and sum(m.startswith("[ioc_cti_agent]") for m in state["messages"]) == 1
    analysis = state["final_report"]["network_analysis"]["analyses"][0]
    assert analysis["correlation"]["scope"] == "expanded" and analysis["verdict"] == "supported"
    iocs = [(i["type"], i["value"]) for i in state["ioc_findings"]]
    maps = [(m["technique_id"], m["source_ip"]) for m in state["mitre_mappings"]]
    assert len(iocs) == len(set(iocs)) and len(maps) == len(set(maps)) == 1
    assert len(state["hypotheses"]) == 1


def test_no_second_pass_without_unexamined_events():
    state = run_investigation(data([conn(), conn(port=80)]), [SCAN])
    assert sum(m.startswith("[network_agent]") for m in state["messages"]) == 1


def test_alternative_hypotheses_are_discriminated():
    alert = {"rule": "high_failed_connections", "src_ip": SRC}
    statuses = {h["kind"]: h["status"] for h in analyse(alert, [conn(state="S0")] * 12)["hypotheses"]}
    assert statuses == {"primary": "inconclusive", "service_unavailable": "supported"}
    spread = [conn(port=p, state="S0") for p in range(12)]
    statuses = {h["kind"]: h["status"] for h in analyse(alert, spread)["hypotheses"]}
    assert statuses == {"primary": "supported", "service_unavailable": "refuted"}


def test_rate_limited_provider_does_not_block_the_other():
    class Provider:
        def __init__(self, status):
            self.status, self.calls = status, 0

        def lookup(self, *_):
            self.calls += 1
            return {"status": self.status}

    limited, other = Provider("rate_limited"), Provider("not_found")
    composite = _CompositeProvider([limited, other])
    assert composite.lookup("ip", DST)["status"] == "not_found"
    composite.lookup("ip", DST)
    assert (limited.calls, other.calls) == (1, 2)


@pytest.mark.parametrize("query,expected", [
    ("many unique subdomains with high entropy in TXT requests", "network-dns-tunnel"),
    ("periodic connections at regular interval to external C2", "network-beaconing"),
    ("repeated SSH authentication failure password guessing", "network-bruteforce"),
    ("SMB and WinRM between internal workstations", "network-lateral"),
    ("large upload to external destination exfiltration", "network-exfiltration"),
    ("balayage horizontal de nombreux hôtes", "network-host-scan"),
    ("self-signed certificate and missing SNI", "network-tls"),
    ("NXDOMAIN random domains generated by algorithm", "network-dga"),
    ("a CTI lookup found nothing about this indicator", "guide-cti"),
    ("possible_port_scan", "network-port-scan"),
])
def test_rag_ranks_the_right_document_first(query, expected):
    assert retrieve_knowledge(query, limit=1)[0]["id"] == expected


def test_rag_result_declares_the_retrieval_method_actually_used():
    hit = retrieve_knowledge("periodic outbound command and control beacon", limit=1)[0]
    assert hit["id"] == "network-beaconing"
    # "hybrid_rrf" seulement si un index E5 a été construit ; sinon repli BM25 annoncé.
    assert hit["retrieval"] in {"hybrid_rrf", "bm25_fallback"}


def stix(count):
    return {"type": "bundle", "id": "bundle--1", "objects": [
        {"type": "attack-pattern", "id": f"attack-pattern--{i}", "name": f"Technique {i}",
         "external_references": [{"source_name": "mitre-attack", "external_id": f"T{1000 + i}"}]}
        for i in range(count)]}


class Download:
    def __init__(self, body):
        self.body = body

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def raise_for_status(self):
        pass

    def iter_content(self, _):
        yield self.body


@pytest.mark.parametrize("body", [b"<html>error</html>", b'{"type":"bundle","objects":[]}',
                                  json.dumps(stix(2)).encode()[:-20]])
def test_invalid_mitre_download_keeps_previous_files(tmp_path, monkeypatch, body):
    dest, cache = tmp_path / "enterprise-attack.json", tmp_path / "attack_index.json"
    dest.write_bytes(b"old bundle")
    cache.write_bytes(b"old index")
    monkeypatch.setattr("requests.get", lambda *a, **k: Download(body))
    with pytest.raises(ValueError):
        refresh_stix(dest, min_techniques=1)
    assert dest.read_bytes() == b"old bundle" and cache.read_bytes() == b"old index"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["attack_index.json", "enterprise-attack.json"]


def test_valid_mitre_download_replaces_bundle_and_index(tmp_path, monkeypatch):
    dest = tmp_path / "enterprise-attack.json"
    monkeypatch.setattr("requests.get", lambda *a, **k: Download(json.dumps(stix(3)).encode()))
    assert len(refresh_stix(dest, min_techniques=3)) == 3
    assert len(orjson.loads((tmp_path / "attack_index.json").read_bytes())) == 3


def report(description="d"):
    return {"alerts": [{"rule": "r", "description": description, "severity": "low"}]}


def test_read_state_survives_restart_and_report_rewrite(tmp_path):
    db = tmp_path / "k.db"
    storage = open_storage(tmp_path, db)
    inv = storage.investigations.create("proactive_hunting", {}, ["a"])["id"]
    storage.investigations.complete(inv, report())
    alert_id = f"{inv}-0000"
    storage.alerts.mark_read(alert_id)
    storage.alerts.set_status(alert_id, "acknowledged")
    storage.db.close_all()

    reopened = open_storage(tmp_path, db)
    assert reopened.alerts.count_unread() == 0
    reopened.investigations.complete(inv, report())
    row = reopened.alerts.get(alert_id)
    assert row["is_read"] and row["status"] == "acknowledged"
    reopened.alerts.mark_read(alert_id, False)
    assert reopened.alerts.count_unread() == 1
    reopened.investigations.complete(inv, report("a different alert"))
    assert reopened.alerts.get(alert_id)["status"] == "open"


def test_monitor_does_not_reopen_a_recent_investigation(tmp_path):
    storage = open_storage(tmp_path)
    monitor = ContinuousMonitor(storage, storage.investigations, dict)
    inv = storage.investigations.create("continuous_monitoring", {}, ["a"], dedup_key="k")["id"]
    assert not monitor._recently_investigated("k")
    storage.investigations.complete(inv, report())
    assert monitor._recently_investigated("k") and not monitor._recently_investigated("other")
    monitor.cooldown_seconds = 0
    assert not monitor._recently_investigated("k")
