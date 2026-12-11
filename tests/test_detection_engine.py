import json
import random
import subprocess

import pytest

from threat_hunting.core.detection_engine import DetectionEngine
from threat_hunting.core.hunting import hunt_pcap
from threat_hunting.core.zeek_runner import PcapError, ZeekError, run_zeek, validate_pcap

INTERNAL, EXTERNAL = "10.0.0.5", "93.184.216.34"
PCAP_HEADER = bytes.fromhex("d4c3b2a1") + b"\x00" * 20


def conn(ts, dst=EXTERNAL, port=443, state="SF", **kw):
    return {"ts": ts, "id.orig_h": INTERNAL, "id.resp_h": dst, "id.resp_p": port,
            "proto": "tcp", "conn_state": state, **kw}


def data(conns=(), dns=(), ftp=()):
    return {"zeek": {"conn": list(conns), "dns": list(dns), "ftp": list(ftp), "weird": []}}


def rules(alerts):
    return {a["rule"] for a in alerts}


# --- Beaconing ---
def test_beaconing_regular_detected():
    alerts = DetectionEngine().detect(data([conn(1000 + 60 * i) for i in range(20)]))
    a = next(a for a in alerts if a["rule"] == "possible_beaconing")
    assert a["evidence"]["mean_interval_s"] == 60 and a["confidence"] == "high" and a["limitations"]


def test_beaconing_irregular_not_detected():
    rnd = random.Random(1)
    t, conns = 0.0, []
    for _ in range(30):
        t += rnd.uniform(1, 300)
        conns.append(conn(t))
    assert "possible_beaconing" not in rules(DetectionEngine().detect(data(conns)))


def test_ntp_periodic_ignored():
    conns = [conn(1000 + 64 * i, port=123) for i in range(20)]
    assert "possible_beaconing" not in rules(DetectionEngine().detect(data(conns)))


# --- DNS ---
def dns_event(q, qtype="A"):
    return {"id.orig_h": INTERNAL, "query": q, "qtype_name": qtype}


def test_normal_dns_not_tunneling():
    names = ["www.example.test", "mail.example.test", "api.example.test"] * 20
    assert "possible_dns_tunneling" not in rules(DetectionEngine().detect(data(dns=[dns_event(n) for n in names])))


def test_dns_tunneling_detected():
    rnd = random.Random(7)
    qs = ["".join(rnd.choices("0123456789abcdef", k=32)) + ".t.evil.test" for _ in range(60)]
    alerts = DetectionEngine().detect(data(dns=[dns_event(q, "TXT") for q in qs]))
    a = next(a for a in alerts if a["rule"] == "possible_dns_tunneling")
    assert a["evidence"]["parent_domain"] == "evil.test" and a["severity"] == "high"


def test_dns_allowlist_respected():
    rnd = random.Random(7)
    qs = ["".join(rnd.choices("0123456789abcdef", k=32)) + ".cdn.test" for _ in range(60)]
    eng = DetectionEngine({"dns_allowlist": ["cdn.test"]})
    assert "possible_dns_tunneling" not in rules(eng.detect(data(dns=[dns_event(q) for q in qs])))


# --- Sorties suspectes ---
def test_suspicious_port_and_upload():
    alerts = DetectionEngine().detect(data([
        conn(1, port=4444),
        conn(2, port=8443, orig_bytes=20_000_000, resp_bytes=1000),
    ]))
    assert {"suspicious_outbound_port", "possible_data_exfiltration"} <= rules(alerts)


def test_normal_https_not_flagged():
    alerts = DetectionEngine().detect(data([conn(i * 7, orig_bytes=500, resp_bytes=5000) for i in range(5)]))
    assert alerts == []


def test_internal_destination_not_outbound():
    alerts = DetectionEngine().detect(data([conn(1, dst="10.0.0.9", port=4444)]))
    assert "suspicious_outbound_port" not in rules(alerts)


def ftp_event(ts, command, arg=None, reply_code=None):
    event = {
        "ts": ts,
        "uid": "CFTP01",
        "id.orig_h": INTERNAL,
        "id.resp_h": EXTERNAL,
        "id.orig_p": 54049,
        "id.resp_p": 21,
        "proto": "tcp",
        "command": command,
    }
    if arg is not None:
        event["arg"] = arg
    if reply_code is not None:
        event["reply_code"] = reply_code
    return event


def test_ftp_multiple_stor_correlates_passive_data_and_sensitive_names():
    ftp = [
        ftp_event(1000, "USER", "anonymous"),
        ftp_event(1001, "PASS", "x"),
        ftp_event(1002, "PASV"),
        ftp_event(1003, "STOR", "PW_tyler-DESKTOP-W7F98GR_2026_02_03_16_13_59.html", 226),
        ftp_event(1005, "PASV"),
        ftp_event(1006, "STOR", "Contacts_Thunderbird.txt_tyler-DESKTOP-W7F98GR_2026_02_03_16_14_02.txt", 226),
    ]
    passive = [
        conn(1004, port=47037, orig_bytes=1200, resp_bytes=100),
        conn(1007, port=31521, orig_bytes=2400, resp_bytes=100),
    ]
    alerts = DetectionEngine().detect(data(passive, ftp=ftp))
    by_rule = {alert["rule"]: alert for alert in alerts}
    assert {"ftp_external_upload", "ftp_multiple_uploads", "ftp_sensitive_upload", "ftp_cleartext_authentication"} <= set(by_rule)
    upload = by_rule["ftp_multiple_uploads"]
    assert upload["evidence"]["upload_count"] == 2
    assert upload["evidence"]["associated_data_connections"] == 2
    assert set(upload["evidence"]["filenames"]) == {ftp[3]["arg"], ftp[5]["arg"]}
    assert upload["evidence"]["confirmed_transfer"] is True


def test_ftp_control_connection_without_upload_is_not_flagged_as_exfiltration():
    ftp = [ftp_event(1000, "USER", "anonymous"), ftp_event(1001, "PASS", "x"), ftp_event(1002, "PWD")]
    alerts = DetectionEngine().detect(data([conn(1000, port=21)], ftp=ftp))
    assert "ftp_external_upload" not in rules(alerts)
    assert "ftp_multiple_uploads" not in rules(alerts)
    assert "ftp_cleartext_authentication" in rules(alerts)


def test_unrelated_high_port_is_not_correlated_to_ftp_upload():
    ftp = [ftp_event(1000, "STOR", "notes.txt")]
    unrelated = conn(1000, dst="10.0.0.8", port=47037, orig_bytes=500)
    alerts = DetectionEngine().detect(data([unrelated], ftp=ftp))
    upload = next(alert for alert in alerts if alert["rule"] == "ftp_external_upload")
    assert upload["evidence"]["associated_data_connections"] == 0
    assert upload["evidence"]["confirmed_transfer"] is False


# --- Port scan (détecteur existant, annoté) ---
def test_port_scan_annotated():
    alerts = DetectionEngine().detect(data([conn(i, port=1000 + i, state="REJ") for i in range(20)]))
    a = next(a for a in alerts if a["rule"] == "possible_port_scan")
    assert a["behavior"] == "port_scanning" and a["limitations"] and a["confidence"] in {"low", "medium", "high"}


# --- Zeek runner / PCAP ---
def test_validate_pcap_errors(tmp_path):
    with pytest.raises(PcapError):
        validate_pcap(tmp_path / "absent.pcap")
    bad = tmp_path / "bad.pcap"
    bad.write_bytes(b"not a pcap at all, just text" * 3)
    with pytest.raises(PcapError):
        validate_pcap(bad)
    ok = tmp_path / "ok.pcap"
    ok.write_bytes(PCAP_HEADER)
    assert validate_pcap(ok) == ok


def test_run_zeek_failure_and_missing_binary(tmp_path):
    fake_bin = tmp_path / "zeek"
    fake_bin.write_text("")
    failing = lambda *a, **k: subprocess.CompletedProcess(a, 1, "", "boom")
    with pytest.raises(ZeekError, match="boom"):
        run_zeek(tmp_path / "x.pcap", tmp_path / "out", str(fake_bin), runner=failing)
    with pytest.raises(ZeekError, match="introuvable"):
        run_zeek(tmp_path / "x.pcap", tmp_path / "out", str(tmp_path / "nope"))


# --- Mode B de bout en bout (Zeek simulé) ---
def test_mode_b_pipeline_with_stubbed_zeek(tmp_path):
    pcap = tmp_path / "t.pcap"
    pcap.write_bytes(PCAP_HEADER)

    def fake_zeek(pcap_path, out_dir, *_):
        out_dir.mkdir(parents=True)
        lines = [json.dumps(conn(1000 + 60 * i)) for i in range(20)]
        (out_dir / "conn.log").write_text("\n".join(lines))
        return out_dir

    state = hunt_pcap(pcap, logs_root=tmp_path / "logs", job_id="job1", zeek_runner=fake_zeek)
    report = state["final_report"]
    assert report["meta"]["mode"] == "proactive_hunting"
    assert report["meta"]["source"] == {"type": "pcap", "file": "t.pcap", "job_id": "job1"}
    assert any(a["rule"] == "possible_beaconing" for a in report["alerts"])
