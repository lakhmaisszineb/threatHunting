"""Corrélation des événements d'une alerte et test du comportement supposé.

Un partage d'adresse IP ne suffit jamais : chaque règle a son propre test, qui
produit des éléments favorables et contraires, avec leurs références.
"""

from __future__ import annotations

import statistics
from collections import Counter, defaultdict
from typing import Any

from threat_hunting.core.constants import (
    FAILED_CONN_STATES, FIELD_CONN_STATE, FIELD_DST_IP, FIELD_DST_PORT, FIELD_SRC_IP,
    ZEEK_CONN, ZEEK_DNS, ZEEK_FTP,
)
from threat_hunting.core.detection_engine import (
    DEFAULT_CONFIG, _iso_to_epoch, shannon_entropy, split_domain,
)

TIME_MARGIN_S = 300
MIN_SAMPLE = 5          # en dessous, une absence de comportement ne réfute rien
MAX_REFS = 10


def _threshold(alert: dict, key: str, default: float) -> float:
    return (alert.get("thresholds") or {}).get(key, default)


def _ts(event: dict) -> float | None:
    raw = event.get("ts")
    return _iso_to_epoch(raw if raw is not None else event.get("timestamp"))


def _time_range(alert: dict) -> tuple[float, float] | None:
    ev = alert.get("evidence") or {}
    start = _iso_to_epoch(ev.get("first_seen") or alert.get("timestamp"))
    end = _iso_to_epoch(ev.get("last_seen") or alert.get("timestamp"))
    if start is None or end is None:
        return None
    return start - TIME_MARGIN_S, end + TIME_MARGIN_S


def correlate(alert: dict, zeek: dict, expanded: bool = False) -> dict[str, Any]:
    """Sélectionne les connexions et requêtes DNS liées à l'alerte.

    Portée stricte : hôte source + destination, port, protocole et fenêtre de l'alerte.
    Portée élargie (2e passe) : toute l'activité de l'hôte source.
    """
    src, dst = alert.get("src_ip"), alert.get("dst_ip")
    ev = alert.get("evidence") or {}
    window = None if expanded else _time_range(alert)

    def related(event: dict) -> bool:
        if src:
            return event.get(FIELD_SRC_IP) == src
        return bool(dst) and event.get(FIELD_DST_IP) == dst

    def strict(event: dict, is_conn: bool) -> bool:
        if is_conn and not expanded:
            if dst and event.get(FIELD_DST_IP) != dst:
                return False
            port, proto = ev.get("dst_port"), ev.get("proto")
            if port is not None and event.get(FIELD_DST_PORT) != port:
                return False
            if proto and event.get("proto") and str(event["proto"]).lower() != str(proto).lower():
                return False
        ts = _ts(event)
        return not (window and ts is not None and not window[0] <= ts <= window[1])

    out: dict[str, Any] = {"unexamined": 0}
    for log, key in ((ZEEK_CONN, "conn"), (ZEEK_DNS, "dns"), (ZEEK_FTP, "ftp")):
        pool = [(f"zeek.{log}[{i}]", e) for i, e in enumerate(zeek.get(log, [])) if related(e)]
        kept = [(ref, e) for ref, e in pool if strict(e, key == "conn")]
        out[key] = kept
        out["unexamined"] += len(pool) - len(kept)
    out["sessions"] = len({e["uid"] for _, e in out["conn"] if e.get("uid")})
    out["expanded"] = expanded
    return out


def _item(observation: str, refs: list[str]) -> dict[str, Any]:
    return {"observation": observation, "event_refs": refs[:MAX_REFS], "event_count": len(refs)}


def _max_distinct(events: list[tuple[str, dict]], field: str, window_s: float) -> int:
    """Nombre maximal de valeurs distinctes (field='') = d'événements, dans une fenêtre glissante."""
    timed = sorted((t, e.get(field) if field else i) for i, (_, e) in enumerate(events)
                   if (t := _ts(e)) is not None)
    if len(timed) < len(events):
        return len({e.get(field) if field else i for i, (_, e) in enumerate(events)})
    best, left, counts = 0, 0, Counter()
    for t, value in timed:
        counts[value] += 1
        while t - timed[left][0] > window_s:
            old = timed[left][1]
            counts[old] -= 1
            if not counts[old]:
                del counts[old]
            left += 1
        best = max(best, len(counts))
    return best


def evaluate(alert: dict, selected: dict) -> dict[str, Any]:
    """Retourne {verdict, supporting, contradicting}.

    verdict : supported | refuted | mixed | inconclusive
    """
    rule = alert.get("rule")
    conn, dns, ftp = selected["conn"], selected["dns"], selected.get("ftp", [])
    window_s = (alert.get("evidence") or {}).get("window_seconds") or 60
    refs = [r for r, _ in conn]
    pro: list[dict] = []
    con: list[dict] = []
    n = len(conn)

    def judge(value: float, support: bool, contradict: bool, label: str, evidence_refs: list[str]) -> None:
        if support:
            pro.append(_item(f"{label} : {value:g}", evidence_refs))
        elif contradict:
            con.append(_item(f"{label} : {value:g}, incompatible avec le comportement supposé", evidence_refs))

    if rule == "possible_port_scan" and n:
        ports = _max_distinct(conn, FIELD_DST_PORT, window_s)
        judge(ports, ports >= _threshold(alert, "port_scan_threshold", 15),
              n >= MIN_SAMPLE and ports <= 2, "ports distincts dans la fenêtre", refs)
    elif rule == "possible_host_scan" and n:
        hosts = _max_distinct(conn, FIELD_DST_IP, window_s)
        judge(hosts, hosts >= _threshold(alert, "host_scan_threshold", 10),
              n >= MIN_SAMPLE and hosts <= 2, "hôtes distincts dans la fenêtre", refs)
    elif rule == "connection_burst" and n:
        peak = _max_distinct(conn, "", window_s)
        limit = _threshold(alert, "connection_burst_threshold", 30)
        judge(peak, peak >= limit, n >= MIN_SAMPLE and peak < limit / 2, "connexions dans la fenêtre", refs)
    elif rule == "high_failed_connections" and n:
        failed = [r for r, e in conn if e.get(FIELD_CONN_STATE) in FAILED_CONN_STATES]
        ratio = round(len(failed) / n, 2)
        judge(ratio, n >= MIN_SAMPLE and ratio >= _threshold(alert, "failed_conn_ratio", 0.6),
              n >= MIN_SAMPLE and ratio < 0.2, "taux d'échec", failed or refs)
    elif rule == "possible_beaconing" and n:
        times = sorted(t for _, e in conn if (t := _ts(e)) is not None)
        gaps = [b - a for a, b in zip(times, times[1:]) if b > a]
        if len(gaps) >= MIN_SAMPLE - 1:
            cv = round(statistics.pstdev(gaps) / statistics.fmean(gaps), 3)
            judge(cv, len(times) >= _threshold(alert, "beacon_min_events", DEFAULT_CONFIG["beacon_min_events"])
                  and cv <= _threshold(alert, "beacon_max_cv", DEFAULT_CONFIG["beacon_max_cv"]),
                  cv > 0.5, "coefficient de variation des intervalles", refs)
    elif rule == "possible_dns_tunneling" and dns:
        parent = (alert.get("evidence") or {}).get("parent_domain")
        groups: dict[str, dict[str, list[str]]] = defaultdict(lambda: defaultdict(list))
        for ref, e in dns:
            sub, par = split_domain(str(e.get("query") or ""))
            if sub and (not parent or par == parent):
                groups[par][sub].append(ref)
        subs = max(groups.values(), key=len, default={})
        entropy = statistics.fmean(shannon_entropy(s.replace(".", "")) for s in subs) if subs else 0.0
        sub_refs = [r for rs in subs.values() for r in rs] or [r for r, _ in dns]
        judge(len(subs),
              len(subs) >= _threshold(alert, "dns_min_unique_subdomains", DEFAULT_CONFIG["dns_min_unique_subdomains"])
              and entropy >= _threshold(alert, "dns_min_entropy", DEFAULT_CONFIG["dns_min_entropy"]),
              len(dns) >= MIN_SAMPLE and len(subs) < MIN_SAMPLE, "sous-domaines distincts", sub_refs)
    elif rule == "suspicious_outbound_port" and n:
        port = (alert.get("evidence") or {}).get("dst_port")
        hits = [r for r, e in conn if e.get(FIELD_DST_PORT) == port]
        judge(len(hits), bool(hits), not hits and n >= MIN_SAMPLE, f"connexions vers le port {port}", hits or refs)
    elif rule == "possible_data_exfiltration" and n:
        measured = [e for _, e in conn if e.get("orig_bytes") is not None]
        if measured:
            sent = sum(e.get("orig_bytes") or 0 for e in measured)
            recv = sum(e.get("resp_bytes") or 0 for e in measured)
            ratio = round(sent / (recv + 1), 2)
            minimum = _threshold(alert, "outbound_min_upload_bytes", DEFAULT_CONFIG["outbound_min_upload_bytes"])
            judge(ratio, sent >= minimum
                  and ratio >= _threshold(alert, "outbound_min_upload_ratio", DEFAULT_CONFIG["outbound_min_upload_ratio"]),
                  ratio < 1, "ratio envoyé/reçu", refs)

    elif rule in {"ftp_external_upload", "ftp_multiple_uploads", "ftp_sensitive_upload"}:
        upload_events = [
            (ref, event) for ref, event in ftp
            if str(event.get("command") or "").upper() == "STOR"
        ]
        data_count = (alert.get("evidence") or {}).get("associated_data_connections", 0)
        expected = (alert.get("evidence") or {}).get("upload_count", 1)
        if upload_events:
            judge(len(upload_events), len(upload_events) >= expected and (rule == "ftp_sensitive_upload" or data_count > 0),
                  n >= MIN_SAMPLE and not data_count, "FTP STOR observés", [r for r, _ in upload_events])
        elif ftp:
            con.append(_item("Aucune commande STOR dans les événements FTP corrélés", [r for r, _ in ftp]))

    elif rule == "ftp_cleartext_authentication":
        auth = [(r, e) for r, e in ftp if str(e.get("command") or "").upper() in {"USER", "PASS"}]
        judge(len(auth), bool(auth), not auth and len(ftp) >= MIN_SAMPLE, "commandes FTP USER/PASS", [r for r, _ in auth])

    verdict = "mixed" if pro and con else "supported" if pro else "refuted" if con else "inconclusive"
    return {"verdict": verdict, "supporting": pro, "contradicting": con}
