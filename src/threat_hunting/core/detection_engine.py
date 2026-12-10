"""
Detection Engine : réutilise SimpleRuleDetector (port scan, burst, échecs)
et ajoute beaconing, anomalies DNS/tunneling et connexions sortantes suspectes.

Un résultat est un SIGNAL, jamais une preuve d'attaque. Chaque alerte porte
critères, seuils, preuves, sévérité, confiance et limites.
"""

import ipaddress
import logging
import math
import statistics
from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Any

from .constants import (
    FIELD_DST_IP,
    FIELD_DST_PORT,
    FIELD_SRC_IP,
    ZEEK_CONN,
    ZEEK_DNS,
    ZEEK_FILES,
    ZEEK_HTTP,
    ZEEK_KEY,
    ZEEK_NOTICE,
    ZEEK_SSL,
    ZEEK_WEIRD,
)
from .detector import SimpleRuleDetector

logger = logging.getLogger(__name__)

DEFAULT_CONFIG: dict[str, Any] = {
    # Beaconing : intervalles réguliers vers une même destination externe
    "beacon_min_events": 8,
    "beacon_max_cv": 0.25,            # coefficient de variation (écart-type / moyenne)
    "beacon_min_interval_s": 5,
    "beacon_max_interval_s": 3600,
    "beacon_ignored_ports": [123],    # NTP : périodique par nature
    # DNS tunneling
    "dns_min_unique_subdomains": 30,
    "dns_min_entropy": 3.2,           # entropie de Shannon moyenne des sous-domaines
    "dns_min_avg_len": 15,
    "dns_allowlist": [],              # domaines parents à ignorer (CDN, etc.)
    # Sorties suspectes
    "outbound_suspicious_ports": [4444, 1337, 31337, 6667, 9001, 5555],
    "outbound_min_upload_bytes": 10_000_000,
    "outbound_min_upload_ratio": 10,
}

BASE_META = {
    "possible_port_scan": {
        "behavior": "port_scanning",
        "criteria": "Nombre de ports de destination distincts par source dans la fenêtre >= seuil.",
        "limitations": ["Un outil d'administration ou un scan autorisé produit le même signal."],
    },
    "possible_host_scan": {
        "behavior": "port_scanning",
        "criteria": "Nombre d'hôtes de destination distincts par source dans la fenêtre >= seuil.",
        "limitations": ["Un outil d'inventaire réseau ou supervision produit le même signal."],
    },
    "connection_burst": {
        "behavior": "port_scanning",
        "criteria": "Nombre de connexions par source dans la fenêtre >= seuil.",
        "limitations": ["Serveurs et proxys légitimes très actifs peuvent dépasser le seuil."],
    },
    "high_failed_connections": {
        "behavior": "port_scanning",
        "criteria": "Ratio de connexions échouées >= seuil (min. de connexions requis).",
        "limitations": ["Un service arrêté ou un pare-feu produit aussi des échecs."],
    },
}


def _confidence(score: float) -> str:
    return "high" if score >= 0.8 else "medium" if score >= 0.6 else "low"


def _is_external(ip: Any) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except (ValueError, TypeError):
        return False


def _is_internal(ip: Any) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except (ValueError, TypeError):
        return False


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def split_domain(query: str) -> tuple[str, str]:
    """(sous-domaine, domaine parent). Heuristique sans Public Suffix List."""
    labels = [l for l in query.lower().rstrip(".").split(".") if l]
    if len(labels) < 2:
        return "", query.lower()
    keep = 3 if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in {"co", "com", "org", "net", "gov", "ac"} else 2
    return ".".join(labels[:-keep]), ".".join(labels[-keep:])


def _iso_to_epoch(ts: Any) -> float | None:
    if ts is None:
        return None
    if isinstance(ts, (int, float)):
        return float(ts)
    if isinstance(ts, str):
        try:
            dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.timestamp()
        except ValueError:
            return None
    return None


def normalized_events_to_zeek_data(events: list[dict[str, Any]]) -> dict[str, Any]:
    """Adapte une liste d'événements normalisés SQLite au format consommé par DetectionEngine et les agents."""
    zeek: dict[str, list[dict[str, Any]]] = {
        ZEEK_CONN: [],
        ZEEK_DNS: [],
        ZEEK_WEIRD: [],
        ZEEK_HTTP: [],
        ZEEK_SSL: [],
        ZEEK_NOTICE: [],
        ZEEK_FILES: [],
    }
    src_ips: set[str] = set()
    dst_ips: set[str] = set()

    for ev in events:
        raw = ev.get("raw_event") if isinstance(ev.get("raw_event"), dict) else {}
        nf = ev.get("normalized_fields") if isinstance(ev.get("normalized_fields"), dict) else {}
        ts_val = raw.get("ts") if raw.get("ts") is not None else _iso_to_epoch(ev.get("timestamp"))
        sip = ev.get("source_ip")
        dip = ev.get("destination_ip")
        if sip:
            src_ips.add(sip)
        if dip:
            dst_ips.add(dip)

        base: dict[str, Any] = {
            **nf,
            **raw,
            "event_id": ev.get("id") or ev.get("event_id"),
            "fingerprint": ev.get("fingerprint"),
            "source_type": ev.get("source_type"),
            "event_type": ev.get("event_type"),
            "ts": ts_val,
            "timestamp": ev.get("timestamp"),
            FIELD_SRC_IP: sip,
            FIELD_DST_IP: dip,
            "id.orig_p": ev.get("source_port"),
            FIELD_DST_PORT: ev.get("destination_port"),
            "proto": ev.get("protocol"),
            "host": ev.get("hostname") or raw.get("host"),
        }

        ev_type = str(ev.get("event_type") or "").lower()
        if ev_type in ("dns",) or "query" in raw:
            if not base.get("query") and ev.get("description") and "." in str(ev.get("description")):
                base["query"] = ev.get("description")
            zeek[ZEEK_DNS].append(base)
        elif ev_type == "weird":
            zeek[ZEEK_WEIRD].append(base)
        elif ev_type == "http":
            zeek[ZEEK_HTTP].append(base)
        elif ev_type in ("ssl", "tls"):
            zeek[ZEEK_SSL].append(base)
        elif ev_type == "notice":
            zeek[ZEEK_NOTICE].append(base)
        elif ev_type in ("file", "fileinfo"):
            zeek[ZEEK_FILES].append(base)
        elif sip or dip:
            zeek[ZEEK_CONN].append(base)

    return {
        "source": "stored_events",
        ZEEK_KEY: zeek,
        "events": events,
        "scapy": None,
        "summary": {
            "total_events": len(events),
            "total_connections": len(zeek[ZEEK_CONN]),
            "unique_src_ips": len(src_ips),
            "unique_dst_ips": len(dst_ips),
        },
    }


class DetectionEngine:
    def __init__(self, config: dict[str, Any] | None = None):
        self.config = {**DEFAULT_CONFIG, **(config or {})}
        self.base = SimpleRuleDetector(self.config)

    def detect_stored_events(
        self,
        events: list[dict[str, Any]],
    ) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        """Convertit des événements normalisés stockés, lance les règles déterministes et remonte les alertes IDS/SIEM."""
        normalized_data = normalized_events_to_zeek_data(events)
        alerts = self.detect(normalized_data)

        # Remonter les alertes natives à sévérité élevée/critique issues de Suricata/Wazuh
        for ev in events:
            sev = str(ev.get("severity") or "").lower()
            src_type = str(ev.get("source_type") or "").lower()
            ev_type = str(ev.get("event_type") or "").lower()
            if ev_type == "alert" and src_type in ("suricata", "wazuh") and sev in ("medium", "high", "critical"):
                nf = ev.get("normalized_fields") if isinstance(ev.get("normalized_fields"), dict) else {}
                rule_name = str(nf.get("rule") or f"{src_type}_alert")
                score = 0.85 if sev == "critical" else 0.75 if sev == "high" else 0.6
                alerts.append({
                    "rule": rule_name,
                    "behavior": nf.get("behavior") or "ids_siem_alert",
                    "severity": sev,
                    "confidence": "medium" if sev in ("high", "critical") else "low",
                    "score": score,
                    "src_ip": ev.get("source_ip"),
                    "dst_ip": ev.get("destination_ip"),
                    "timestamp": ev.get("timestamp"),
                    "description": ev.get("description") or f"Alerte {src_type} ({sev})",
                    "criteria": f"Événement {src_type} de type alert avec sévérité {sev}.",
                    "evidence": {
                        "event_id": ev.get("id") or ev.get("event_id"),
                        "fingerprint": ev.get("fingerprint"),
                        "dst_port": ev.get("destination_port"),
                        "proto": ev.get("protocol"),
                        "source_type": src_type,
                    },
                    "limitations": [
                        f"Alerte issue de {src_type} : nécessite une corrélation avec la télémétrie réseau."
                    ],
                })

        alerts.sort(key=lambda a: a.get("score", 0), reverse=True)
        return normalized_data, alerts

    def detect(self, normalized_data: dict[str, Any]) -> list[dict[str, Any]]:
        zeek = normalized_data.get(ZEEK_KEY, {})
        conn, dns = zeek.get(ZEEK_CONN, []), zeek.get(ZEEK_DNS, [])

        alerts = []
        for a in self.base.detect(normalized_data):
            meta = BASE_META.get(a["rule"], {})
            alerts.append({**a, "behavior": meta.get("behavior", "other"),
                           "thresholds": dict(self.base.config),
                           "confidence": _confidence(a.get("score", 0)),
                           "criteria": meta.get("criteria", ""),
                           "limitations": meta.get("limitations", [])})
        alerts += self._beaconing(conn)
        alerts += self._dns_anomalies(dns)
        alerts += self._suspicious_outbound(conn)
        alerts.sort(key=lambda a: a.get("score", 0), reverse=True)
        logger.info("DetectionEngine : %d alerte(s)", len(alerts))
        return alerts

    # --- Beaconing ---
    def _beaconing(self, conn: list[dict]) -> list[dict]:
        c = self.config
        groups: dict[tuple, list[float]] = defaultdict(list)
        for e in conn:
            dst, port, ts = e.get(FIELD_DST_IP), e.get(FIELD_DST_PORT), e.get("ts")
            if ts is None or port in c["beacon_ignored_ports"] or not _is_external(dst):
                continue
            groups[(e.get(FIELD_SRC_IP), dst, port, e.get("proto"))].append(float(ts))

        out = []
        for (src, dst, port, proto), times in groups.items():
            if len(times) < c["beacon_min_events"]:
                continue
            times.sort()
            gaps = [b - a for a, b in zip(times, times[1:]) if b - a > 0]
            if len(gaps) < c["beacon_min_events"] - 1:
                continue
            mean = statistics.fmean(gaps)
            cv = statistics.pstdev(gaps) / mean
            if not (c["beacon_min_interval_s"] <= mean <= c["beacon_max_interval_s"]) or cv > c["beacon_max_cv"]:
                continue
            n = len(times)
            score = round(min(0.5 + 0.3 * (1 - cv / c["beacon_max_cv"]) + min(n, 50) / 50 * 0.15, 0.95), 2)
            out.append({
                "rule": "possible_beaconing", "behavior": "beaconing", "severity": "medium",
                "confidence": "high" if n >= 20 and cv <= 0.1 else "medium",
                "score": score, "src_ip": src, "dst_ip": dst,
                "description": f"{src} contacte {dst}:{port} environ toutes les {mean:.0f}s ({n} connexions, CV={cv:.2f}).",
                "criteria": f">= {c['beacon_min_events']} connexions vers une même destination externe, "
                            f"intervalle moyen {c['beacon_min_interval_s']}-{c['beacon_max_interval_s']}s, CV <= {c['beacon_max_cv']}.",
                "thresholds": {k: c[k] for k in ("beacon_min_events", "beacon_max_cv")},
                "evidence": {"dst_port": port, "proto": proto, "connection_count": n,
                             "mean_interval_s": round(mean, 2), "cv": round(cv, 3),
                             "first_seen": times[0], "last_seen": times[-1]},
                "limitations": ["Mises à jour, supervision, clients de messagerie et heartbeats légitimes sont périodiques.",
                                "Un C2 avec jitter élevé échappe à ce critère."],
            })
        return out

    # --- DNS anomalies / tunneling ---
    def _dns_anomalies(self, dns: list[dict]) -> list[dict]:
        c = self.config
        groups: dict[tuple, list[dict]] = defaultdict(list)
        for e in dns:
            q = e.get("query")
            if not isinstance(q, str):
                continue
            sub, parent = split_domain(q)
            if sub and parent not in c["dns_allowlist"]:
                groups[(e.get(FIELD_SRC_IP), parent)].append({"sub": sub, "qtype": e.get("qtype_name")})

        out = []
        for (src, parent), items in groups.items():
            subs = {i["sub"] for i in items}
            if len(subs) < c["dns_min_unique_subdomains"]:
                continue
            ent = statistics.fmean(shannon_entropy(s.replace(".", "")) for s in subs)
            avg_len = statistics.fmean(len(s) for s in subs)
            if ent < c["dns_min_entropy"] or avg_len < c["dns_min_avg_len"]:
                continue
            txt_share = sum(i["qtype"] in ("TXT", "NULL") for i in items) / len(items)
            high = txt_share >= 0.3
            out.append({
                "rule": "possible_dns_tunneling", "behavior": "dns_anomaly",
                "severity": "high" if high else "medium", "confidence": "high" if high else "medium",
                "score": round(min(0.6 + (ent - c["dns_min_entropy"]) * 0.1 + (0.15 if high else 0), 0.95), 2),
                "src_ip": src,
                "description": f"{src} a interrogé {len(subs)} sous-domaines distincts de {parent} "
                               f"(entropie moy. {ent:.2f}, longueur moy. {avg_len:.0f}).",
                "criteria": f">= {c['dns_min_unique_subdomains']} sous-domaines uniques par domaine parent, "
                            f"entropie >= {c['dns_min_entropy']}, longueur moyenne >= {c['dns_min_avg_len']}.",
                "thresholds": {k: c[k] for k in ("dns_min_unique_subdomains", "dns_min_entropy", "dns_min_avg_len")},
                "evidence": {"parent_domain": parent, "unique_subdomains": len(subs), "query_count": len(items),
                             "avg_entropy": round(ent, 2), "avg_length": round(avg_len, 1),
                             "txt_null_share": round(txt_share, 2), "samples": sorted(subs)[:5]},
                "limitations": ["Les CDN et services de télémétrie génèrent des sous-domaines aléatoires (utiliser dns_allowlist).",
                                "Domaine parent déduit sans Public Suffix List.",
                                "Un tunnel lent ou à faible entropie n'est pas détecté."],
            })
        return out

    # --- Connexions sortantes suspectes ---
    def _suspicious_outbound(self, conn: list[dict]) -> list[dict]:
        c = self.config
        ports: dict[tuple, int] = Counter()
        volume: dict[tuple, list[int]] = defaultdict(lambda: [0, 0, 0])
        for e in conn:
            src, dst, port = e.get(FIELD_SRC_IP), e.get(FIELD_DST_IP), e.get(FIELD_DST_PORT)
            if not (_is_internal(src) and _is_external(dst)):
                continue
            if port in c["outbound_suspicious_ports"]:
                ports[(src, dst, port)] += 1
            v = volume[(src, dst)]
            v[0] += e.get("orig_bytes") or 0
            v[1] += e.get("resp_bytes") or 0
            v[2] += 1

        out = []
        for (src, dst, port), n in ports.items():
            out.append({
                "rule": "suspicious_outbound_port", "behavior": "suspicious_outbound", "severity": "medium",
                "confidence": "low", "score": 0.55, "src_ip": src, "dst_ip": dst,
                "description": f"{src} -> {dst}:{port} ({n} connexion(s)) : port couramment associé à des outils offensifs.",
                "criteria": "Connexion interne -> externe vers un port de la liste outbound_suspicious_ports.",
                "thresholds": {"outbound_suspicious_ports": c["outbound_suspicious_ports"]},
                "evidence": {"dst_port": port, "connection_count": n},
                "limitations": ["Un port seul ne prouve rien : de nombreux services légitimes utilisent ces ports (IRC, Tor, jeux)."],
            })
        for (src, dst), (sent, recv, n) in volume.items():
            if sent >= c["outbound_min_upload_bytes"] and sent / (recv + 1) >= c["outbound_min_upload_ratio"]:
                out.append({
                    "rule": "possible_data_exfiltration", "behavior": "suspicious_outbound", "severity": "high",
                    "confidence": "medium", "score": 0.7, "src_ip": src, "dst_ip": dst,
                    "description": f"{src} a envoyé {sent/1e6:.1f} Mo vers {dst} (ratio envoi/réception {sent/(recv+1):.0f}).",
                    "criteria": f"Volume envoyé >= {c['outbound_min_upload_bytes']} octets et ratio >= {c['outbound_min_upload_ratio']}.",
                    "thresholds": {k: c[k] for k in ("outbound_min_upload_bytes", "outbound_min_upload_ratio")},
                    "evidence": {"orig_bytes": sent, "resp_bytes": recv, "connection_count": n},
                    "limitations": ["Sauvegardes cloud, uploads de fichiers et visioconférences ont le même profil."],
                })
        return out