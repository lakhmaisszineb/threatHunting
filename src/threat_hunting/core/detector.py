"""
Module de détection basé sur des règles simples.
Tous les seuils sont argumentés et configurables.
"""

from collections import defaultdict
import logging
from typing import Any, Dict, List

from .constants import (
    FAILED_CONN_STATES,
    FIELD_CONN_STATE,
    FIELD_DST_IP,
    FIELD_DST_PORT,
    FIELD_SRC_IP,
    ZEEK_CONN,
    ZEEK_KEY,
)

logger = logging.getLogger(__name__)


def _event_ts(event: Dict[str, Any]) -> float | None:
    raw = event.get("ts")
    if raw is None:
        return None
    try:
        return float(raw)
    except (TypeError, ValueError):
        return None


def _max_in_window(items: list[tuple[float, Any]], window_s: int) -> tuple[int, set[Any]]:
    """Retourne (nombre max d'éléments ou valeurs uniques dans une fenêtre glissante)."""
    items.sort(key=lambda pair: pair[0])
    left = 0
    best_count = 0
    best_values: set[Any] = set()
    counts: dict[Any, int] = defaultdict(int)

    for right, (ts, val) in enumerate(items):
        counts[val] += 1
        while ts - items[left][0] > window_s:
            old_val = items[left][1]
            counts[old_val] -= 1
            if counts[old_val] <= 0:
                del counts[old_val]
            left += 1
        window_len = right - left + 1
        if window_len > best_count:
            best_count = window_len
        if len(counts) > len(best_values):
            best_values = set(counts.keys())

    return best_count, best_values


class SimpleRuleDetector:
    """
    Détecteur de comportements suspects à base de règles.

    Justification des seuils par défaut :
    - port_scan_threshold = 15 :
      Un scan de ports basique (top 10-20 ports) ou un scan horizontal léger
      génère généralement > 15 ports distincts dans la fenêtre.
    - host_scan_threshold = 10 :
      Un balayage horizontal de >= 10 hôtes distincts dans une fenêtre est atypique
      pour un poste utilisateur normal.
    - connection_burst_threshold = 30 :
      Au-delà de ~30 connexions depuis une même IP source dans la fenêtre temporelle,
      on sort du comportement utilisateur classique.
    - failed_conn_ratio = 0.6 :
      Un taux d'échec > 60% est fortement suspect (scan, brute-force, ou
      service down ciblé).
    - min_connections_for_ratio = 10 :
      En dessous de 10 connexions, le ratio n'est pas statistiquement fiable.
    """

    DEFAULT_CONFIG = {
        "port_scan_threshold": 15,
        "host_scan_threshold": 10,
        "connection_burst_threshold": 30,
        "failed_conn_ratio": 0.6,
        "min_connections_for_ratio": 10,
        "time_window_seconds": 60,
    }

    def __init__(self, config: Dict[str, Any] | None = None):
        self.config = {**self.DEFAULT_CONFIG, **(config or {})}

    def detect(self, normalized_data: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Point d'entrée principal sur les événements Zeek."""
        alerts: List[Dict[str, Any]] = []
        conn_events = normalized_data.get(ZEEK_KEY, {}).get(ZEEK_CONN, [])
        if not conn_events:
            return alerts

        alerts.extend(self._detect_port_scan(conn_events))
        alerts.extend(self._detect_host_scan(conn_events))
        alerts.extend(self._detect_connection_burst(conn_events))
        alerts.extend(self._detect_failed_connections(conn_events))
        logger.info("Détection terminée : %d alerte(s) générée(s)", len(alerts))
        return alerts

    def _detect_port_scan(self, conn_events: List[Dict]) -> List[Dict]:
        src_timed: dict[str, list[tuple[float, Any]]] = defaultdict(list)
        src_all: dict[str, set[Any]] = defaultdict(set)

        for event in conn_events:
            src = event.get(FIELD_SRC_IP)
            dport = event.get(FIELD_DST_PORT)
            if src and dport is not None:
                src_all[src].add(dport)
                ts = _event_ts(event)
                if ts is not None:
                    src_timed[src].append((ts, dport))

        threshold = self.config["port_scan_threshold"]
        window = int(self.config.get("time_window_seconds", 60))
        alerts = []
        for src, all_ports in src_all.items():
            if window > 0 and len(src_timed[src]) >= threshold:
                _, ports = _max_in_window(src_timed[src], window)
            else:
                ports = all_ports

            if len(ports) >= threshold:
                score = min(0.50 + (len(ports) / 50), 0.95)
                alerts.append({
                    "rule": "possible_port_scan",
                    "severity": "medium",
                    "score": round(score, 2),
                    "src_ip": src,
                    "unique_ports": len(ports),
                    "description": f"L'IP {src} a contacté {len(ports)} ports différents (seuil={threshold}).",
                    "evidence": {
                        "ports_sample": sorted(list(ports))[:20],
                        "window_seconds": window,
                    },
                })
        return alerts

    def _detect_host_scan(self, conn_events: List[Dict]) -> List[Dict]:
        src_timed: dict[str, list[tuple[float, Any]]] = defaultdict(list)
        src_all: dict[str, set[Any]] = defaultdict(set)

        for event in conn_events:
            src = event.get(FIELD_SRC_IP)
            dst = event.get(FIELD_DST_IP)
            if src and dst:
                src_all[src].add(dst)
                ts = _event_ts(event)
                if ts is not None:
                    src_timed[src].append((ts, dst))

        threshold = int(self.config.get("host_scan_threshold", 10))
        window = int(self.config.get("time_window_seconds", 60))
        alerts = []
        for src, all_hosts in src_all.items():
            if window > 0 and len(src_timed[src]) >= threshold:
                _, hosts = _max_in_window(src_timed[src], window)
            else:
                hosts = all_hosts

            if len(hosts) >= threshold:
                score = min(0.50 + (len(hosts) / 40), 0.95)
                alerts.append({
                    "rule": "possible_host_scan",
                    "severity": "medium",
                    "score": round(score, 2),
                    "src_ip": src,
                    "unique_hosts": len(hosts),
                    "description": f"L'IP {src} a contacté {len(hosts)} hôtes distincts (seuil={threshold}).",
                    "evidence": {
                        "hosts_sample": sorted(list(hosts))[:20],
                        "window_seconds": window,
                    },
                })
        return alerts

    def _detect_connection_burst(self, conn_events: List[Dict]) -> List[Dict]:
        src_timed: dict[str, list[tuple[float, int]]] = defaultdict(list)
        src_count: dict[str, int] = defaultdict(int)

        for index, event in enumerate(conn_events):
            src = event.get(FIELD_SRC_IP)
            if src:
                src_count[src] += 1
                ts = _event_ts(event)
                if ts is not None:
                    src_timed[src].append((ts, index))

        threshold = self.config["connection_burst_threshold"]
        window = int(self.config.get("time_window_seconds", 60))
        alerts = []
        for src, total in src_count.items():
            if window > 0 and len(src_timed[src]) >= threshold:
                count, _ = _max_in_window(src_timed[src], window)
            else:
                count = total

            if count >= threshold:
                score = min(0.30 + (count / 100), 0.80)
                alerts.append({
                    "rule": "connection_burst",
                    "severity": "low",
                    "score": round(score, 2),
                    "src_ip": src,
                    "connection_count": count,
                    "description": f"L'IP {src} a généré {count} connexions (seuil={threshold}).",
                    "evidence": {"window_seconds": window},
                })
        return alerts

    def _detect_failed_connections(self, conn_events: List[Dict]) -> List[Dict]:
        src_stats = defaultdict(lambda: {"total": 0, "failed": 0})

        for event in conn_events:
            src = event.get(FIELD_SRC_IP)
            state = event.get(FIELD_CONN_STATE, "")
            if src:
                src_stats[src]["total"] += 1
                if state in FAILED_CONN_STATES:
                    src_stats[src]["failed"] += 1

        ratio_threshold = self.config["failed_conn_ratio"]
        min_conn = self.config["min_connections_for_ratio"]
        alerts = []

        for src, stats in src_stats.items():
            if stats["total"] < min_conn:
                continue
            ratio = stats["failed"] / stats["total"]
            if ratio >= ratio_threshold:
                score = min(0.40 + ratio, 0.90)
                alerts.append({
                    "rule": "high_failed_connections",
                    "severity": "medium",
                    "score": round(score, 2),
                    "src_ip": src,
                    "failed_ratio": round(ratio, 2),
                    "total_connections": stats["total"],
                    "description": (
                        f"L'IP {src} a un taux d'échec de {ratio:.0%} "
                        f"({stats['failed']}/{stats['total']}) — seuil={ratio_threshold}."
                    ),
                    "evidence": {
                        "failed": stats["failed"],
                        "total": stats["total"],
                    },
                })
        return alerts
