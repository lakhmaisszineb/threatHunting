"""
Module de recherche et corrélation d'événements associés.
"""

from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, List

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


def _to_epoch(value: Any) -> float | None:
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.timestamp()
        except ValueError:
            return None
    return None


class EventCorrelator:
    """Corrèle les événements liés à une alerte selon fenêtres temporelles, IP, domaines, ports, protocoles et IOC."""

    MAX_RELATED_CONN = 50
    MAX_RELATED_DNS = 20
    MAX_RELATED_WEIRD = 20
    MAX_RELATED_OTHER = 20

    def _matches(
        self,
        event: Dict[str, Any],
        src_ip: str | None,
        dst_ip: str | None,
        domain: str | None,
        port: int | None,
        proto: str | None,
        fingerprint: str | None,
        t_start: float | None,
        t_end: float | None,
        window_seconds: int,
    ) -> bool:
        if fingerprint and event.get("fingerprint") == fingerprint:
            return True

        ev_ts = _to_epoch(event.get("ts") or event.get("timestamp"))
        if t_start is not None and ev_ts is not None:
            low = t_start - window_seconds
            high = (t_end if t_end is not None else t_start) + window_seconds
            if not (low <= ev_ts <= high):
                return False

        ips = {v for v in (src_ip, dst_ip) if v}
        ev_ips = {v for v in (event.get(FIELD_SRC_IP), event.get(FIELD_DST_IP)) if v}
        ip_match = bool(ips & ev_ips)

        ev_domain = event.get("query") or event.get("host") or event.get("server_name")
        domain_match = bool(
            domain and isinstance(ev_domain, str) and (domain == ev_domain or ev_domain.endswith(f".{domain}"))
        )

        if not (ip_match or domain_match):
            return False

        if port is not None and proto:
            ev_port = event.get(FIELD_DST_PORT) or event.get("id.orig_p")
            ev_proto = str(event.get("proto") or event.get("protocol") or "").lower()
            if ev_port is not None and ev_proto:
                return ev_port == port or ev_proto == str(proto).lower()

        return True

    def _filter_events(
        self,
        events: List[Dict[str, Any]],
        **criteria: Any,
    ) -> List[Dict[str, Any]]:
        return [e for e in events if self._matches(e, **criteria)]

    def find_related(
        self,
        alert: Dict[str, Any],
        normalized_data: Dict[str, Any],
        window_seconds: int = 300,
    ) -> Dict[str, Any]:
        ev = alert.get("evidence") if isinstance(alert.get("evidence"), dict) else {}
        src_ip = alert.get("src_ip")
        dst_ip = alert.get("dst_ip")
        domain = ev.get("parent_domain") or ev.get("domain")
        port = ev.get("dst_port")
        proto = ev.get("proto")
        fingerprint = ev.get("fingerprint")
        t_start = _to_epoch(ev.get("first_seen") or alert.get("timestamp"))
        t_end = _to_epoch(ev.get("last_seen") or alert.get("timestamp"))

        if not any((src_ip, dst_ip, domain, fingerprint)):
            return {
                "related_connections": [],
                "related_dns": [],
                "related_weird": [],
                "related_http": [],
                "related_ssl": [],
                "related_notice": [],
                "related_files": [],
                "summary": {
                    "total_related_conn": 0,
                    "total_related_dns": 0,
                    "total_related_weird": 0,
                    "total_related_http": 0,
                    "total_related_ssl": 0,
                },
            }

        zeek = normalized_data.get(ZEEK_KEY, {})
        criteria = {
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "domain": domain,
            "port": port,
            "proto": proto,
            "fingerprint": fingerprint,
            "t_start": t_start,
            "t_end": t_end,
            "window_seconds": window_seconds,
        }

        related_conn = self._filter_events(zeek.get(ZEEK_CONN, []), **criteria)[:self.MAX_RELATED_CONN]
        related_dns = self._filter_events(zeek.get(ZEEK_DNS, []), **criteria)[:self.MAX_RELATED_DNS]
        related_weird = self._filter_events(zeek.get(ZEEK_WEIRD, []), **criteria)[:self.MAX_RELATED_WEIRD]
        related_http = self._filter_events(zeek.get(ZEEK_HTTP, []), **criteria)[:self.MAX_RELATED_OTHER]
        related_ssl = self._filter_events(zeek.get(ZEEK_SSL, []), **criteria)[:self.MAX_RELATED_OTHER]
        related_notice = self._filter_events(zeek.get(ZEEK_NOTICE, []), **criteria)[:self.MAX_RELATED_OTHER]
        related_files = self._filter_events(zeek.get(ZEEK_FILES, []), **criteria)[:self.MAX_RELATED_OTHER]

        return {
            "related_connections": related_conn,
            "related_dns": related_dns,
            "related_weird": related_weird,
            "related_http": related_http,
            "related_ssl": related_ssl,
            "related_notice": related_notice,
            "related_files": related_files,
            "summary": {
                "total_related_conn": len(related_conn),
                "total_related_dns": len(related_dns),
                "total_related_weird": len(related_weird),
                "total_related_http": len(related_http),
                "total_related_ssl": len(related_ssl),
            },
        }

    @staticmethod
    def correlate_alerts(alerts: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Regroupe les alertes liées par IP source/destination ou domaine parent."""
        groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for alert in alerts:
            ev = alert.get("evidence") if isinstance(alert.get("evidence"), dict) else {}
            key = (
                alert.get("src_ip")
                or alert.get("dst_ip")
                or ev.get("parent_domain")
                or alert.get("rule")
                or "unknown"
            )
            groups[str(key)].append(alert)

        correlated: list[dict[str, Any]] = []
        for entity, items in groups.items():
            rules = sorted({str(a.get("rule") or "unknown") for a in items})
            behaviors = sorted({str(a.get("behavior") or "other") for a in items})
            max_score = max((float(a.get("score") or 0) for a in items), default=0.0)
            correlated.append({
                "entity": entity,
                "alert_count": len(items),
                "distinct_rules": len(rules),
                "rules": rules,
                "behaviors": behaviors,
                "max_score": round(max_score, 2),
                "alerts": items,
            })
        correlated.sort(key=lambda g: (g["distinct_rules"], g["max_score"], g["alert_count"]), reverse=True)
        return correlated
