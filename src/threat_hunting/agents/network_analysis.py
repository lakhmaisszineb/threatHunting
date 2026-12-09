"""Analyse réseau déterministe basée sur les événements normalisés."""

from collections import Counter
from typing import Any

from threat_hunting.agents.state import InvestigationState
from threat_hunting.core.constants import (
    FIELD_CONN_STATE,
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


def _events_for_ip(events: list[dict[str, Any]], ip: str | None) -> list[dict[str, Any]]:
    """Retourne les événements associés à l'adresse IP (source ou destination)."""
    if not ip:
        return []
    return [
        event for event in events
        if event.get(FIELD_SRC_IP) == ip or event.get(FIELD_DST_IP) == ip
    ]


def _analyze_alert(alert: dict[str, Any], zeek: dict[str, list[dict[str, Any]]]) -> dict[str, Any]:
    """Construit une analyse courte et fondée sur les événements disponibles."""
    source_ip = alert.get("src_ip") or alert.get("dst_ip")
    connections = _events_for_ip(zeek.get(ZEEK_CONN, []), source_ip)
    dns_events = _events_for_ip(zeek.get(ZEEK_DNS, []), source_ip)
    weird_events = _events_for_ip(zeek.get(ZEEK_WEIRD, []), source_ip)
    http_events = _events_for_ip(zeek.get(ZEEK_HTTP, []), source_ip)
    ssl_events = _events_for_ip(zeek.get(ZEEK_SSL, []), source_ip)
    notice_events = _events_for_ip(zeek.get(ZEEK_NOTICE, []), source_ip)
    file_events = _events_for_ip(zeek.get(ZEEK_FILES, []), source_ip)

    destination_ips = sorted({event.get(FIELD_DST_IP) for event in connections if event.get(FIELD_DST_IP)})
    destination_ports = sorted({event.get(FIELD_DST_PORT) for event in connections if event.get(FIELD_DST_PORT) is not None})
    states = Counter(event.get(FIELD_CONN_STATE, "unknown") for event in connections)
    domains = sorted({
        event.get("query") or event.get("host") or event.get("server_name")
        for event in (dns_events + http_events + ssl_events)
        if event.get("query") or event.get("host") or event.get("server_name")
    })[:15]

    evidence = {
        "alert_rule": alert.get("rule"),
        "source_ip": source_ip,
        "connection_count": len(connections),
        "dns_event_count": len(dns_events),
        "weird_event_count": len(weird_events),
        "http_event_count": len(http_events),
        "ssl_event_count": len(ssl_events),
        "notice_event_count": len(notice_events),
        "file_event_count": len(file_events),
        "unique_destination_ips": destination_ips,
        "unique_destination_ports": destination_ports,
        "observed_domains": domains,
        "connection_states": dict(states),
    }

    total_hits = len(connections) + len(dns_events) + len(http_events) + len(ssl_events) + len(notice_events)
    if total_hits == 0:
        conclusion = "Aucun événement de connexion correspondant n'a été trouvé dans les données chargées."
        confidence = "low"
    else:
        conclusion = "Les événements disponibles soutiennent le comportement détecté, sans confirmer une compromission."
        confidence = "medium"

    return {
        "alert_rule": alert.get("rule"),
        "source_ip": source_ip,
        "conclusion": conclusion,
        "confidence": confidence,
        "evidence": evidence,
    }


def network_analysis_agent(state: InvestigationState) -> dict[str, Any]:
    """Analyse les connexions, DNS, HTTP, SSL, notices, fichiers et événements atypiques liés aux alertes."""
    normalized_data = state.get("normalized_data", {})
    zeek = normalized_data.get(ZEEK_KEY, {})
    analyses = [_analyze_alert(alert, zeek) for alert in state.get("alerts", [])]

    return {
        "network_analysis": {
            "analyses": analyses,
            "total_analyzed_alerts": len(analyses),
            "source": normalized_data.get("source", "normalized_zeek_events"),
        },
        "current_step": "network_analysis_completed",
        "investigation_attempts": 2 if int(state.get("investigation_attempts", 0)) == 1 else int(state.get("investigation_attempts", 0)),
        "messages": [f"[network_agent] {len(analyses)} alerte(s) analysée(s)"],
    }
