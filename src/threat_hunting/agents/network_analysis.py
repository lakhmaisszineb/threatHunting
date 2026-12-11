"""Analyse réseau déterministe basée sur les événements normalisés."""

from collections import Counter
from typing import Any

from threat_hunting.agents.state import InvestigationState
from threat_hunting.core.evidence import correlate, evaluate
from threat_hunting.core.constants import (
    FIELD_CONN_STATE,
    FIELD_DST_IP,
    FIELD_DST_PORT,
    FIELD_SRC_IP,
    ZEEK_CONN,
    ZEEK_DNS,
    ZEEK_FILES,
    ZEEK_FTP,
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


def _analyze_alert(
    alert: dict[str, Any], zeek: dict[str, list[dict[str, Any]]], expanded: bool = False
) -> dict[str, Any]:
    """Construit une analyse courte et fondée sur les événements disponibles."""
    source_ip = alert.get("src_ip") or alert.get("dst_ip")
    connections = _events_for_ip(zeek.get(ZEEK_CONN, []), source_ip)
    dns_events = _events_for_ip(zeek.get(ZEEK_DNS, []), source_ip)
    weird_events = _events_for_ip(zeek.get(ZEEK_WEIRD, []), source_ip)
    http_events = _events_for_ip(zeek.get(ZEEK_HTTP, []), source_ip)
    ssl_events = _events_for_ip(zeek.get(ZEEK_SSL, []), source_ip)
    notice_events = _events_for_ip(zeek.get(ZEEK_NOTICE, []), source_ip)
    file_events = _events_for_ip(zeek.get(ZEEK_FILES, []), source_ip)
    ftp_events = _events_for_ip(zeek.get(ZEEK_FTP, []), source_ip)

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
        "ftp_event_count": len(ftp_events),
        "ftp_commands": sorted({str(event.get("command")).upper() for event in ftp_events if event.get("command")}),
        "ftp_filenames": [event.get("arg") for event in ftp_events if event.get("command", "").upper() in {"STOR", "RETR"} and event.get("arg")],
        "unique_destination_ips": destination_ips,
        "unique_destination_ports": destination_ports,
        "observed_domains": domains,
        "connection_states": dict(states),
    }

    selected = correlate(alert, zeek, expanded)
    result = evaluate(alert, selected)
    verdict = result["verdict"]
    total_hits = len(connections) + len(dns_events) + len(http_events) + len(ssl_events) + len(notice_events) + len(ftp_events)
    if total_hits == 0:
        conclusion = "Aucun événement de connexion correspondant n'a été trouvé dans les données chargées."
        confidence = "low"
    else:
        conclusion = {
            "supported": "Les événements corrélés soutiennent le comportement détecté, sans confirmer une compromission.",
            "refuted": "Les événements corrélés contredisent le comportement supposé.",
            "mixed": "Les éléments favorables et contraires se contredisent.",
            "inconclusive": "Les événements disponibles ne permettent ni de soutenir ni de réfuter le comportement.",
        }[verdict]
        confidence = "medium" if verdict == "supported" else "low"

    return {
        "alert_rule": alert.get("rule"),
        "source_ip": source_ip,
        "destination_ip": alert.get("dst_ip"),
        "conclusion": conclusion,
        "confidence": confidence,
        "verdict": verdict,
        "supporting_evidence": result["supporting"],
        "contradicting_evidence": result["contradicting"],
        "correlation": {
            "scope": "expanded" if expanded else "strict",
            "connections": len(selected["conn"]),
            "dns_queries": len(selected["dns"]),
            "sessions": selected["sessions"],
            "unexamined_events": selected["unexamined"],
        },
        "evidence": evidence,
    }


def _update_hypotheses(
    hypotheses: list[dict[str, Any]], analyses: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Met à jour le statut de chaque hypothèse selon l'analyse de son alerte."""
    updated = []
    for hyp in hypotheses:
        index = hyp.get("alert_index")
        if index is None or index >= len(analyses):
            updated.append(hyp)
            continue
        analysis = analyses[index]
        verdict = analysis["verdict"]
        status = {"supported": "supported", "refuted": "refuted"}.get(verdict, "inconclusive")
        support, against = analysis["supporting_evidence"], analysis["contradicting_evidence"]
        kind = hyp.get("kind", "primary")
        if kind == "untestable_alternative":
            status, support, against = "inconclusive", [], []
        elif kind == "service_unavailable":
            # Échecs concentrés sur une seule cible : panne plausible ; dispersés : sondage.
            targets = len(analysis["evidence"]["unique_destination_ips"]) * len(
                analysis["evidence"]["unique_destination_ports"]
            )
            concentrated = verdict == "supported" and targets == 1
            status = "supported" if concentrated else "refuted" if verdict in ("supported", "refuted") else "inconclusive"
            support, against = (support, []) if concentrated else ([], support or against)
        elif kind == "primary" and hyp.get("rule") == "high_failed_connections" and verdict == "supported":
            targets = len(analysis["evidence"]["unique_destination_ips"]) * len(
                analysis["evidence"]["unique_destination_ports"]
            )
            if targets == 1:
                status = "inconclusive"
        updated.append({**hyp, "status": status,
                        "supporting_evidence": support, "contradicting_evidence": against})
    return updated


def network_analysis_agent(state: InvestigationState) -> dict[str, Any]:
    """Corrèle les événements, teste les hypothèses et trace les preuves."""
    normalized_data = state.get("normalized_data", {})
    zeek = normalized_data.get(ZEEK_KEY, {})
    attempts = int(state.get("investigation_attempts", 0))
    targets = set(state.get("reanalysis_targets") or [])
    previous = (state.get("network_analysis") or {}).get("analyses", [])
    analyses = [
        previous[i] if previous and i not in targets and i < len(previous)
        else _analyze_alert(alert, zeek, expanded=i in targets)
        for i, alert in enumerate(state.get("alerts", []))
    ]

    return {
        "network_analysis": {
            "analyses": analyses,
            "total_analyzed_alerts": len(analyses),
            "reanalysed_alerts": sorted(targets),
            "source": normalized_data.get("source", "normalized_zeek_events"),
        },
        "hypotheses": _update_hypotheses(state.get("hypotheses", []), analyses),
        "current_step": "network_analysis_completed",
        "investigation_attempts": 2 if attempts == 1 else attempts,
        "messages": [f"[network_agent] {len(targets) or len(analyses)} alerte(s) analysée(s)"],
    }
