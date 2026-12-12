"""Superviseur déterministe : valide la cohérence des résultats et assemble le rapport final."""

from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Any

from threat_hunting.agents.ioc_cti import _add_context
from threat_hunting.agents.state import InvestigationState

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}

RECOMMENDATIONS = {
    "port_scanning": "Identifier l'hôte source et vérifier s'il s'agit d'un scanner autorisé ; sinon l'isoler et examiner ses journaux.",
    "beaconing": "Identifier le processus à l'origine des connexions périodiques et vérifier la légitimité de la destination.",
    "dns_anomaly": "Examiner le domaine parent et les requêtes de l'hôte ; envisager un blocage DNS temporaire après validation.",
    "suspicious_outbound": "Vérifier l'autorisation du flux sortant, son contenu et la destination ; restreindre l'egress si injustifié.",
    "ids_siem_alert": "Corréler l'alerte IDS/SIEM avec les journaux système et réseau associés avant toute remédiation.",
}
GENERAL_RECOMMENDATIONS = [
    "Vérifier le rôle et l'autorisation de l'hôte source.",
    "Examiner les journaux de l'hôte et la période exacte des événements.",
]


def _check_consistency(state: InvestigationState) -> list[dict[str, str]]:
    """Détecte les incohérences entre alertes, preuves, hypothèses, IOC et mappings."""
    checks: list[dict[str, str]] = []
    alerts = state.get("alerts", [])
    analyses = (state.get("network_analysis") or {}).get("analyses", [])

    for a in analyses:
        ev = a.get("evidence", {})
        has_network_ev = any(
            ev.get(k)
            for k in (
                "connection_count",
                "dns_event_count",
                "http_event_count",
                "ssl_event_count",
                "notice_event_count",
                "ftp_event_count",
            )
        )
        if not has_network_ev:
            checks.append({"code": "alert_without_evidence", "level": "warning",
                           "message": f"Alerte {a.get('alert_rule')} ({a.get('source_ip')}) : aucun événement correspondant dans les données chargées."})
    covered = {h.get("alert_index", i) for i, h in enumerate(state.get("hypotheses", []))}
    if len(covered) != len(alerts):
        checks.append({"code": "hypothesis_mismatch", "level": "warning",
                       "message": f"{len(alerts)} alerte(s) mais {len(covered)} couverte(s) par une hypothèse."})
    for a in analyses:
        if a.get("verdict") in ("mixed", "refuted"):
            checks.append({"code": f"evidence_{a['verdict']}", "level": "warning",
                           "message": f"Alerte {a.get('alert_rule')} ({a.get('source_ip')}) : {a.get('conclusion')}"})

    alert_ips = {a.get(k) for a in alerts for k in ("src_ip", "dst_ip")}
    for ioc in state.get("ioc_findings", []):
        verdict = (ioc.get("cti") or {}).get("verdict")
        if verdict in ("malicious", "suspicious") and ioc["value"] not in alert_ips:
            checks.append({"code": "cti_signal_without_alert", "level": "warning",
                           "message": f"{ioc['value']} est jugé {verdict} par la CTI sans alerte associée : à examiner."})
    for m in state.get("mitre_mappings", []):
        if m.get("attack_data") != "verified":
            checks.append({"code": "mitre_unverified", "level": "info",
                           "message": f"{m['technique_id']} non vérifiée dans STIX (bundle absent)."})
            break
    return checks


def _cti_summary(iocs: list[dict[str, Any]]) -> dict[str, Any]:
    statuses = Counter(i.get("cti_status", "not_checked") for i in iocs)
    flagged = [{"value": i["value"], "type": i["type"], "verdict": i["cti"]["verdict"]}
               for i in iocs if (i.get("cti") or {}).get("verdict") in ("malicious", "suspicious")]
    return {"statuses": dict(statuses), "flagged": flagged}


def _group_behaviors(alerts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for a in alerts:
        groups[a.get("behavior") or a.get("rule", "unknown")].append(a)
    out = []
    for behavior, items in groups.items():
        top = max(items, key=lambda a: SEVERITY_ORDER.get(a.get("severity", "low"), 0))
        out.append({
            "behavior": behavior, "alert_count": len(items),
            "max_severity": top.get("severity", "low"),
            "confidence": top.get("confidence", "unknown"),
            "rules": sorted({a.get("rule") for a in items}),
            "source_ips": sorted({a.get("src_ip") for a in items if a.get("src_ip")}),
            "criteria": top.get("criteria", ""),
        })
    return out


def _build_conclusion(state: InvestigationState, cti: dict[str, Any]) -> tuple[str, str]:
    """Conclusion prudente. 'high' exige deux signaux indépendants ; jamais de compromission affirmée."""
    alerts = state.get("alerts", [])
    analyses = (state.get("network_analysis") or {}).get("analyses")
    if not alerts:
        return ("Aucun comportement suspect n'a été détecté dans les données analysées. "
                "Cela ne prouve pas l'absence de menace."), "low"
    if not analyses:
        return "Des alertes existent, mais les données réseau associées sont insuffisantes.", "low"

    refuted = {i for i, a in enumerate(analyses) if a.get("verdict") == "refuted"}
    # "mixed" : des éléments favorables existent, contredits par d'autres.
    supported = any(a.get("verdict") != "refuted" and a.get("supporting_evidence") for a in analyses)
    alerts = [a for i, a in enumerate(alerts) if i not in refuted]
    if not alerts:
        return "Les événements corrélés contredisent les comportements signalés.", "low"
    observed = any(
        value for a in analyses for key, value in (a.get("evidence") or {}).items() if key.endswith("_event_count")
    ) or any((a.get("evidence") or {}).get("connection_count") for a in analyses)
    if not observed:
        return (
            "Des comportements ont été signalés, mais aucun événement réseau correspondant n'est disponible. "
            "Une compromission ne peut pas être confirmée, et cette absence de preuve n'écarte pas une menace.",
            "low",
        )
    behaviors_per_ip = defaultdict(set)
    for a in alerts:
        behaviors_per_ip[a.get("src_ip")].add(a.get("behavior") or a.get("rule"))
    corroborated = bool(cti["flagged"]) or any(len(b) >= 2 for b in behaviors_per_ip.values())
    strong = any(a.get("confidence") == "high" for a in alerts)
    confidence = "high" if corroborated and strong else "medium"
    finding = (
        "Des comportements réseau suspects sont soutenus par les événements disponibles. "
        if supported else
        "Des comportements suspects sont signalés, mais les événements disponibles ne suffisent pas à les étayer. "
    )
    return finding + "Une compromission ne peut pas être confirmée avec ces seules données.", confidence


def _categorize_findings(
    alerts: list[dict[str, Any]],
    analyses: list[dict[str, Any]],
    hypotheses: list[dict[str, Any]],
    cti: dict[str, Any],
    checks: list[dict[str, str]],
    limitations: list[str],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    """Distingue explicitement : confirmés, suspects, hypothèses non vérifiées, preuves manquantes."""
    flagged_values = {f["value"] for f in cti.get("flagged", [])}
    evidence_by_rule_ip = {
        (a.get("alert_rule"), a.get("source_ip")): a.get("evidence", {})
        for a in analyses
    }

    confirmed_findings: list[dict[str, Any]] = []
    suspicious_observations: list[dict[str, Any]] = []

    for index, alert in enumerate(alerts):
        verdict = analyses[index].get("verdict") if index < len(analyses) else None
        ev = evidence_by_rule_ip.get((alert.get("rule"), alert.get("src_ip")), {})
        has_network = any(
            ev.get(k)
            for k in ("connection_count", "dns_event_count", "http_event_count", "ssl_event_count", "notice_event_count", "ftp_event_count")
        )
        ioc_corroborated = alert.get("src_ip") in flagged_values or alert.get("dst_ip") in flagged_values
        entry = {
            "rule": alert.get("rule"),
            "behavior": alert.get("behavior"),
            "severity": alert.get("severity", "low"),
            "src_ip": alert.get("src_ip"),
            "dst_ip": alert.get("dst_ip"),
            "description": alert.get("description"),
            "has_network_evidence": has_network,
            "network_verdict": verdict,
            "ioc_corroborated": ioc_corroborated,
        }
        if verdict == "supported" and ioc_corroborated and alert.get("confidence") == "high":
            confirmed_findings.append(entry)
        else:
            suspicious_observations.append(entry)

    unverified_hypotheses = [
        {
            "id": h.get("id"),
            "title": h.get("title"),
            "rule": h.get("rule"),
            "source_ip": h.get("source_ip"),
            "evidence_to_collect": h.get("evidence_to_collect", []),
        }
        for h in hypotheses
        if h.get("status") != "refuted"      # "supported" n'est pas "confirmé"
    ]

    missing_evidence = [c["message"] for c in checks]
    for lim in limitations:
        if "Aucun enrichissement CTI" in lim or "STIX" in lim:
            missing_evidence.append(lim)

    return confirmed_findings, suspicious_observations, unverified_hypotheses, missing_evidence


def supervisor_node(state: InvestigationState) -> dict[str, Any]:
    """Vérifie la cohérence des résultats et assemble un rapport structuré."""
    alerts = state.get("alerts", [])
    iocs = state.get("ioc_findings", [])
    hypotheses = state.get("hypotheses", [])
    analyses = (state.get("network_analysis") or {}).get("analyses", [])
    _add_context(iocs, state)      # statuts d'hypothèses éventuellement révisés
    cti = _cti_summary(iocs)
    conclusion, confidence = _build_conclusion(state, cti)
    behaviors = _group_behaviors(alerts)
    highest = max((a.get("severity", "low") for a in alerts), key=lambda s: SEVERITY_ORDER.get(s, 0), default="none")
    checks = _check_consistency(state)

    limitations = ["Les comportements détectés sont des signaux qui nécessitent une validation humaine."]
    cti_statuses = cti["statuses"]
    if not cti_statuses or set(cti_statuses) <= {"not_configured", "skipped_private", "not_checked"}:
        limitations.append("Aucun enrichissement CTI externe n'a été effectué (clé API absente ou IOC privés).")
    elif any(s in cti_statuses for s in ("rate_limited", "timeout", "unavailable", "auth_error", "skipped_limit")):
        limitations.append("L'enrichissement CTI est partiel (quota, délai, erreur ou limite de requêtes).")
    if any(m.get("attack_data") != "verified" for m in state.get("mitre_mappings", [])):
        limitations.append("Les correspondances MITRE n'ont pas été validées contre le bundle STIX.")
    for a in alerts:
        for lim in a.get("limitations", []):
            if lim not in limitations:
                limitations.append(lim)

    recommendations = list(GENERAL_RECOMMENDATIONS)
    for b in behaviors:
        rec = RECOMMENDATIONS.get(b["behavior"])
        if rec and rec not in recommendations:
            recommendations.append(rec)

    confirmed_findings, suspicious_observations, unverified_hypotheses, missing_evidence = _categorize_findings(
        alerts, analyses, hypotheses, cti, checks, limitations
    )

    summary = (f"{len(alerts)} alerte(s) couvrant {len(behaviors)} comportement(s) ; "
               f"sévérité maximale : {highest} ; {len(iocs)} IOC observé(s) ; "
               f"{len(state.get('mitre_mappings', []))} technique(s) ATT&CK associée(s).")

    report = {
        "meta": {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "version": "0.3.0",
            "type": "investigation_report",
            "mode": state.get("mode", "proactive_hunting"),
            "source": state.get("source"),
            "llm_assisted": False,
        },
        "summary": summary,
        "llm_analyst_note": None,     # renseigné par l'adaptateur LLM
        "highest_severity": highest,
        "observed_facts": [
            state.get("normalized_data", {}).get("summary", {}),
            {"alert_count": len(alerts)},
        ],
        "confirmed_findings": confirmed_findings,
        "suspicious_observations": suspicious_observations,
        "unverified_hypotheses": unverified_hypotheses,
        "missing_evidence": missing_evidence,
        "recommended_next_steps": recommendations,
        "suspicious_behaviors": behaviors,
        "alerts": alerts,
        "hypotheses": hypotheses,
        "refuted_hypotheses": [h for h in hypotheses if h.get("status") == "refuted"],
        "network_analysis": state.get("network_analysis", {}),
        "ioc_findings": iocs,
        "cti_summary": cti,
        "mitre_mappings": state.get("mitre_mappings", []),
        "consistency_checks": checks,
        "conclusion": conclusion,
        "confidence": confidence,
        "limitations": limitations,
        "recommendations": recommendations,
    }
    # Nouvelle passe uniquement si elle peut apporter des événements non encore examinés.
    attempts = int(state.get("investigation_attempts", 0))
    targets = [] if attempts else [
        i for i, a in enumerate(analyses)
        if a.get("verdict") in ("inconclusive", "mixed")
        and a.get("correlation", {}).get("unexamined_events", 0) > 0
    ]
    return {
        "final_report": report,
        "investigation_attempts": 1 if targets else attempts,
        "reanalysis_targets": targets if targets else state.get("reanalysis_targets", []),
        "current_step": "supervisor_completed",
        "messages": [f"[supervisor] Rapport créé ; {len(targets)} alerte(s) à réexaminer"],
    }
