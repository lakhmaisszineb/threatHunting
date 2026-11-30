"""Extraction d'IOC et enrichissement CTI (VirusTotal si configuré, sinon statut explicite)."""

import ipaddress
from typing import Any

from threat_hunting import config
from threat_hunting.agents.state import InvestigationState
from threat_hunting.core.constants import FIELD_DST_IP, FIELD_SRC_IP, ZEEK_CONN, ZEEK_DNS, ZEEK_KEY


def _is_ip(value: Any) -> bool:
    """Vérifie qu'une valeur est une adresse IPv4 ou IPv6 valide."""
    if not isinstance(value, str):
        return False
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _is_global_ip(value: str) -> bool:
    return ipaddress.ip_address(value).is_global


def _add_ioc(
    findings: dict[tuple[str, str], dict[str, Any]],
    value: Any,
    ioc_type: str,
    source: str,
    source_ip: str | None = None,
) -> None:
    """Ajoute un IOC en regroupant ses différentes références de preuve."""
    if not isinstance(value, str) or not value:
        return
    key = (ioc_type, value)
    finding = findings.setdefault(
        key,
        {
            "type": ioc_type,
            "value": value,
            "observed": True,
            "cti_status": "not_checked",
            "cti_sources": [],
            "confidence": "low",
            "evidence_references": [],
        },
    )
    if source not in finding["evidence_references"]:
        finding["evidence_references"].append(source)
    if source_ip and source_ip not in finding.setdefault("related_source_ips", []):
        finding["related_source_ips"].append(source_ip)


def _default_provider():
    """Fournisseur CTI configuré, ou None (fonctionnement hors ligne)."""
    if config.VIRUSTOTAL_API_KEY:
        from threat_hunting.tools.virustotal import VirusTotalClient
        return VirusTotalClient(config.VIRUSTOTAL_API_KEY, config.CTI_TIMEOUT, config.VT_MIN_INTERVAL)
    return None


def _priority(finding: dict[str, Any], alerts: list[dict[str, Any]]) -> int:
    """Plus petit = enrichi en premier : IOC cités par une alerte, puis les autres."""
    ips = {a.get(k) for a in alerts for k in ("src_ip", "dst_ip")}
    parents = {a.get("evidence", {}).get("parent_domain") for a in alerts}
    value = finding["value"]
    if value in ips or value in parents:
        return 0
    return 1


def _enrich(findings: list[dict[str, Any]], alerts: list[dict[str, Any]], provider) -> dict[str, int]:
    """Enrichit en place. Respecte CTI_MAX_LOOKUPS et s'arrête si quota/authentification en échec."""
    counts: dict[str, int] = {}
    budget = config.CTI_MAX_LOOKUPS
    halted: str | None = None

    for f in sorted(findings, key=lambda x: _priority(x, alerts)):
        if f["type"] == "ip" and not _is_global_ip(f["value"]):
            f["cti_status"] = "skipped_private"
        elif provider is None:
            f["cti_status"] = "not_configured"
        elif halted:
            f["cti_status"] = halted
        elif budget <= 0:
            f["cti_status"] = "skipped_limit"
        else:
            budget -= 1
            res = provider.lookup(f["type"], f["value"])
            f["cti_status"] = res["status"]
            if res["status"] == "enriched":
                f["cti_sources"].append(res["provider"])
                f["cti"] = {k: res[k] for k in ("verdict", "stats", "reputation", "country", "owner")}
                f["confidence"] = "medium" if res["verdict"] in ("malicious", "suspicious") else "low"
            elif res["status"] in ("rate_limited", "auth_error"):
                halted = res["status"]       # inutile d'insister : on évite de brûler le quota
        counts[f["cti_status"]] = counts.get(f["cti_status"], 0) + 1
    return counts


def ioc_cti_agent(state: InvestigationState) -> dict[str, Any]:
    """Extrait les IOC observés puis les enrichit si une source CTI est configurée."""
    findings: dict[tuple[str, str], dict[str, Any]] = {}
    zeek = state.get("normalized_data", {}).get(ZEEK_KEY, {})

    for event_index, event in enumerate(zeek.get(ZEEK_CONN, [])):
        source_ip = event.get(FIELD_SRC_IP)
        for field in (FIELD_SRC_IP, FIELD_DST_IP):
            value = event.get(field)
            if _is_ip(value):
                _add_ioc(findings, value, "ip", f"zeek.conn[{event_index}].{field}", source_ip=source_ip)

    for event_index, event in enumerate(zeek.get(ZEEK_DNS, [])):
        source_ip = event.get(FIELD_SRC_IP)
        for field in ("query", "answers"):
            value = event.get(field)
            for item in (value if isinstance(value, list) else [value]):
                if isinstance(item, str) and not _is_ip(item):
                    _add_ioc(findings, item, "domain", f"zeek.dns[{event_index}].{field}", source_ip=source_ip)

    ioc_findings = list(findings.values())
    counts = _enrich(ioc_findings, state.get("alerts", []), _default_provider())
    return {
        "ioc_findings": ioc_findings,
        "current_step": "ioc_cti_completed",
        "messages": [f"[ioc_cti_agent] {len(ioc_findings)} IOC(s) extrait(s) ; statuts CTI : {counts or 'aucun'}"],
    }
