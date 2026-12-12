"""
Mapping MITRE ATT&CK fondé sur le comportement et ses preuves, pas sur un nom d'alerte.
Les noms, tactiques et URL proviennent du bundle STIX officiel (voir core/mitre_data.py).
"""

import ipaddress
from pathlib import Path
from typing import Any

from threat_hunting import config
from threat_hunting.agents.state import InvestigationState
from threat_hunting.core.constants import FIELD_DST_IP, FIELD_SRC_IP, ZEEK_CONN, ZEEK_KEY
from threat_hunting.core.mitre_data import load_attack_index
from threat_hunting.core.rag import retrieve_knowledge

CONF_ORDER = ["low", "medium", "high"]
_MITRE_INDEX_CACHE: dict[str, Any] = {}


def _cap(alert_conf: str | None, ceiling: str) -> str:
    """La confiance du mapping ne dépasse ni celle de l'alerte, ni un plafond propre à la technique."""
    ranks = [CONF_ORDER.index(c) for c in (alert_conf or "medium", ceiling) if c in CONF_ORDER]
    return CONF_ORDER[min(ranks)]


def _scan_scope(src_ip: str | None, zeek: dict[str, list[dict[str, Any]]]) -> str:
    """'external' si la majorité des destinations contactées par la source sont publiques."""
    dsts = {e.get(FIELD_DST_IP) for e in zeek.get(ZEEK_CONN, []) if e.get(FIELD_SRC_IP) == src_ip}
    flags = []
    for d in dsts:
        try:
            flags.append(ipaddress.ip_address(d).is_global)
        except (ValueError, TypeError):
            continue
    return "external" if flags and sum(flags) / len(flags) > 0.5 else "internal"


def _candidates(alert: dict[str, Any], zeek: dict[str, Any]) -> list[tuple[str, str, str]]:
    """[(technique_id, plafond de confiance, justification)] selon le comportement observé."""
    rule, ev = alert.get("rule"), alert.get("evidence", {})
    if rule in ("possible_port_scan", "possible_host_scan"):
        if _scan_scope(alert.get("src_ip"), zeek) == "external":
            return [("T1595", "medium", "Une source contacte de nombreuses cibles ou ports externes : compatible avec un scan actif.")]
        return [("T1046", "medium", "Une source contacte de nombreuses cibles ou ports internes : compatible avec une découverte de services.")]
    if rule == "possible_beaconing":
        return [("T1071", "low", "Connexions régulières vers une destination externe, compatibles avec un canal de commande ; le protocole applicatif n'est pas établi.")]
    if rule == "possible_dns_tunneling":
        out = [("T1071.004", "medium", "Sous-domaines nombreux et à forte entropie sous un même domaine parent : compatible avec un canal via DNS.")]
        if ev.get("txt_null_share", 0) >= 0.3:
            out.append(("T1572", "medium", "Part élevée de requêtes TXT/NULL : compatible avec l'encapsulation de données dans DNS."))
        return out
    if rule == "suspicious_outbound_port":
        return [("T1571", "low", "Connexion sortante vers un port rarement utilisé par des services légitimes ; un port seul ne prouve rien.")]
    if rule == "possible_data_exfiltration":
        return [("T1048", "low", "Volume sortant fortement asymétrique ; compatible avec une exfiltration, mais aussi avec un upload légitime.")]
    if rule in ("ftp_external_upload", "ftp_multiple_uploads", "ftp_sensitive_upload"):
        evidence = ev.get("evidence") if isinstance(ev.get("evidence"), dict) else ev
        if evidence.get("associated_data_connections") or evidence.get("observed_transfer"):
            return [("T1048.003", "medium", "Des commandes FTP STOR sont corrélées à une destination externe et, lorsque disponible, à une connexion de données passive : comportement compatible avec une exfiltration sur protocole non chiffré.")]
    if rule == "ftp_cleartext_authentication":
        return [("T1048.003", "low", "Des commandes USER/PASS FTP en clair sont observées ; cela documente un protocole non chiffré mais ne prouve ni vol ni compromission des identifiants.")]
    return []  # connection_burst, high_failed_connections : pas de technique justifiable avec ces seules preuves


def mitre_mapping_agent(state: InvestigationState) -> dict[str, Any]:
    """Associe uniquement les comportements disposant d'une justification suffisante."""
    index = _get_index()
    zeek = state.get("normalized_data", {}).get(ZEEK_KEY, {})
    mappings: list[dict[str, Any]] = []
    seen: set[tuple[str, str | None]] = set()
    skipped = 0

    analyses = (state.get("network_analysis") or {}).get("analyses", [])
    for alert_index, alert in enumerate(state.get("alerts", [])):
        analysis = analyses[alert_index] if alert_index < len(analyses) else {}
        verdict = analysis.get("verdict")
        if verdict == "refuted":          # le comportement est contredit : aucun mapping
            skipped += 1
            continue
        for tid, ceiling, why in _candidates(alert, zeek):
            key = (tid, alert.get("src_ip"))
            if key in seen:
                continue
            seen.add(key)
            entry = index.get(tid)
            if index and not entry:          # technique absente ou dépréciée dans STIX : on n'invente pas
                skipped += 1
                continue
            mappings.append({
                "technique_id": tid,
                "technique_name": entry["name"] if entry else None,
                "tactics": entry["tactics"] if entry else [],
                "tactic": ", ".join(entry["tactics"]) if entry else None,
                "description": entry.get("description") if entry else None,
                "url": entry["url"] if entry else None,
                "references": entry.get("references", []) if entry else [],
                "attack_data": "verified" if entry else "stix_unavailable",
                "justification": why,
                "source_rule": alert.get("rule"),
                "source_ip": alert.get("src_ip"),
                "evidence_status": "supported_behavior_not_confirmed_attack",
                "confidence": _cap(
                    alert.get("confidence"), "low" if verdict in ("inconclusive", "mixed") else ceiling
                ),
                "network_verdict": verdict or "not_analysed",
                "supporting_evidence": analysis.get("supporting_evidence", []),
                "knowledge_references": retrieve_knowledge(f"{tid} {alert.get('rule')}", limit=2, mitre_index=index),
            })

    note = "" if index else " ; STIX absent (python scripts/download_mitre.py)"
    return {
        "mitre_mappings": mappings,
        "current_step": "mitre_mapping_completed",
        "messages": [f"[mitre_agent] {len(mappings)} mapping(s) produite(s), {skipped} écartée(s){note}"],
    }


def _get_index() -> dict[str, dict[str, Any]]:
    stix = Path(config.MITRE_STIX_PATH)
    cache = stix.with_name("attack_index.json")
    signature = (
        str(stix),
        stix.stat().st_mtime_ns if stix.exists() else 0,
        stix.stat().st_size if stix.exists() else 0,
        cache.stat().st_mtime_ns if cache.exists() else 0,
        cache.stat().st_size if cache.exists() else 0,
    )
    cached_signature = _MITRE_INDEX_CACHE.get("signature")
    if cached_signature != signature:
        _MITRE_INDEX_CACHE["signature"] = signature
        _MITRE_INDEX_CACHE["index"] = load_attack_index(stix, cache)
    return _MITRE_INDEX_CACHE.get("index", {})


def refresh_mitre_index() -> dict[str, dict[str, Any]]:
    _MITRE_INDEX_CACHE.clear()
    return _get_index()
