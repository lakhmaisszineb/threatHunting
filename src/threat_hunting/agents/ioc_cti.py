"""Extraction d'IOC (IP, domaines, URL, empreintes) et enrichissement CTI (local + VirusTotal/ThreatFox optionnels)."""

import ipaddress
import logging
import re
from typing import Any

from threat_hunting import config
from threat_hunting.agents.state import InvestigationState
from threat_hunting.core.constants import (
    FIELD_DST_IP,
    FIELD_SRC_IP,
    ZEEK_CONN,
    ZEEK_DNS,
    ZEEK_FILES,
    ZEEK_HTTP,
    ZEEK_KEY,
    ZEEK_SSL,
)
from threat_hunting.tools.local_ioc import LocalIOCFeedStore

logger = logging.getLogger(__name__)

HASH_RE = re.compile(r"^(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})$")
URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)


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


def _is_hash(value: Any) -> bool:
    return isinstance(value, str) and bool(HASH_RE.fullmatch(value.strip()))


def _add_ioc(
    findings: dict[tuple[str, str], dict[str, Any]],
    value: Any,
    ioc_type: str,
    source: str,
    source_ip: str | None = None,
) -> None:
    """Ajoute un IOC en regroupant ses différentes références de preuve."""
    if not isinstance(value, str) or not value.strip():
        return
    clean = value.strip()
    key = (ioc_type, clean)
    finding = findings.setdefault(
        key,
        {
            "type": ioc_type,
            "value": clean,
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


class _CompositeProvider:
    """Chaîne optionnelle de fournisseurs CTI externes (VirusTotal / ThreatFox)."""

    def __init__(self, providers: list[Any]):
        self.providers = providers
        self._disabled: list[Any] = []

    def lookup(self, ioc_type: str, value: str) -> dict[str, Any]:
        last: dict[str, Any] = {"status": "not_found"}
        blocked: dict[str, Any] | None = None
        for prov in self.providers:
            if prov in self._disabled:      # quota ou clé en défaut : on ne l'interroge plus
                continue
            res = prov.lookup(ioc_type, value)
            if res.get("status") == "enriched":
                return res
            if res.get("status") in ("rate_limited", "auth_error"):
                self._disabled.append(prov)
                blocked = res
                continue
            last = res
        if blocked and len(self._disabled) == len(self.providers):
            return blocked
        return last


def _default_provider():
    """Fournisseur CTI externe configuré, ou None (fonctionnement hors ligne)."""
    providers: list[Any] = []
    if config.VIRUSTOTAL_API_KEY:
        from threat_hunting.tools.virustotal import VirusTotalClient
        providers.append(
            VirusTotalClient(config.VIRUSTOTAL_API_KEY, config.CTI_TIMEOUT, config.VT_MIN_INTERVAL)
        )
    if config.CTI_ENABLE_THREATFOX or config.THREATFOX_API_KEY:
        from threat_hunting.tools.threatfox import ThreatFoxClient
        providers.append(
            ThreatFoxClient(config.THREATFOX_API_KEY, config.CTI_TIMEOUT)
        )
    if not providers:
        return None
    return providers[0] if len(providers) == 1 else _CompositeProvider(providers)


def _local_store() -> LocalIOCFeedStore | None:
    try:
        return LocalIOCFeedStore(config.LOCAL_IOC_DIR)
    except OSError:
        return None


def _priority(finding: dict[str, Any], alerts: list[dict[str, Any]]) -> int:
    """Plus petit = enrichi en premier : IOC cités par une alerte, puis les autres."""
    ips = {a.get(k) for a in alerts for k in ("src_ip", "dst_ip")}
    parents = {a.get("evidence", {}).get("parent_domain") for a in alerts}
    value = finding["value"]
    if finding.get("hypothesis_status") == "supported":
        return 0
    if value in ips or value in parents:
        return 1
    return 2


def _enrich(
    findings: list[dict[str, Any]],
    alerts: list[dict[str, Any]],
    provider,
    local_store: LocalIOCFeedStore | None = None,
) -> dict[str, int]:
    """Enrichit en place : flux locaux hors ligne puis fournisseur externe optionnel."""
    counts: dict[str, int] = {}
    budget = config.CTI_MAX_LOOKUPS
    halted: str | None = None

    for f in sorted(findings, key=lambda x: _priority(x, alerts)):
        if local_store is not None:
            local_res = local_store.lookup(f["type"], f["value"])
            if local_res.get("status") == "enriched":
                f["cti_status"] = "enriched"
                f["cti_sources"].append(local_res["provider"])
                f["cti"] = {k: local_res[k] for k in ("verdict", "stats", "reputation", "country", "owner")}
                f["confidence"] = "medium" if local_res["verdict"] in ("malicious", "suspicious") else "low"
                counts[f["cti_status"]] = counts.get(f["cti_status"], 0) + 1
                continue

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
            try:
                res = provider.lookup(f["type"], f["value"])
            except Exception:  # noqa: BLE001 - un fournisseur en panne ne doit pas arrêter l'enquête
                logger.warning("Fournisseur CTI indisponible", exc_info=True)
                res = {"status": "unavailable"}
            f["cti_status"] = res["status"]
            if res["status"] == "enriched":
                f["cti_sources"].append(res["provider"])
                f["cti"] = {k: res[k] for k in ("verdict", "stats", "reputation", "country", "owner")}
                f["confidence"] = "medium" if res["verdict"] in ("malicious", "suspicious") else "low"
            elif res["status"] in ("rate_limited", "auth_error"):
                halted = res["status"]       # inutile d'insister : on évite de brûler le quota
        counts[f["cti_status"]] = counts.get(f["cti_status"], 0) + 1
    return counts


def _add_context(findings: list[dict[str, Any]], state: InvestigationState) -> None:
    """Rattache chaque IOC aux hypothèses et aux alertes qui le concernent."""
    alerts = state.get("alerts", [])
    rank = {"supported": 3, "inconclusive": 2, "open": 1, "refuted": 0}
    for finding in findings:
        related = []
        for hyp in state.get("hypotheses", []):
            index = hyp.get("alert_index")
            if index is None or index >= len(alerts) or hyp.get("kind", "primary") != "primary":
                continue
            alert = alerts[index]
            if finding["value"] in (alert.get("src_ip"), alert.get("dst_ip"),
                                    (alert.get("evidence") or {}).get("parent_domain")):
                related.append(hyp)
        if related:
            finding["related_hypotheses"] = [h["id"] for h in related]
            finding["hypothesis_status"] = max((h["status"] for h in related), key=lambda s: rank.get(s, 0))


def _assessment(finding: dict[str, Any]) -> str:
    """Un résultat de recherche n'est pas un verdict : on les distingue explicitement."""
    if finding["cti_status"] == "enriched":
        verdict = (finding.get("cti") or {}).get("verdict")
        return "reported_by_source" if verdict in ("malicious", "suspicious") else "no_threat_reported"
    return "no_match" if finding["cti_status"] == "not_found" else "not_assessed"


def ioc_cti_agent(state: InvestigationState) -> dict[str, Any]:
    """Extrait les IOC observés (IP, domaines, URL, empreintes) puis les enrichit."""
    findings: dict[tuple[str, str], dict[str, Any]] = {}
    normalized_data = state.get("normalized_data", {})
    zeek = normalized_data.get(ZEEK_KEY, {})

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

    for event_index, event in enumerate(zeek.get(ZEEK_HTTP, [])):
        source_ip = event.get(FIELD_SRC_IP)
        host = event.get("host")
        uri = event.get("uri")
        if isinstance(host, str) and host and not _is_ip(host):
            _add_ioc(findings, host, "domain", f"zeek.http[{event_index}].host", source_ip=source_ip)
        if isinstance(host, str) and isinstance(uri, str) and uri.startswith("/"):
            _add_ioc(findings, f"http://{host}{uri}", "url", f"zeek.http[{event_index}].url", source_ip=source_ip)
        for hash_key in ("md5", "sha1", "sha256"):
            if _is_hash(event.get(hash_key)):
                _add_ioc(findings, event[hash_key], "hash", f"zeek.http[{event_index}].{hash_key}", source_ip=source_ip)

    for event_index, event in enumerate(zeek.get(ZEEK_SSL, [])):
        source_ip = event.get(FIELD_SRC_IP)
        sni = event.get("server_name")
        if isinstance(sni, str) and sni and not _is_ip(sni):
            _add_ioc(findings, sni, "domain", f"zeek.ssl[{event_index}].server_name", source_ip=source_ip)

    for event_index, event in enumerate(zeek.get(ZEEK_FILES, [])):
        source_ip = event.get(FIELD_SRC_IP)
        for hash_key in ("md5", "sha1", "sha256"):
            if _is_hash(event.get(hash_key)):
                _add_ioc(findings, event[hash_key], "hash", f"zeek.files[{event_index}].{hash_key}", source_ip=source_ip)

    # Extraire également les IOC présents dans les alertes (IP, URL, hashes)
    for alert_index, alert in enumerate(state.get("alerts", [])):
        src_ip = alert.get("src_ip")
        for key in ("src_ip", "dst_ip"):
            if _is_ip(alert.get(key)):
                _add_ioc(findings, alert[key], "ip", f"alerts[{alert_index}].{key}", source_ip=src_ip)
        desc = str(alert.get("description") or "")
        for url in URL_RE.findall(desc):
            _add_ioc(findings, url, "url", f"alerts[{alert_index}].description", source_ip=src_ip)

    ioc_findings = list(findings.values())
    _add_context(ioc_findings, state)
    counts = _enrich(ioc_findings, state.get("alerts", []), _default_provider(), _local_store())
    for finding in ioc_findings:
        finding["assessment"] = _assessment(finding)
    return {
        "ioc_findings": ioc_findings,
        "current_step": "ioc_cti_completed",
        "messages": [f"[ioc_cti_agent] {len(ioc_findings)} IOC(s) extrait(s) ; statuts CTI : {counts or 'aucun'}"],
    }
