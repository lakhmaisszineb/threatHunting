"""Adaptateurs LLM/RAG non intrusifs pour les cinq agents LangGraph."""

from __future__ import annotations

import logging
from typing import Any, Callable

from threat_hunting.agents.llm import interpret_agent, interpret_supervisor
from threat_hunting.agents.state import InvestigationState
from threat_hunting.core.rag import retrieve_knowledge

logger = logging.getLogger(__name__)

def _knowledge(
    query: str,
    state: InvestigationState,
    agent: str,
    limit: int = 5,
) -> list[dict[str, Any]]:
    """Récupère des documents pertinents pour le rôle de l'agent."""

    document_types = {
        "hypothesis_agent": [
            "soc_playbook",
            "attack-pattern",
        ],
        "network_agent": [
            "soc_playbook",
            "attack-pattern",
        ],
        "ioc_cti_agent": [
            "soc_playbook",
            "attack-pattern",
        ],
        "mitre_agent": [
            "attack-pattern",
            "x-mitre-tactic",
            "x-mitre-detection-strategy",
        ],
        "supervisor": [
            "soc_playbook",
            "attack-pattern",
        ],
    }.get(agent)

    # L'index est déjà chargé et mis en cache par l'agent MITRE.
    from threat_hunting.agents.mitre import _get_index

    mitre_index = _get_index()

    return retrieve_knowledge(
        query=query,
        limit=limit,
        mitre_index=mitre_index,
        agent=agent,
        document_types=document_types,
    )



def _explain(agent_name: str, state: dict[str, Any]) -> dict[str, Any]:
    """Interprétation d'un agent spécialisé à partir de ses résultats déterministes."""
    skip_reason = None

    if agent_name == "hypothesis_agent":
        payload = {"alerts": state.get("alerts", []), "hypotheses": state.get("hypotheses", [])}
        query = " ".join(f"{h.get('rule')} {h.get('title')}" for h in payload["hypotheses"][:8])
        query = query or "alerte hypothèse réseau"

    elif agent_name == "network_agent":
        payload = {"network_analysis": state.get("network_analysis", {}), "hypotheses": state.get("hypotheses", [])}
        rules = {str(a.get("alert_rule")) for a in (state.get("network_analysis") or {}).get("analyses", [])}
        query = "analyse réseau " + " ".join(sorted(rules))

    elif agent_name == "ioc_cti_agent":
        payload = {"ioc_findings": state.get("ioc_findings", [])}
        rules = {str(a.get("rule")) for a in state.get("alerts", [])}
        query = "indicateur IOC CTI réputation " + " ".join(sorted(rules))
        if not payload["ioc_findings"]:
            skip_reason = "Aucun IOC extrait : rien à interpréter."

    else:  # mitre_agent
        payload = {"mitre_mappings": state.get("mitre_mappings", []), "network_analysis": state.get("network_analysis", {})}
        query = " ".join(f"{m.get('technique_id')} {m.get('source_rule')}" for m in payload["mitre_mappings"])
        if not payload["mitre_mappings"]:
            skip_reason = "Aucune correspondance MITRE déterministe : rien à interpréter."

    if skip_reason:
        return {"status": "unavailable", "agent": agent_name, "reason": skip_reason, "knowledge": []}

    return interpret_agent(agent_name, payload, _knowledge(query, state, agent_name))


def _failed(agent_name: str) -> dict[str, Any]:
    logger.exception("Enrichissement LLM/RAG en échec pour %s.", agent_name)
    return {"status": "failed", "agent": agent_name, "reason": "enrichissement LLM/RAG en échec", "knowledge": []}


def wrap_agent(agent_name: str, node: Callable[[InvestigationState], dict[str, Any]]) -> Callable[[InvestigationState], dict[str, Any]]:
    """Ajoute l'interprétation après le nœud déterministe, sans jamais pouvoir le faire échouer."""
    def wrapped(state: InvestigationState) -> dict[str, Any]:
        result = node(state)
        merged = dict(state)
        merged.update(result)
        explanations = dict(merged.get("llm_explanations") or {})

        if agent_name != "supervisor":
            try:
                explanations[agent_name] = _explain(agent_name, merged)
            except Exception:  # noqa: BLE001
                explanations[agent_name] = _failed(agent_name)

        elif not (result.get("reanalysis_targets") and result.get("investigation_attempts") == 1):
            # Rapport définitif seulement : une 2e passe remplacerait ce texte.
            report = result.get("final_report") or {}
            try:
                query = "synthèse SOC " + " ".join(str(a.get("behavior") or a.get("rule")) for a in report.get("alerts", [])[:10])
                llm_report = interpret_supervisor(report, _knowledge(query, merged, agent_name))
            except Exception:  # noqa: BLE001
                llm_report = _failed(agent_name)
            explanations[agent_name] = llm_report
            generated = llm_report["status"] == "generated"
            text = llm_report["report"] if generated else None
            report["llm_explanations"] = explanations
            report["llm_supervisor_report"] = text
            report["llm_analyst_note"] = text
            report["llm_assisted"] = generated
            report["meta"] = {
                **(report.get("meta") or {}),
                "llm_assisted": generated,
                "llm_explanations_status": {name: item.get("status") for name, item in explanations.items()},
            }
            result["final_report"] = report

        result["llm_explanations"] = explanations
        return result

    return wrapped
