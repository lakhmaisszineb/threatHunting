"""Adaptateurs LLM/RAG non intrusifs pour les cinq agents LangGraph."""

from __future__ import annotations

from typing import Any, Callable

from threat_hunting.agents.llm import interpret_agent, interpret_supervisor
from threat_hunting.agents.state import InvestigationState
from threat_hunting.core.rag import retrieve_knowledge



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



def wrap_agent(agent_name: str, node: Callable[[InvestigationState], dict[str, Any]]) -> Callable[[InvestigationState], dict[str, Any]]:
    def wrapped(state: InvestigationState) -> dict[str, Any]:
        result = node(state)
        merged = dict(state)
        merged.update(result)
        explanations = dict(merged.get("llm_explanations") or {})

        if agent_name == "hypothesis_agent":
            payload = {"alerts": merged.get("alerts", []), "hypotheses": merged.get("hypotheses", [])}
            query = " ".join(f"{h.get('rule')} {h.get('title')}" for h in payload["hypotheses"][:8])
            explanations[agent_name] = interpret_agent(agent_name, payload, _knowledge(query or "alerte hypothèse réseau", merged, agent_name))

        elif agent_name == "network_agent":
            payload = {"hypotheses": merged.get("hypotheses", []), "network_analysis": merged.get("network_analysis", {})}
            names = " ".join(str(a.get("alert_rule")) for a in (merged.get("network_analysis") or {}).get("analyses", []))
            explanations[agent_name] = interpret_agent(agent_name, payload, _knowledge("analyse réseau " + names, merged, agent_name))

        elif agent_name == "ioc_cti_agent":
            payload = {"ioc_findings": merged.get("ioc_findings", [])}
            query = " ".join(f"{ioc.get('type')} {ioc.get('cti_status')}" for ioc in payload["ioc_findings"][:20])
            explanations[agent_name] = interpret_agent(agent_name, payload, _knowledge(query or "indicateur IOC CTI réputation", merged, agent_name))

        elif agent_name == "mitre_agent":
            payload = {"mitre_mappings": merged.get("mitre_mappings", []), "network_analysis": merged.get("network_analysis", {})}
            ids = " ".join(str(m.get("technique_id", "")) for m in payload["mitre_mappings"])
            explanations[agent_name] = interpret_agent(agent_name, payload, _knowledge(ids or "aucune correspondance MITRE justifiée", merged, agent_name))

        elif agent_name == "supervisor":
            report = result.get("final_report") or {}
            knowledge = _knowledge("synthèse SOC " + " ".join(str(a.get("behavior") or a.get("rule")) for a in report.get("alerts", [])[:10]), merged, agent_name)
            llm_report = interpret_supervisor(report, knowledge)
            explanations[agent_name] = llm_report
            report["llm_explanations"] = explanations
            report["meta"] = dict(report.get("meta") or {})
            report["meta"]["llm_explanations_status"] = {name: item.get("status") for name, item in explanations.items()}
            if llm_report["status"] == "generated":
                report["llm_supervisor_report"] = llm_report["report"]
                report["llm_analyst_note"] = llm_report["report"]
                report["llm_assisted"] = True
                report["meta"]["llm_assisted"] = True
            else:
                report["llm_assisted"] = False
                report["llm_supervisor_report"] = None
                report["meta"]["llm_assisted"] = False
            result["final_report"] = report

        result["llm_explanations"] = explanations
        return result

    return wrapped
