"""Définition du workflow LangGraph d'investigation."""

from langgraph.graph import END, StateGraph

from threat_hunting.agents.hypothesis import hypothesis_agent
from threat_hunting.agents.ioc_cti import ioc_cti_agent
from threat_hunting.agents.llm_integration import wrap_agent
from threat_hunting.agents.mitre import mitre_mapping_agent
from threat_hunting.agents.network_analysis import network_analysis_agent
from threat_hunting.agents.state import InvestigationState
from threat_hunting.agents.supervisor import supervisor_node


def build_investigation_graph():
    """Construit le workflow complet, sans appel LLM obligatoire."""
    workflow = StateGraph(InvestigationState)

    # Chaque nœud produit uniquement son résultat afin de garder l'état traçable.
    workflow.add_node("hypothesis_agent", wrap_agent("hypothesis_agent", hypothesis_agent))
    workflow.add_node("network_agent", wrap_agent("network_agent", network_analysis_agent))
    workflow.add_node("ioc_cti_agent", wrap_agent("ioc_cti_agent", ioc_cti_agent))
    workflow.add_node("mitre_agent", wrap_agent("mitre_agent", mitre_mapping_agent))
    workflow.add_node("supervisor", wrap_agent("supervisor", supervisor_node))

    workflow.set_entry_point("hypothesis_agent")
    workflow.add_edge("hypothesis_agent", "network_agent")
    # Une 2e passe n'élargit que la corrélation : les IOC (extraits de toutes les
    # données) ne changent pas, on ne rejoue donc pas les requêtes CTI.
    def route_network(state: InvestigationState) -> str:
        return "mitre_agent" if state.get("reanalysis_targets") else "ioc_cti_agent"

    workflow.add_conditional_edges("network_agent", route_network, ["mitre_agent", "ioc_cti_agent"])
    workflow.add_edge("ioc_cti_agent", "mitre_agent")
    workflow.add_edge("mitre_agent", "supervisor")

    def route_supervisor(state: InvestigationState) -> str:
        if state.get("reanalysis_targets") and int(state.get("investigation_attempts", 0)) == 1:
            return "network_agent"
        return END

    workflow.add_conditional_edges("supervisor", route_supervisor, ["network_agent", END])

    return workflow.compile()


AGENT_ORDER = ["hypothesis_agent", "network_agent", "ioc_cti_agent", "mitre_agent", "supervisor"]
STEP_TO_AGENT = {
    "hypotheses_completed": "hypothesis_agent",
    "network_analysis_completed": "network_agent",
    "ioc_cti_completed": "ioc_cti_agent",
    "mitre_mapping_completed": "mitre_agent",
    "supervisor_completed": "supervisor",
}


def run_investigation(
    normalized_data: dict,
    alerts: list[dict],
    mode: str = "proactive_hunting",
    source: dict | None = None,
    on_progress=None,
) -> dict:
    """Exécute une investigation (même workflow pour les modes A et B).

    on_progress(agent, "running" | "done") est appelé au fil du graphe (suivi côté API).
    """
    initial_state = {
        "mode": mode,
        "source": source,
        "normalized_data": normalized_data,
        "alerts": alerts,
        "hypotheses": [],
        "network_analysis": None,
        "ioc_findings": [],
        "mitre_mappings": [],
        "llm_explanations": {},
        "investigation_attempts": 0,
        "messages": [],
    }
    graph = build_investigation_graph()
    if on_progress is None:
        return graph.invoke(initial_state)

    on_progress(AGENT_ORDER[0], "running")
    final = initial_state
    for state in graph.stream(initial_state, stream_mode="values"):
        final = state
        agent = STEP_TO_AGENT.get(state.get("current_step"))
        if agent:
            on_progress(agent, "done")
            nxt = AGENT_ORDER.index(agent) + 1
            if nxt < len(AGENT_ORDER) and not state.get("reanalysis_targets"):
                on_progress(AGENT_ORDER[nxt], "running")
    return final