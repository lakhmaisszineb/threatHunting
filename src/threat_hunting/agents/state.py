"""
État partagé entre tous les agents (LangGraph).
"""

import operator
from typing import Annotated, Any, Dict, List, Optional, TypedDict


class InvestigationState(TypedDict):
    """État global de l'investigation. Tous les agents lisent et écrivent dedans."""

    # Données d'entrée
    mode: str                       # "alert_triggered" | "proactive_hunting"
    source: Optional[Dict[str, Any]]  # ex. {"type": "pcap", "file": "x.pcap"} ou {"type": "wazuh"}
    normalized_data: Dict[str, Any]
    alerts: List[Dict[str, Any]]

    # Travaux des agents
    hypotheses: Annotated[List[Dict[str, Any]], operator.add]
    network_analysis: Optional[Dict[str, Any]]
    ioc_findings: Annotated[List[Dict[str, Any]], operator.add]
    mitre_mappings: Annotated[List[Dict[str, Any]], operator.add]

    # Contrôle
    current_step: str
    investigation_attempts: int
    messages: Annotated[List[str], operator.add]

    # Rapport final
    final_report: Optional[Dict[str, Any]]