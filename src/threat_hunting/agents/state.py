
"""
État partagé entre tous les agents (LangGraph).
"""

import operator
from typing import Annotated, Any, Dict, List, Optional, TypedDict


class InvestigationState(TypedDict):
    """État global de l'investigation. Tous les agents lisent et écrivent dedans."""

    # Données d'entrée
    mode: str
    source: Optional[Dict[str, Any]]
    normalized_data: Dict[str, Any]
    alerts: List[Dict[str, Any]]

    # Explications générées par les LLM des agents
    llm_explanations: Dict[str, Dict[str, Any]]

    # Travaux des agents
    # Chaque agent renvoie sa liste complète et dédoublonnée.
    hypotheses: List[Dict[str, Any]]
    network_analysis: Optional[Dict[str, Any]]
    ioc_findings: List[Dict[str, Any]]
    mitre_mappings: List[Dict[str, Any]]

    # Contrôle
    current_step: str
    investigation_attempts: int
    reanalysis_targets: List[int]
    messages: Annotated[List[str], operator.add]

    # Rapport final
    final_report: Optional[Dict[str, Any]]
