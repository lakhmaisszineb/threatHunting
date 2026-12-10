"""Génération déterministe d'hypothèses d'investigation."""

from typing import Any
from threat_hunting.agents.hypothesis_templates import (
    ALTERNATIVE_HYPOTHESES, EXTRA_HYPOTHESES, REFUTATION_CRITERIA,
)


from threat_hunting.agents.state import InvestigationState
from threat_hunting.agents.mitre import _get_index
from threat_hunting.core.rag import retrieve_knowledge

RULE_HYPOTHESES = {
    "possible_port_scan": {
        "title": "L'adresse source pourrait effectuer une reconnaissance de ports",
        "description": (
            "Une même adresse source a contacté plusieurs ports distincts. "
            "Ce comportement peut correspondre à une reconnaissance, mais il "
            "peut aussi être causé par un outil d'administration ou un test autorisé."
        ),
        "evidence_to_collect": [
            "Les ports et adresses de destination contactés",
            "La période pendant laquelle les connexions ont eu lieu",
            "Le statut des connexions et les journaux de l'hôte source",
        ],
    },
    "connection_burst": {
        "title": "L'adresse source pourrait générer un volume inhabituel de connexions",
        "description": (
            "Un volume élevé de connexions a été observé pour une même adresse source. "
            "Il faut vérifier la fenêtre temporelle et le rôle de l'hôte avant de conclure."
        ),
        "evidence_to_collect": [
            "Les timestamps de toutes les connexions",
            "Les destinations et ports concernés",
            "Le rôle connu de l'hôte source",
        ],
    },
    "high_failed_connections": {
        "title": "L'adresse source pourrait sonder des services indisponibles",
        "description": (
            "Une proportion élevée de connexions a échoué. Cela peut indiquer un scan, "
            "mais aussi un service arrêté, un pare-feu ou une mauvaise configuration."
        ),
        "evidence_to_collect": [
            "Les états Zeek des connexions",
            "Les services et ports ciblés",
            "Les changements de configuration ou incidents connus",
        ],
    },
}
RULE_HYPOTHESES.update(EXTRA_HYPOTHESES)


def hypothesis_agent(state: InvestigationState) -> dict[str, Any]:
    """Transforme les alertes en hypothèses vérifiables et traçables."""
    hypotheses: list[dict[str, Any]] = []
    mitre_index = _get_index()
    seen: set[tuple] = set()

    for alert_index, alert in enumerate(state.get("alerts", [])):
        rule = alert.get("rule", "unknown_rule")
        template = RULE_HYPOTHESES.get(
            rule,
            {
                # Règle inconnue : on reprend les faits de l'alerte plutôt qu'un texte générique.
                "title": f"L'alerte {rule} pourrait refléter une activité réseau non autorisée",
                "description": str(alert.get("description") or "Aucune description fournie."),
                "evidence_to_collect": [
                    f"Les événements entre {alert.get('src_ip') or '?'} et {alert.get('dst_ip') or '?'}",
                    "La signature exacte et son contexte d'origine",
                ],
            },
        )
        candidates = [template]
        if rule in ALTERNATIVE_HYPOTHESES:
            candidates.append(ALTERNATIVE_HYPOTHESES[rule])
        for candidate in candidates:
            key = (rule, alert.get("src_ip"), alert.get("dst_ip"), candidate["title"],
                   str((alert.get("evidence") or {}).get("parent_domain") or (alert.get("evidence") or {}).get("dst_port")))
            if key in seen:
                continue
            seen.add(key)
            hypotheses.append(
                {
                    "id": f"H-{len(hypotheses) + 1:03d}",
                    "status": "open",
                    "kind": candidate.get("kind", "primary"),
                    "alert_index": alert_index,
                    "rule": rule,
                    "title": candidate["title"],
                    "description": candidate["description"],
                    "source_ip": alert.get("src_ip"),
                    "evidence_to_collect": candidate["evidence_to_collect"],
                    "refutation_criteria": candidate.get("refutation_criteria")
                    or REFUTATION_CRITERIA.get(rule, "Aucun test automatique : validation par un analyste."),
                    "knowledge_references": retrieve_knowledge(
                        f"{rule} {candidate['title']} {candidate['description']}",
                        limit=3, mitre_index=mitre_index,
                    ),
                    "alert_reference": {
                        "rule": rule,
                        "source_ip": alert.get("src_ip"),
                        "description": alert.get("description"),
                    },
                }
            )

    return {
        "hypotheses": hypotheses,
        "current_step": "hypotheses_completed",
        "messages": [f"[hypothesis_agent] {len(hypotheses)} hypothèse(s) générée(s)"],
    }
