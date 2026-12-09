"""RAG local léger partagé par les agents.

Sans dépendance vectorielle lourde : index lexical déterministe sur les connaissances
MITRE locales et un petit corpus réseau/SOC intégré. Les résultats restent liés aux
preuves disponibles et peuvent être désactivés sans affecter le workflow.
"""

from __future__ import annotations

import re
from typing import Any


KNOWLEDGE = (
    {
        "id": "network-port-scan",
        "title": "Reconnaissance de ports",
        "text": "Un balayage de ports se caractérise par plusieurs ports ou hôtes ciblés depuis une même source dans une fenêtre temporelle. Distinguer scan actif, supervision, inventaire autorisé et faux positifs.",
        "tags": ["port scan", "reconnaissance", "network discovery"],
    },
    {
        "id": "network-dns-tunnel",
        "title": "Tunneling DNS",
        "text": "Une exfiltration ou un canal via DNS peut produire de nombreux sous-domaines, une entropie élevée, des noms atypiques ou beaucoup de requêtes TXT/NULL. Vérifier l'activité légitime et les résolveurs.",
        "tags": ["dns", "tunneling", "entropy", "TXT"],
    },
    {
        "id": "network-beaconing",
        "title": "Beaconing réseau",
        "text": "Le beaconing correspond à des connexions périodiques vers une destination externe à intervalles réguliers. Corréler l'intervalle, le processus, le volume et la destination avant de conclure à du C2.",
        "tags": ["beacon", "periodic", "command and control", "C2"],
    },
    {
        "id": "network-exfiltration",
        "title": "Exfiltration et trafic sortant",
        "text": "Une exfiltration potentielle exige une asymétrie de volume sortant et une justification métier ou hôte. Vérifier les uploads autorisés, sauvegardes, synchronisation cloud et contexte utilisateur.",
        "tags": ["exfiltration", "outbound", "upload", "data transfer"],
    },
)


def _terms(text: Any) -> set[str]:
    if not isinstance(text, str):
        import json
        text = json.dumps(text, sort_keys=True, default=str)
    return {x for x in re.findall(r"[a-z0-9_.:-]+", text.lower()) if len(x) >= 3}


def retrieve_knowledge(query: str, limit: int = 5, mitre_index: dict[str, dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """Retourne les connaissances locales les plus pertinentes avec leurs scores."""
    query_terms = _terms(query)
    candidates: list[dict[str, Any]] = list(KNOWLEDGE)

    for tid, entry in (mitre_index or {}).items():
        text = f"{entry.get('name', '')} {entry.get('description', '')}"
        candidates.append({
            "id": tid,
            "title": entry.get("name") or tid,
            "text": str(entry.get("description") or "")[:800],
            "tags": entry.get("tactics", []),
            "url": entry.get("url"),
        })

    scored: list[tuple[float, dict[str, Any]]] = []
    for item in candidates:
        haystack = f"{item['title']} {item['text']} {' '.join(str(x) for x in item.get('tags', []))}"
        item_terms = _terms(haystack)
        overlap = len(query_terms & item_terms)
        if overlap:
            score = overlap / max(1, len(query_terms))
            scored.append((score, item))

    scored.sort(key=lambda pair: pair[0], reverse=True)
    return [dict(item, relevance=round(score, 3)) for score, item in scored[:limit]]
