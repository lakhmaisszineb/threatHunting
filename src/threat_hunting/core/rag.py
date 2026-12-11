
"""Interface publique du RAG KONAN."""

from threat_hunting import config
from threat_hunting.core import rag_hybrid

KNOWLEDGE = rag_hybrid.KNOWLEDGE
VECTOR_DIMENSIONS = rag_hybrid.VECTOR_DIMENSIONS
rebuild_index = rag_hybrid.rebuild_index


def retrieve_knowledge(
    query,
    limit=5,
    mitre_index=None,
    agent=None,
    document_types=None,
):
    """Délègue la recherche au moteur RAG hybride."""
    return rag_hybrid.retrieve_knowledge(
        query=query,
        limit=limit,
        mitre_index=mitre_index,
        agent=agent,
        document_types=document_types,
    )


__all__ = [
    "KNOWLEDGE",
    "VECTOR_DIMENSIONS",
    "rebuild_index",
    "retrieve_knowledge",
    "config",
]
