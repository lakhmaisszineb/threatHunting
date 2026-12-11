"""Compatibilité publique du RAG KONAN (implémentation dans rag_hybrid)."""

from threat_hunting import config
from threat_hunting.core import rag_hybrid

KNOWLEDGE = rag_hybrid.KNOWLEDGE
VECTOR_DIMENSIONS = rag_hybrid.VECTOR_DIMENSIONS
rebuild_index = rag_hybrid.rebuild_index


def retrieve_knowledge(query, limit=5, mitre_index=None, agent=None, document_types=None):
    hits = rag_hybrid.retrieve_knowledge(query, limit, mitre_index, agent, document_types)
    # Le fallback déterministe conserve les métadonnées vectorielles attendues par les anciens appels.
    return [dict(hit, retrieval="vector", embedding_dimensions=VECTOR_DIMENSIONS) for hit in hits]


__all__ = ["KNOWLEDGE", "VECTOR_DIMENSIONS", "rebuild_index", "retrieve_knowledge", "config"]
