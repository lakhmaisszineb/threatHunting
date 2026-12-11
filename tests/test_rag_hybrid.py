
from threat_hunting.core import rag_hybrid


def test_bm25_fallback_returns_relevant_soc_document(monkeypatch):
    monkeypatch.setattr(
        rag_hybrid,
        "_get_collection",
        lambda: None,
    )

    results = rag_hybrid.retrieve_knowledge(
        "DNS tunneling entropy TXT subdomains",
        limit=5,
        agent="network_agent",
        document_types=["soc_playbook"],
    )

    assert results
    assert any(
        "DNS" in item["title"] or "tunneling" in item["title"].lower()
        for item in results
    )
    assert all(
        item["retrieval"] == "bm25_fallback"
        for item in results
    )
    assert all(
        item["agent"] == "network_agent"
        for item in results
    )


def test_document_type_filter_is_applied(monkeypatch):
    monkeypatch.setattr(
        rag_hybrid,
        "_get_collection",
        lambda: None,
    )

    mitre_index = {
        "T1071.004": {
            "name": "DNS",
            "description": "DNS application layer protocol",
            "url": "https://attack.mitre.org/techniques/T1071/004/",
        }
    }

    results = rag_hybrid.retrieve_knowledge(
        "DNS T1071.004",
        limit=5,
        mitre_index=mitre_index,
        agent="mitre_agent",
        document_types=["attack-pattern"],
    )

    assert results
    assert all(
        item["document_type"] == "attack-pattern"
        for item in results
    )


def test_rrf_fuses_bm25_and_vector_results():
    lexical = [
        ({"id": "doc-a", "title": "Document A"}, 8.5),
        ({"id": "doc-b", "title": "Document B"}, 5.2),
    ]

    vector = [
        ({"id": "doc-b", "title": "Document B"}, 0.1),
        ({"id": "doc-c", "title": "Document C"}, 0.2),
    ]

    results = rag_hybrid._rrf_fusion(
        lexical,
        vector,
        limit=3,
    )

    assert len(results) == 3
    assert results[0]["id"] == "doc-b"
    assert results[0]["retrieval"] == "hybrid_rrf"
    assert results[0]["bm25_rank"] == 2
    assert results[0]["vector_rank"] == 1


def test_vector_search_calls_chroma_query(monkeypatch):
    class FakeCollection:
        def count(self):
            return 1

        def query(self, **kwargs):
            assert "query_embeddings" in kwargs
            assert kwargs["n_results"] == 1

            return {
                "ids": [["doc-a"]],
                "documents": [["DNS tunneling description"]],
                "metadatas": [[{
                    "title": "DNS tunneling",
                    "document_type": "soc_playbook",
                }]],
                "distances": [[0.15]],
            }

    monkeypatch.setattr(
        rag_hybrid,
        "_encode_query",
        lambda query: [0.1] * 384,
    )

    results = rag_hybrid._vector_search(
        "DNS tunneling",
        FakeCollection(),
        None,
        5,
    )

    assert len(results) == 1
    assert results[0]["id"] == "doc-a"
    assert results[0]["vector_distance"] == 0.15


def test_vector_failure_is_not_reported_as_hybrid(monkeypatch):
    monkeypatch.setattr(
        rag_hybrid,
        "_get_collection",
        lambda: None,
    )

    results = rag_hybrid.retrieve_knowledge(
        "DNS tunneling",
        limit=5,
    )

    assert results
    assert all(
        item["retrieval"] == "bm25_fallback"
        for item in results
    )
