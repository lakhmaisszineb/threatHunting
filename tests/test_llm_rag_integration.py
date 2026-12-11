from threat_hunting.agents import llm
from threat_hunting.core import rag_hybrid


def test_llm_disabled_is_explicit_unavailable(monkeypatch):
    monkeypatch.setattr(llm.config, "LLM_API_KEY", None)
    monkeypatch.setattr(llm.config, "LLM_ENABLED", False)

    result = llm.interpret_agent(
        "network_agent",
        {"verdict": "supported"},
        [],
    )

    assert result["status"] == "unavailable"


def test_llm_failure_never_changes_payload(monkeypatch):
    monkeypatch.setattr(llm.config, "LLM_API_KEY", "test-key")
    monkeypatch.setattr(llm.config, "LLM_ENABLED", True)
    monkeypatch.setattr(llm, "_invoke", lambda prompt, max_tokens: None)

    payload = {
        "mitre_mappings": [],
        "confidence": "low",
    }

    result = llm.interpret_agent(
        "mitre_agent",
        payload,
        [],
    )

    assert result["status"] == "failed"
    assert payload["confidence"] == "low"
    assert payload["mitre_mappings"] == []


def test_rag_bm25_fallback_without_chroma(monkeypatch):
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
    assert any("DNS" in item["title"] for item in results)
    assert all(
        item["retrieval"] == "bm25_fallback"
        for item in results
    )


def test_rag_hybrid_fuses_bm25_and_vector(monkeypatch):
    class FakeCollection:
        def count(self):
            return 10

    documents = [
        {
            "id": "doc-a",
            "title": "DNS tunneling",
            "text": "DNS tunneling with TXT records",
            "document_type": "soc_playbook",
        }
    ]

    lexical_hits = [
        (documents[0], 5.0),
    ]

    vector_hits = [
        {
            **documents[0],
            "vector_distance": 0.1,
        }
    ]

    monkeypatch.setattr(
        rag_hybrid,
        "_get_collection",
        lambda: FakeCollection(),
    )

    monkeypatch.setattr(
        rag_hybrid,
        "_get_indexed_documents",
        lambda collection, where: documents,
    )

    monkeypatch.setattr(
        rag_hybrid,
        "_bm25_search",
        lambda query, docs, limit: lexical_hits,
    )

    monkeypatch.setattr(
        rag_hybrid,
        "_vector_search",
        lambda query, collection, where, limit: vector_hits,
    )

    results = rag_hybrid.retrieve_knowledge(
        "DNS tunneling",
        limit=5,
    )

    assert results
    assert results[0]["id"] == "doc-a"
    assert results[0]["retrieval"] == "hybrid_rrf"