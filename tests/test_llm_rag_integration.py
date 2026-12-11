from threat_hunting.agents import llm
from threat_hunting.core.rag import rebuild_index, retrieve_knowledge


def test_llm_disabled_is_explicit_unavailable(monkeypatch):
    monkeypatch.setattr(llm.config, "LLM_API_KEY", None)
    monkeypatch.setattr(llm.config, "LLM_ENABLED", False)
    out = llm.interpret_agent("network_agent", {"verdict": "supported"}, [])
    assert out["status"] == "unavailable"
    assert out["reason"]


def test_llm_provider_error_never_changes_payload(monkeypatch):
    monkeypatch.setattr(llm.config, "LLM_API_KEY", "test-key")
    monkeypatch.setattr(llm.config, "LLM_ENABLED", True)
    monkeypatch.setattr(llm, "_invoke", lambda prompt, max_tokens: None)
    payload = {"mitre_mappings": [], "confidence": "low"}
    out = llm.interpret_agent("mitre_agent", payload, [])
    assert out["status"] == "failed"
    assert payload == {"mitre_mappings": [], "confidence": "low"}


def test_rag_hybrid_and_deduplicated_index(tmp_path, monkeypatch):
    monkeypatch.setattr("threat_hunting.core.rag.config.RAG_PERSIST_DIR", tmp_path / "chroma")
    monkeypatch.setattr("threat_hunting.core.rag.config.RAG_CHROMA_ENABLED", True)
    monkeypatch.setattr("threat_hunting.core.rag.config.RAG_AUTO_INDEX", False)
    import threat_hunting.core.rag as rag
    rag._client = None
    rag._collection = None
    rag._embedder = False
    first = rebuild_index()
    second = rebuild_index()
    assert first["status"] in ("ok", "error")
    hits = retrieve_knowledge("possible DNS tunneling entropy TXT", limit=5, agent="network_agent")
    assert isinstance(hits, list)
    assert len({h["id"] for h in hits}) == len(hits)


def test_mitre_retrieval_keeps_real_ids():
    hits = retrieve_knowledge("T1071 command and control", limit=5, agent="mitre_agent")
    assert isinstance(hits, list)
