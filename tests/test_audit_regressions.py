"""Régressions corrigées lors de l'audit LLM/RAG (aucun réseau ni modèle requis)."""

import json

import pytest

from threat_hunting.agents import llm
from threat_hunting.core import rag_hybrid
from threat_hunting.core.graph import run_investigation

SCAN = {"rule": "possible_port_scan", "src_ip": "10.0.0.5", "severity": "high", "confidence": "high"}


@pytest.fixture
def no_index(monkeypatch):
    monkeypatch.setattr(rag_hybrid, "_get_collection", lambda: None)


@pytest.fixture
def llm_on(monkeypatch):
    monkeypatch.setattr(llm.config, "LLM_API_KEY", "test-key")
    monkeypatch.setattr(llm.config, "LLM_ENABLED", True)
    monkeypatch.setattr(llm, "_blocked_until", 0.0)


def test_alert_without_any_event_is_not_reported_as_supported(no_index):
    report = run_investigation({"zeek": {}}, [SCAN])["final_report"]
    assert report["confidence"] == "low"
    assert "soutenus" not in report["conclusion"]
    assert "n'écarte pas une menace" in report["conclusion"]


def test_llm_disabled_never_calls_the_provider(monkeypatch, no_index):
    monkeypatch.setattr(llm.config, "LLM_ENABLED", False)
    monkeypatch.setattr(llm, "_invoke", lambda *_: pytest.fail("appel LLM inattendu"))
    report = run_investigation({"zeek": {}}, [SCAN])["final_report"]
    assert report["llm_assisted"] is False and report["llm_analyst_note"] is None


def test_llm_outage_keeps_deterministic_results(monkeypatch, no_index, llm_on):
    baseline_alerts = [SCAN]
    monkeypatch.setattr(llm, "_invoke", lambda *_: None)
    report = run_investigation({"zeek": {}}, baseline_alerts)["final_report"]
    assert report["network_analysis"]["total_analyzed_alerts"] == 1
    assert report["meta"]["llm_explanations_status"]["supervisor"] == "failed"
    assert report["llm_analyst_note"] is None


def test_rag_crash_does_not_fail_the_investigation(monkeypatch, llm_on):
    def boom(*_a, **_k):
        raise RuntimeError("index cassé")

    monkeypatch.setattr("threat_hunting.agents.llm_integration.retrieve_knowledge", boom)
    report = run_investigation({"zeek": {}}, [SCAN])["final_report"]
    assert report["llm_explanations"]["network_agent"]["status"] == "failed"
    assert report["alerts"]


def test_large_prompt_stays_valid_json_and_keeps_conclusions(monkeypatch, no_index, llm_on):
    prompts = []
    monkeypatch.setattr(llm, "_invoke", lambda prompt, _m: prompts.append(prompt) or "rapport")
    alerts = [{**SCAN, "src_ip": f"10.0.0.{i}", "description": "d" * 500} for i in range(80)]
    run_investigation({"zeek": {}}, alerts)
    data = prompts[-1].split("DONNÉES=")[1].split("\nRAG=")[0]
    view = json.loads(data)
    assert len(data) <= llm.SUPERVISOR_DATA_CHARS
    assert view["confidence"] == "low" and view["conclusion"] and "mitre_mappings" in view
    # un seul appel superviseur, pas de résumé redondant
    assert sum(p.startswith("Tu es analyste SOC senior") for p in prompts) == 1
    assert len(prompts) == 5  # un appel par agent, aucune répétition


def test_hallucinations_are_flagged(monkeypatch, llm_on):
    answer = {"interpretation": "10.9.9.9 utilise T1059.", "limits": "une seule limite",
              "knowledge_used": ["network-port-scan", "document-inventé"]}
    monkeypatch.setattr(llm, "_invoke", lambda *_: json.dumps(answer))
    result = llm.interpret_agent("network_agent", {"ip": "10.0.0.5"}, [{"id": "network-port-scan"}])
    assert result["unverified_mentions"] == ["10.9.9.9", "T1059"]
    assert result["limits"] == ["une seule limite"]
    assert result["knowledge_used"] == ["network-port-scan"]


@pytest.mark.parametrize("model,expected", [("openai/gpt-oss-120b", True), ("llama-3.3-70b-versatile", False)])
def test_reasoning_effort_only_sent_to_reasoning_models(monkeypatch, llm_on, model, expected):
    seen = {}

    class Fake:
        def __init__(self, **kwargs):
            seen.update(kwargs)

        def invoke(self, _prompt):
            return type("R", (), {"content": "ok", "response_metadata": {}})()

    monkeypatch.setattr("langchain_groq.ChatGroq", Fake)
    monkeypatch.setattr(llm.config, "LLM_MODEL", model)
    assert llm._invoke("x", 10) == "ok"
    assert ("reasoning_effort" in seen) is expected


def test_auth_error_stops_further_calls(monkeypatch, llm_on):
    calls = []

    class AuthError(Exception):
        status_code = 401

    class Fake:
        def __init__(self, **_):
            pass

        def invoke(self, _prompt):
            calls.append(1)
            raise AuthError()

    monkeypatch.setattr("langchain_groq.ChatGroq", Fake)
    assert llm._invoke("a", 10) is None and llm._invoke("b", 10) is None
    assert len(calls) == 1


def test_tokens_drop_sentence_punctuation():
    assert rag_hybrid._tokens("Tunneling DNS. T1048.003.") == ["tunneling", "dns", "t1048.003"]


@pytest.mark.parametrize("query,expected", [
    ("FTP uploads", "network-ftp"), ("MITRE T1048.003", "network-ftp"),
])
def test_ftp_knowledge_is_retrievable(no_index, query, expected):
    assert rag_hybrid.retrieve_knowledge(query, limit=1)[0]["id"] == expected


def test_cited_technique_comes_first(no_index):
    index = {"T1110": {"name": "Brute Force", "description": "password guessing"},
             "T1046": {"name": "Network Service Discovery", "description": "brute force scanning brute force"}}
    hits = rag_hybrid.retrieve_knowledge("T1110 brute force", mitre_index=index, document_types=["attack-pattern"])
    assert hits[0]["technique_id"] == "T1110"


class FakeCollection:
    """ChromaDB minimal : suffit pour l'indexation et la recherche hybride."""

    def __init__(self):
        self.rows = {}

    def count(self):
        return len(self.rows)

    def upsert(self, ids, documents, embeddings, metadatas):
        self.rows.update({i: (d, m) for i, d, m in zip(ids, documents, metadatas)})

    def delete(self, ids):
        for i in ids:
            del self.rows[i]

    def get(self, include=(), limit=None, offset=0, where=None):
        ids = list(self.rows)[offset:offset + limit if limit else None]
        return {"ids": ids, "documents": [self.rows[i][0] for i in ids],
                "metadatas": [self.rows[i][1] for i in ids]}

    def query(self, n_results, **_):
        data = self.get(limit=n_results)
        return {**{k: [v] for k, v in data.items()}, "distances": [[0.1] * len(data["ids"])]}


@pytest.fixture
def fake_index(monkeypatch, tmp_path):
    collection = FakeCollection()
    monkeypatch.setattr(rag_hybrid, "_get_collection", lambda: collection)
    monkeypatch.setattr(rag_hybrid, "_get_embedder", lambda *_: object())
    monkeypatch.setattr(rag_hybrid, "_encode_documents",
                        lambda texts: type("V", (list,), {"tolist": lambda self: list(self)})([[0.0]] * len(texts)))
    monkeypatch.setattr(rag_hybrid, "_encode_query", lambda _q: [0.0])
    monkeypatch.setattr(rag_hybrid.config, "MITRE_STIX_PATH", tmp_path / "absent.json")
    rag_hybrid._documents_cache.clear()
    return collection


def test_rebuild_removes_stale_chunks(fake_index):
    fake_index.rows["mitre::revoked::chunk::0"] = ("vieux", {})
    result = rag_hybrid.rebuild_index()
    assert result["status"] == "ok" and result["removed"] == 1
    assert "mitre::revoked::chunk::0" not in fake_index.rows


def test_results_are_one_per_document_with_stable_ids(fake_index, monkeypatch):
    monkeypatch.setattr(rag_hybrid.config, "RAG_CHUNK_SIZE", 100)
    rag_hybrid.rebuild_index()
    hits = rag_hybrid.retrieve_knowledge("DNS tunneling", limit=5)
    ids = [h["id"] for h in hits]
    assert len(ids) == len(set(ids)) and "network-dns-tunnel" in ids
    assert all(h["retrieval"] == "hybrid_rrf" for h in hits)


def test_index_from_another_embedding_model_is_ignored(fake_index):
    fake_index.rows["x::chunk::0"] = ("DNS tunneling", {"embedding_model": "autre-modele"})
    hits = rag_hybrid.retrieve_knowledge("DNS tunneling", limit=1)
    assert hits[0]["retrieval"] == "bm25_fallback" and hits[0]["id"] == "network-dns-tunnel"


@pytest.mark.parametrize("name,allowed", [
    ("SPLUNK_TOKEN", True), ("THREATHUNT_WEBHOOK_TEST_SECRET", True),
    ("GROQ_API_KEY", False), ("VIRUSTOTAL_API_KEY", False), ("THREATHUNT_API_KEY", False),
])
def test_source_config_cannot_read_arbitrary_secrets(monkeypatch, name, allowed):
    from threat_hunting.connectors.secrets import source_secret

    monkeypatch.setenv(name, "valeur")
    assert source_secret(name) == ("valeur" if allowed else "")


@pytest.mark.parametrize("name,record", [
    ("conn.log", {"ts": 1.0, "uid": "C1", "id.orig_h": "10.0.0.5", "id.resp_h": "8.8.8.8", "id.resp_p": 53}),
    ("ftp.log", {"ts": 1.0, "uid": "F1", "id.orig_h": "10.0.0.5", "id.resp_h": "8.8.8.8", "command": "STOR"}),
])
def test_zeek_log_upload_keeps_the_name_the_parser_needs(tmp_path, name, record):
    from fastapi.testclient import TestClient

    from threat_hunting.api.app import create_app

    with TestClient(create_app(data_dir=tmp_path)) as client:
        response = client.post("/api/ingestion/files", files={"file": (name, json.dumps(record) + "\n")})
    assert response.status_code == 202, response.text
    assert response.json()["inserted"] == 1
