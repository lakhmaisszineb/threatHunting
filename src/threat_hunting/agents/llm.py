"""Couche LLM optionnelle centralisée pour les explications des agents KONAN."""

from __future__ import annotations

import json
import logging
from typing import Any

from threat_hunting import config

logger = logging.getLogger(__name__)


def is_llm_active() -> bool:
    """Le LLM n'est actif que si la clé ET l'opt-in explicite LLM_ENABLED=true sont configurés."""
    return bool(config.LLM_API_KEY and config.LLM_ENABLED)


def _invoke(prompt: str, max_tokens: int) -> str | None:
    """Appelle le modèle Groq configuré sur un résumé anonymisé. Retourne None en cas d'erreur ou si désactivé."""
    if not is_llm_active():
        return None
    try:
        from langchain_groq import ChatGroq

        kwargs = {
            "api_key": config.LLM_API_KEY,
            "model": config.LLM_MODEL,
            "temperature": config.LLM_TEMPERATURE,
            "top_p": getattr(config, "LLM_TOP_P", 0.9),
            "timeout": config.LLM_TIMEOUT_SECONDS,
            "max_tokens": max_tokens,
            "max_retries": config.LLM_MAX_RETRIES,
        }
        if config.LLM_BASE_URL:
            kwargs["base_url"] = config.LLM_BASE_URL
        response = ChatGroq(**kwargs).invoke(prompt)
        content = getattr(response, "content", None)
        return str(content).strip() if content else None
    except Exception:
        logger.warning("Appel LLM optionnel en échec (repli déterministe)")
        return None


def generate_summary_note(prompt: str) -> str | None:
    text = _invoke(prompt, getattr(config, "LLM_SUPERVISOR_MAX_TOKENS", config.LLM_MAX_TOKENS))
    return text[:1500] if text else None


def interpret_agent(agent: str, payload: dict[str, Any], knowledge: list[dict[str, Any]]) -> dict[str, Any]:
    if not is_llm_active():
        return {"status": "unavailable", "agent": agent, "reason": "LLM désactivé ou clé absente", "knowledge": knowledge}
    prompt = ("Tu es un analyste SOC expérimenté. Réponds en français technique en JSON valide. "
              "Interprète uniquement les données calculées; ne modifie aucun verdict, preuve, confiance ou mapping. "
              "Ne présente jamais une suspicion comme une compromission confirmée.\n"
              f"AGENT={agent}\nDONNÉES={json.dumps(payload, ensure_ascii=False, default=str)[:12000]}\n"
              f"RAG={json.dumps(knowledge, ensure_ascii=False, default=str)[:8000]}\n"
              "Format: {\"interpretation\":\"...\",\"limits\":[],\"recommended_checks\":[],\"knowledge_used\":[]}")
    text = _invoke(prompt, getattr(config, "LLM_AGENT_MAX_TOKENS", 500))
    if not text:
        return {"status": "failed", "agent": agent, "reason": "appel LLM en échec", "knowledge": knowledge}
    try:
        start, end = text.find("{"), text.rfind("}")
        data = json.loads(text[start:end + 1]) if start >= 0 and end > start else {}
        interpretation = str(data.get("interpretation") or "").strip()
        if not interpretation:
            raise ValueError("Champ interpretation absent")
        return {"status": "generated", "agent": agent, "interpretation": interpretation,
                "limits": [str(x) for x in data.get("limits", []) if str(x).strip()],
                "recommended_checks": [str(x) for x in data.get("recommended_checks", []) if str(x).strip()],
                "knowledge_used": [str(x) for x in data.get("knowledge_used", []) if str(x).strip()],
                "knowledge": knowledge}
    except Exception:
        logger.warning("Réponse LLM structurée invalide pour %s", agent)
        return {"status": "failed", "agent": agent, "reason": "réponse structurée invalide", "knowledge": knowledge}


def interpret_supervisor(payload: dict[str, Any], knowledge: list[dict[str, Any]]) -> dict[str, Any]:
    if not is_llm_active():
        return {"status": "unavailable", "agent": "supervisor", "reason": "LLM désactivé ou clé absente", "knowledge": knowledge}
    prompt = ("Tu es analyste SOC senior. Rapport personnalisé en français technique, factuel et prudent. "
              "Ne confirme aucune compromission. Sections: Executive Summary, Investigation Context, Hypothesis Assessment, "
              "Network Analysis, IOC and CTI Findings, MITRE ATT&CK Mapping, Evidence Assessment, Confidence and Limitations, "
              "Recommended Next Steps, Conclusion.\n"
              f"DONNÉES={json.dumps(payload, ensure_ascii=False, default=str)[:18000]}\nRAG={json.dumps(knowledge, ensure_ascii=False, default=str)[:10000]}")
    text = _invoke(prompt, getattr(config, "LLM_SUPERVISOR_MAX_TOKENS", 1200))
    if not text:
        return {"status": "failed", "agent": "supervisor", "reason": "appel LLM en échec", "knowledge": knowledge}
    return {"status": "generated", "agent": "supervisor", "report": text[:12000], "knowledge": knowledge}
