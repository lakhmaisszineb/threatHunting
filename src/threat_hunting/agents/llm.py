
"""Couche LLM optionnelle centralisée pour les explications des agents KONAN."""

from __future__ import annotations

import json
import logging
from typing import Any

from threat_hunting import config

logger = logging.getLogger(__name__)


def is_llm_active() -> bool:
    """Le LLM nécessite une clé API et LLM_ENABLED=true."""
    return bool(config.LLM_API_KEY and config.LLM_ENABLED)


def _invoke(prompt: str, max_tokens: int) -> str | None:
    """Appelle le modèle configuré et retourne None en cas d'échec."""
    if not is_llm_active():
        logger.info("Appel LLM ignoré : LLM désactivé ou clé API absente.")
        return None

    try:
        from langchain_groq import ChatGroq

        kwargs = {
            "api_key": config.LLM_API_KEY,
            "model": config.LLM_MODEL,
            "temperature": config.LLM_TEMPERATURE,
            "timeout": config.LLM_TIMEOUT_SECONDS,
            "max_tokens": max_tokens,
            "max_retries": config.LLM_MAX_RETRIES,
            "reasoning_effort": config.LLM_REASONING_EFFORT,
        }

        if config.LLM_BASE_URL:
            kwargs["base_url"] = config.LLM_BASE_URL

        logger.info(
            "Appel LLM : provider=%s, model=%s",
            config.LLM_PROVIDER,
            config.LLM_MODEL,
        )

        response = ChatGroq(**kwargs).invoke(prompt)

        content = getattr(response, "content", None)

        if not content:
            logger.warning("Le modèle LLM a retourné une réponse vide.")
            return None

        return str(content).strip()

    except Exception:
        # Affiche la vraie cause de l'erreur dans le terminal.
        logger.exception(
            "Échec de l'appel LLM : provider=%s, model=%s. "
            "Repli sur le traitement déterministe.",
            config.LLM_PROVIDER,
            config.LLM_MODEL,
        )
        return None


def generate_summary_note(prompt: str) -> str | None:
    max_tokens = getattr(
        config,
        "LLM_SUPERVISOR_MAX_TOKENS",
        config.LLM_MAX_TOKENS,
    )

    text = _invoke(prompt, max_tokens)
    return text[:1500] if text else None


def interpret_agent(
    agent: str,
    payload: dict[str, Any],
    knowledge: list[dict[str, Any]],
) -> dict[str, Any]:

    if not is_llm_active():
        return {
            "status": "unavailable",
            "agent": agent,
            "reason": "LLM désactivé ou clé absente",
            "knowledge": knowledge,
        }

    prompt = (
        "Tu es un analyste SOC expérimenté. "
        "Réponds en français technique et en JSON valide. "
        "Interprète uniquement les données calculées. "
        "Ne modifie aucun verdict, aucune preuve, aucun niveau de confiance "
        "et aucun mapping MITRE ATT&CK. "
        "Ne présente jamais une suspicion comme une compromission confirmée.\n"
        f"AGENT={agent}\n"
        f"DONNÉES={json.dumps(payload, ensure_ascii=False, default=str)[:12000]}\n"
        f"RAG={json.dumps(knowledge, ensure_ascii=False, default=str)[:8000]}\n"
        'Format attendu : {"interpretation":"...",'
        '"limits":[],"recommended_checks":[],"knowledge_used":[]}'
    )

    text = _invoke(
        prompt,
        getattr(config, "LLM_AGENT_MAX_TOKENS", 500),
    )

    if not text:
        return {
            "status": "failed",
            "agent": agent,
            "reason": "appel LLM en échec",
            "knowledge": knowledge,
        }

    try:
        start = text.find("{")
        end = text.rfind("}")

        if start < 0 or end <= start:
            raise ValueError("Aucun objet JSON trouvé.")

        data = json.loads(text[start:end + 1])

        interpretation = str(data.get("interpretation") or "").strip()

        if not interpretation:
            raise ValueError("Champ interpretation absent.")

        return {
            "status": "generated",
            "agent": agent,
            "interpretation": interpretation,
            "limits": [
                str(x)
                for x in data.get("limits", [])
                if str(x).strip()
            ],
            "recommended_checks": [
                str(x)
                for x in data.get("recommended_checks", [])
                if str(x).strip()
            ],
            "knowledge_used": [
                str(x)
                for x in data.get("knowledge_used", [])
                if str(x).strip()
            ],
            "knowledge": knowledge,
        }

    except (ValueError, TypeError, json.JSONDecodeError):
        logger.exception(
            "Réponse LLM structurée invalide pour l'agent %s.",
            agent,
        )

        return {
            "status": "failed",
            "agent": agent,
            "reason": "réponse structurée invalide",
            "knowledge": knowledge,
        }


def interpret_supervisor(
    payload: dict[str, Any],
    knowledge: list[dict[str, Any]],
) -> dict[str, Any]:

    if not is_llm_active():
        return {
            "status": "unavailable",
            "agent": "supervisor",
            "reason": "LLM désactivé ou clé absente",
            "knowledge": knowledge,
        }

    prompt = (
        "Tu es analyste SOC senior. "
        "Rédige un rapport personnalisé en français technique, "
        "factuel et prudent. "
        "Ne confirme aucune compromission sans preuve. "
        "Utilise les sections suivantes : "
        "Executive Summary, Investigation Context, Hypothesis Assessment, "
        "Network Analysis, IOC and CTI Findings, MITRE ATT&CK Mapping, "
        "Evidence Assessment, Confidence and Limitations, "
        "Recommended Next Steps, Conclusion.\n"
        f"DONNÉES={json.dumps(payload, ensure_ascii=False, default=str)[:18000]}\n"
        f"RAG={json.dumps(knowledge, ensure_ascii=False, default=str)[:10000]}"
    )

    text = _invoke(
        prompt,
        getattr(config, "LLM_SUPERVISOR_MAX_TOKENS", 1200),
    )

    if not text:
        return {
            "status": "failed",
            "agent": "supervisor",
            "reason": "appel LLM en échec",
            "knowledge": knowledge,
        }

    return {
        "status": "generated",
        "agent": "supervisor",
        "report": text[:12000],
        "knowledge": knowledge,
    }
