"""Assistant LLM optionnel (Groq) avec repli déterministe systématique et sans fuite de télémétrie brute."""

from __future__ import annotations

import logging
from typing import Any

from threat_hunting import config

logger = logging.getLogger(__name__)


def is_llm_active() -> bool:
    """Le LLM n'est actif que si la clé ET l'opt-in explicite LLM_ENABLED=true sont configurés."""
    return bool(config.GROQ_API_KEY and config.LLM_ENABLED)


def generate_summary_note(prompt: str) -> str | None:
    """Appelle le modèle Groq configuré sur un résumé anonymisé. Retourne None en cas d'erreur ou si désactivé."""
    if not is_llm_active():
        return None
    try:
        from langchain_groq import ChatGroq

        llm = ChatGroq(
            api_key=config.GROQ_API_KEY,
            model=config.LLM_MODEL,
            temperature=config.LLM_TEMPERATURE,
            timeout=15,
        )
        response = llm.invoke(prompt)
        content = getattr(response, "content", None)
        return str(content).strip()[:1500] if content else None
    except Exception as exc:  # noqa: BLE001 - ne doit jamais planter l'investigation
        logger.warning("Appel LLM optionnel en échec (repli déterministe) : %s", exc)
        return None
