
"""Utilitaires de sécurité pour les Webhooks."""

import hashlib
import hmac


def verify_webhook_signature(
    body: bytes,
    signature: str | None,
    secret: str,
) -> bool:
    """Vérifie une signature HMAC-SHA256."""

    if not signature or not secret:
        return False

    expected = "sha256=" + hmac.new(
        secret.encode("utf-8"),
        body,
        hashlib.sha256,
    ).hexdigest()

    return hmac.compare_digest(expected, signature.strip())


def verify_webhook_token(
    authorization: str | None,
    api_key_header: str | None,
    expected_token: str | None,
) -> bool:
    """Vérifie un jeton Bearer ou X-API-Key lorsque configuré."""
    if not expected_token:
        return True
    candidate = None
    if authorization and authorization.lower().startswith("bearer "):
        candidate = authorization[7:].strip()
    elif api_key_header:
        candidate = api_key_header.strip()
    if not candidate:
        return False
    return hmac.compare_digest(expected_token, candidate)
