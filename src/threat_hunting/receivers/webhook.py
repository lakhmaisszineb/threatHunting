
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
