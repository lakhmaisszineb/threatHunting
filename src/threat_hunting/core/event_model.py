
"""Modèle canonique des événements de sécurité.

Tous les parsers et connecteurs devront produire ce format
avant l'enregistrement ou l'analyse par les agents.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import uuid

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Mapping


VALID_SEVERITIES = {
    "none",
    "info",
    "low",
    "medium",
    "high",
    "critical",
    "unknown",
}


def normalize_timestamp(value: Any) -> datetime | None:
    """Convertit un timestamp en datetime UTC.

    Les timestamps sans timezone sont considérés comme UTC.
    Les nombres sont interprétés en secondes ou millisecondes Unix.
    """
    if value is None or value == "":
        return None

    if isinstance(value, bool):
        raise ValueError("Un booléen n'est pas un timestamp valide.")

    if isinstance(value, (int, float)):
        timestamp = float(value)

        # Les timestamps Unix en millisecondes ont généralement
        # une valeur absolue supérieure à 100 milliards.
        if abs(timestamp) >= 100_000_000_000:
            timestamp /= 1000

        try:
            return datetime.fromtimestamp(timestamp, tz=timezone.utc)
        except (OverflowError, OSError, ValueError) as exc:
            raise ValueError("Timestamp Unix invalide.") from exc

    if isinstance(value, datetime):
        result = value
    elif isinstance(value, str):
        text = value.strip()

        if not text:
            return None

        # Compatibilité avec le suffixe UTC "Z".
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"

        try:
            result = datetime.fromisoformat(text)
        except ValueError as exc:
            raise ValueError(
                f"Format de timestamp non supporté : {value}"
            ) from exc
    else:
        raise ValueError(
            "Le timestamp doit être une chaîne, un nombre ou un datetime."
        )

    if result.tzinfo is None:
        result = result.replace(tzinfo=timezone.utc)

    return result.astimezone(timezone.utc)


def normalize_port(value: Any, field_name: str) -> int | None:
    """Valide un port réseau."""
    if value is None or value == "" or value == "-":
        return None

    if isinstance(value, bool):
        raise ValueError(f"{field_name} doit être un entier.")

    try:
        port = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field_name} doit être un entier.") from exc

    if not 0 <= port <= 65535:
        raise ValueError(f"{field_name} doit être compris entre 0 et 65535.")

    return port


def normalize_ip(value: Any, field_name: str) -> str | None:
    """Valide et normalise une adresse IPv4 ou IPv6."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"{field_name} doit être une adresse IP valide.")
    text = value.strip()
    if not text or text == "-":
        return None
    # Retire un éventuel identifiant de zone IPv6 (%eth0) si présent? Non, garder strict ip_address
    try:
        return str(ipaddress.ip_address(text))
    except ValueError as exc:
        raise ValueError(f"{field_name} invalide : {value}") from exc


def normalize_protocol(value: Any) -> str | None:
    """Normalise le nom d'un protocole réseau."""
    if value is None:
        return None
    text = str(value).strip().lower()
    if not text or text == "-":
        return None
    return text


def _canonical_json(value: Any) -> str:
    """Produit une représentation JSON stable pour le fingerprint."""
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    )


@dataclass
class NormalizedEvent:
    """Format commun pour un événement provenant d'une source de sécurité."""

    source_type: str
    event_type: str

    event_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    fingerprint: str | None = None

    source_id: str | None = None
    import_id: str | None = None

    timestamp: datetime | None = None
    severity: str = "unknown"

    source_ip: str | None = None
    destination_ip: str | None = None
    source_port: int | None = None
    destination_port: int | None = None

    protocol: str | None = None
    hostname: str | None = None
    username: str | None = None
    description: str | None = None

    raw_event: Any = None
    normalized_fields: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.source_type = self._required_text(
            self.source_type, "source_type"
        )
        self.event_type = self._required_text(
            self.event_type, "event_type"
        )

        self.event_id = self._required_text(self.event_id, "event_id")

        self.timestamp = normalize_timestamp(self.timestamp)

        self.severity = str(self.severity or "unknown").strip().lower()
        if self.severity not in VALID_SEVERITIES:
            self.severity = "unknown"

        self.source_ip = normalize_ip(self.source_ip, "source_ip")
        self.destination_ip = normalize_ip(
            self.destination_ip, "destination_ip"
        )
        self.source_port = normalize_port(
            self.source_port, "source_port"
        )
        self.destination_port = normalize_port(
            self.destination_port, "destination_port"
        )
        self.protocol = normalize_protocol(self.protocol)

        if not isinstance(self.normalized_fields, dict):
            raise ValueError("normalized_fields doit être un dictionnaire.")

        if self.fingerprint is None:
            self.fingerprint = self.generate_fingerprint()

    @staticmethod
    def _required_text(value: Any, field_name: str) -> str:
        if value is None or not str(value).strip():
            raise ValueError(f"{field_name} est obligatoire.")
        return str(value).strip()

    def generate_fingerprint(self) -> str:
        """Calcule une empreinte stable pour détecter les doublons.

        Le fingerprint dépend de la source, du type, du timestamp
        et du contenu brut. Deux sources différentes restent distinctes.
        """
        payload = {
            "source_id": self.source_id,
            "source_type": self.source_type,
            "event_type": self.event_type,
            "timestamp": (
                self.timestamp.isoformat()
                if self.timestamp is not None
                else None
            ),
            "raw_event": self.raw_event,
        }

        content = _canonical_json(payload).encode("utf-8")
        return hashlib.sha256(content).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        """Convertit l'événement en dictionnaire compatible avec SQLite."""
        data = asdict(self)

        if self.timestamp is not None:
            data["timestamp"] = self.timestamp.isoformat()

        return data

    @classmethod
    def from_mapping(
        cls,
        data: Mapping[str, Any],
        source_id: str | None = None,
        import_id: str | None = None,
    ) -> "NormalizedEvent":
        """Construit un événement depuis un dictionnaire de parser.

        Les champs inconnus sont conservés dans normalized_fields.
        Le contenu original est conservé dans raw_event.
        """
        known_fields = {
            "event_id",
            "fingerprint",
            "source_id",
            "import_id",
            "source_type",
            "event_type",
            "timestamp",
            "severity",
            "source_ip",
            "destination_ip",
            "source_port",
            "destination_port",
            "protocol",
            "hostname",
            "username",
            "description",
            "raw_event",
            "normalized_fields",
        }

        unknown_fields = {
            key: value
            for key, value in data.items()
            if key not in known_fields
        }

        normalized_fields = dict(data.get("normalized_fields") or {})
        normalized_fields.update(unknown_fields)

        return cls(
            event_id=data.get("event_id") or uuid.uuid4().hex,
            fingerprint=data.get("fingerprint"),
            source_id=data.get("source_id") or source_id,
            import_id=data.get("import_id") or import_id,
            source_type=data.get("source_type") or "unknown",
            event_type=data.get("event_type") or "unknown",
            timestamp=data.get("timestamp"),
            severity=data.get("severity") or "unknown",
            source_ip=data.get("source_ip"),
            destination_ip=data.get("destination_ip"),
            source_port=data.get("source_port"),
            destination_port=data.get("destination_port"),
            protocol=data.get("protocol"),
            hostname=data.get("hostname"),
            username=data.get("username"),
            description=data.get("description"),
            raw_event=data.get("raw_event", dict(data)),
            normalized_fields=normalized_fields,
        )
