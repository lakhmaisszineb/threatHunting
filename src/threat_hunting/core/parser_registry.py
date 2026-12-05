
"""Registre des parsers pour les sources de données réseau."""

import json
from pathlib import Path
from typing import Iterator, Protocol

from .event_model import NormalizedEvent


class UnsupportedFormatError(ValueError):
    """Format de fichier non reconnu ou non pris en charge."""


class ParseError(ValueError):
    """Erreur de lecture d'une ligne du fichier."""


class EventParser(Protocol):
    name: str

    def can_parse(self, path: Path, first_record: dict) -> bool:
        ...

    def parse(
        self,
        path: Path,
        source_id: str | None = None,
        import_id: str | None = None,
    ) -> Iterator[NormalizedEvent]:
        ...


def _read_first_record(path: Path) -> dict:
    """Lit le premier enregistrement JSON valide du fichier."""
    try:
        with path.open("r", encoding="utf-8") as file:
            for line in file:
                line = line.strip()
                if not line:
                    continue

                record = json.loads(line)
                if not isinstance(record, dict):
                    raise UnsupportedFormatError(
                        "Chaque ligne doit contenir un objet JSON."
                    )
                return record

    except json.JSONDecodeError as exc:
        raise UnsupportedFormatError(
            f"Le fichier ne contient pas du JSON valide : {path.name}"
        ) from exc

    return {}


def _iter_jsonl(path: Path) -> Iterator[tuple[int, dict]]:
    """Parcourt un fichier JSONL sans le charger entièrement en mémoire."""
    try:
        with path.open("r", encoding="utf-8") as file:
            for line_number, line in enumerate(file, start=1):
                line = line.strip()
                if not line:
                    continue

                try:
                    record = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise ParseError(
                        f"JSON invalide à la ligne {line_number} "
                        f"du fichier {path.name}"
                    ) from exc

                if not isinstance(record, dict):
                    raise ParseError(
                        f"Objet JSON attendu à la ligne {line_number}"
                    )

                yield line_number, record

    except UnicodeDecodeError as exc:
        raise ParseError(
            f"Encodage non supporté : {path.name}"
        ) from exc


class ZeekJSONLParser:
    name = "zeek_jsonl"

    LOG_TYPES = {
        "conn.log": "connection",
        "dns.log": "dns",
        "weird.log": "weird",
    }

    def can_parse(self, path: Path, first_record: dict) -> bool:
        return (
            path.name in self.LOG_TYPES
            and "ts" in first_record
            and (
                "id.orig_h" in first_record
                or "query" in first_record
                or "name" in first_record
            )
        )

    def parse(
        self,
        path: Path,
        source_id: str | None = None,
        import_id: str | None = None,
    ) -> Iterator[NormalizedEvent]:

        event_type = self.LOG_TYPES[path.name]

        for line_number, record in _iter_jsonl(path):
            try:
                yield NormalizedEvent(
                    source_type="zeek",
                    event_type=event_type,
                    source_id=source_id,
                    import_id=import_id,
                    timestamp=record.get("ts"),
                    source_ip=record.get("id.orig_h"),
                    destination_ip=record.get("id.resp_h"),
                    source_port=record.get("id.orig_p"),
                    destination_port=record.get("id.resp_p"),
                    protocol=record.get("proto"),
                    hostname=record.get("host"),
                    description=record.get("note") or record.get("query"),
                    raw_event=record,
                    normalized_fields={
                        key: value
                        for key, value in record.items()
                        if key not in {
                            "ts", "id.orig_h", "id.resp_h",
                            "id.orig_p", "id.resp_p", "proto",
                            "host", "note", "query",
                        }
                    },
                )
            except (TypeError, ValueError) as exc:
                raise ParseError(
                    f"Événement Zeek invalide à la ligne {line_number}"
                ) from exc


class SuricataEVEParser:
    name = "suricata_eve"

    def can_parse(self, path: Path, first_record: dict) -> bool:
        return (
            "event_type" in first_record
            and (
                "src_ip" in first_record
                or "dest_ip" in first_record
                or "alert" in first_record
            )
        )

    @staticmethod
    def _severity(record: dict) -> str:
        alert = record.get("alert")
        if not isinstance(alert, dict):
            return "unknown"

        severity = alert.get("severity")
        return {
            1: "high",
            2: "medium",
            3: "low",
        }.get(severity, "unknown")

    def parse(
        self,
        path: Path,
        source_id: str | None = None,
        import_id: str | None = None,
    ) -> Iterator[NormalizedEvent]:

        for line_number, record in _iter_jsonl(path):
            alert = record.get("alert")
            alert = alert if isinstance(alert, dict) else {}

            try:
                yield NormalizedEvent(
                    source_type="suricata",
                    event_type=str(record.get("event_type", "unknown")),
                    source_id=source_id,
                    import_id=import_id,
                    timestamp=record.get("timestamp"),
                    severity=self._severity(record),
                    source_ip=record.get("src_ip"),
                    destination_ip=record.get("dest_ip"),
                    source_port=record.get("src_port"),
                    destination_port=record.get("dest_port"),
                    protocol=record.get("proto"),
                    hostname=record.get("host"),
                    description=alert.get("signature"),
                    raw_event=record,
                    normalized_fields={
                        key: value
                        for key, value in record.items()
                        if key not in {
                            "timestamp", "event_type", "src_ip",
                            "dest_ip", "src_port", "dest_port",
                            "proto", "host", "alert",
                        }
                    } | {"alert": alert},
                )
            except (TypeError, ValueError) as exc:
                raise ParseError(
                    f"Événement Suricata invalide à la ligne {line_number}"
                ) from exc


class ParserRegistry:
    """Détecte le format d'un fichier et sélectionne son parser."""

    def __init__(self):
        self._parsers: list[EventParser] = []

    def register(self, parser: EventParser) -> None:
        if any(item.name == parser.name for item in self._parsers):
            raise ValueError(f"Parser déjà enregistré : {parser.name}")

        self._parsers.append(parser)

    def detect(self, path: str | Path) -> EventParser:
        path = Path(path)

        if not path.is_file():
            raise FileNotFoundError(f"Fichier introuvable : {path}")

        first_record = _read_first_record(path)

        for parser in self._parsers:
            if parser.can_parse(path, first_record):
                return parser

        raise UnsupportedFormatError(
            f"Format non supporté : {path.name}"
        )

    def parse_file(
        self,
        path: str | Path,
        source_id: str | None = None,
        import_id: str | None = None,
    ) -> Iterator[NormalizedEvent]:
        path = Path(path)
        parser = self.detect(path)

        return parser.parse(
            path,
            source_id=source_id,
            import_id=import_id,
        )

class FirewallJSONLParser:
    name = "firewall_jsonl"

    TIMESTAMP_FIELDS = ("timestamp", "time", "@timestamp", "_time")
    SOURCE_IP_FIELDS = ("source_ip", "src_ip", "src", "srcip", "SourceIP")
    DESTINATION_IP_FIELDS = (
    "destination_ip",
    "dest_ip",
    "dst_ip",
    "dst",
    "dstip",
    "DestinationIP",
    )
    SOURCE_PORT_FIELDS = (
    "source_port",
    "src_port",
    "srcport",
    "SourcePort",
    )
    DESTINATION_PORT_FIELDS = (
    "destination_port",
    "dest_port",
    "dst_port",
    "dstport",
    "DestinationPort",
    )
    PROTOCOL_FIELDS = ("protocol", "proto", "Protocol")
    ACTION_FIELDS = ("action", "disposition", "decision", "rule_action")
    HOST_FIELDS = ("hostname", "host", "device_name", "firewall")

    @staticmethod
    def _first(record: dict, fields: tuple):
        for field in fields:
            value = record.get(field)
            if value not in (None, ""):
                return value
        return None

    def can_parse(self, path: Path, first_record: dict) -> bool:
        has_timestamp = self._first(
            first_record, self.TIMESTAMP_FIELDS
        ) is not None

        has_network_field = (
            self._first(first_record, self.SOURCE_IP_FIELDS) is not None
            or self._first(first_record, self.DESTINATION_IP_FIELDS) is not None
        )

        has_firewall_context = (
            self._first(first_record, self.ACTION_FIELDS) is not None
            or "event_type" in first_record
            or "rule" in first_record
        )

        return has_timestamp and has_network_field and has_firewall_context

    def parse(
        self,
        path: Path,
        source_id: str | None = None,
        import_id: str | None = None,
    ) -> Iterator[NormalizedEvent]:

        for line_number, record in _iter_jsonl(path):
            try:
                action = self._first(record, self.ACTION_FIELDS)

                yield NormalizedEvent(
                    source_type="firewall",
                    event_type=str(
                        record.get("event_type")
                        or record.get("type")
                        or "firewall_event"
                    ),
                    source_id=source_id,
                    import_id=import_id,
                    timestamp=self._first(
                        record, self.TIMESTAMP_FIELDS
                    ),
                    severity=record.get("severity", "unknown"),
                    source_ip=self._first(
                        record, self.SOURCE_IP_FIELDS
                    ),
                    destination_ip=self._first(
                        record, self.DESTINATION_IP_FIELDS
                    ),
                    source_port=self._first(
                        record, self.SOURCE_PORT_FIELDS
                    ),
                    destination_port=self._first(
                        record, self.DESTINATION_PORT_FIELDS
                    ),
                    protocol=self._first(
                        record, self.PROTOCOL_FIELDS
                    ),
                    hostname=self._first(
                        record, self.HOST_FIELDS
                    ),
                    description=str(action) if action is not None else (
                        record.get("rule") or record.get("message")
                    ),
                    raw_event=record,
                    normalized_fields={
                        key: value
                        for key, value in record.items()
                        if key not in {
                            *self.TIMESTAMP_FIELDS,
                            *self.SOURCE_IP_FIELDS,
                            *self.DESTINATION_IP_FIELDS,
                            *self.SOURCE_PORT_FIELDS,
                            *self.DESTINATION_PORT_FIELDS,
                            *self.PROTOCOL_FIELDS,
                            *self.ACTION_FIELDS,
                            *self.HOST_FIELDS,
                        }
                    } | {"action": action},
                )

            except (TypeError, ValueError) as exc:
                raise ParseError(
                    f"Événement Firewall invalide à la ligne {line_number}"
                ) from exc
            

def create_default_registry() -> ParserRegistry:
    """Crée le registre avec les parsers disponibles."""
    registry = ParserRegistry()
    registry.register(ZeekJSONLParser())
    registry.register(SuricataEVEParser())
    registry.register(FirewallJSONLParser())
    return registry
