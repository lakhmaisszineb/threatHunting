"""Registre des parsers pour les sources de données réseau et de sécurité."""

from __future__ import annotations

import csv
import json
import re
from pathlib import Path
from typing import Any, Iterator, Mapping, Protocol

from .event_model import NormalizedEvent


class UnsupportedFormatError(ValueError):
    """Format de fichier non reconnu ou non pris en charge."""


class ParseError(ValueError):
    """Erreur de lecture d'une ligne ou d'un enregistrement du fichier."""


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


def _first_non_empty_line(path: Path) -> str:
    try:
        with path.open("r", encoding="utf-8") as file:
            for line in file:
                stripped = line.strip()
                if stripped:
                    return stripped
    except UnicodeDecodeError as exc:
        raise UnsupportedFormatError(
            f"Encodage non supporté : {path.name}"
        ) from exc
    return ""


def _read_first_record(path: Path) -> dict[str, Any]:
    """Lit le premier objet JSON représentatif (JSONL, tableau JSON ou objet JSON).

    Retourne {} pour les formats textuels non JSON (CSV, Zeek TSV, Syslog) afin que
    leurs parsers spécialisés puissent inspecter le fichier.
    """
    first_line = _first_non_empty_line(path)
    if not first_line:
        return {}

    if not first_line.startswith(("{", "[")):
        if path.suffix.lower() in {".json", ".jsonl", ".ndjson"}:
            raise UnsupportedFormatError(
                f"Le fichier ne contient pas du JSON valide : {path.name}"
            )
        return {}

    try:
        record = json.loads(first_line)
        if isinstance(record, dict):
            return record
        if isinstance(record, list):
            for item in record:
                if isinstance(item, dict):
                    return item
            raise UnsupportedFormatError(
                f"Le tableau JSON est vide ou invalide : {path.name}"
            )
        raise UnsupportedFormatError(
            "Chaque enregistrement doit être un objet JSON."
        )
    except json.JSONDecodeError:
        # Peut être un JSON multi-lignes (objet unique ou tableau indenté)
        try:
            full = json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise UnsupportedFormatError(
                f"Le fichier ne contient pas du JSON valide : {path.name}"
            ) from exc

        if isinstance(full, dict):
            if "hits" in full and isinstance(full["hits"], dict):
                hits = full["hits"].get("hits", [])
                if hits and isinstance(hits[0], dict):
                    return hits[0]
            return full
        if isinstance(full, list):
            for item in full:
                if isinstance(item, dict):
                    return item
            raise UnsupportedFormatError(
                f"Le tableau JSON est vide ou invalide : {path.name}"
            )
        raise UnsupportedFormatError(
            "Format JSON non supporté."
        )


def _iter_jsonl(path: Path) -> Iterator[tuple[int, dict[str, Any]]]:
    """Parcourt un fichier JSONL, un tableau JSON ou un objet JSON unique."""
    first_line = _first_non_empty_line(path)
    if not first_line:
        return

    # Tentative de streaming ligne par ligne (JSONL / NDJSON)
    stream_mode = first_line.startswith("{")
    if stream_mode:
        try:
            json.loads(first_line)
        except json.JSONDecodeError:
            stream_mode = False

    if stream_mode:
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
            return
        except UnicodeDecodeError as exc:
            raise ParseError(
                f"Encodage non supporté : {path.name}"
            ) from exc

    # Sinon : tableau JSON, réponse _search ou objet JSON multi-lignes
    try:
        parsed = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ParseError(f"JSON invalide dans {path.name}") from exc

    if isinstance(parsed, dict):
        if "hits" in parsed and isinstance(parsed["hits"], dict):
            items = parsed["hits"].get("hits", [])
        else:
            items = [parsed]
    elif isinstance(parsed, list):
        items = parsed
    else:
        raise ParseError(f"Objet ou tableau JSON attendu dans {path.name}")

    for idx, item in enumerate(items, start=1):
        if not isinstance(item, dict):
            raise ParseError(f"Objet JSON attendu à l'élément {idx} de {path.name}")
        yield idx, item


class ZeekJSONLParser:
    name = "zeek_jsonl"

    LOG_TYPES = {
        "conn.log": "connection",
        "dns.log": "dns",
        "weird.log": "weird",
        "http.log": "http",
        "ssl.log": "ssl",
        "notice.log": "notice",
        "files.log": "file",
        "ftp.log": "ftp",
    }

    def can_parse(self, path: Path, first_record: dict) -> bool:
        return (
            path.name in self.LOG_TYPES
            and isinstance(first_record, dict)
            and "ts" in first_record
        )

    @staticmethod
    def _first(record: dict, *fields):
        for field in fields:
            value = record.get(field)
            if value not in (None, "", "-"):
                return value
        return None

    @staticmethod
    def _description(event_type: str, record: dict):
        if event_type == "dns":
            query = record.get("query")
            answers = record.get("answers")

            if query:
                return str(query)

            if isinstance(answers, list):
                return ", ".join(str(item) for item in answers)

            return str(answers) if answers is not None else None

        if event_type == "http":
            method = record.get("method")
            host = record.get("host")
            uri = record.get("uri")

            parts = [str(value) for value in (method, host, uri) if value]
            return " ".join(parts) or None

        if event_type == "ssl":
            return (
                record.get("server_name")
                or record.get("subject")
                or record.get("issuer")
            )

        if event_type == "notice":
            return record.get("msg") or record.get("note")

        if event_type == "file":
            return (
                record.get("filename")
                or record.get("mime_type")
                or record.get("fuid")
            )

        if event_type == "ftp":
            command = record.get("command")
            argument = record.get("arg")
            reply = record.get("reply_code")
            parts = [
                str(value)
                for value in (command, argument)
                if value not in (None, "", "-")
            ]
            if reply not in (None, "", "-"):
                parts.append(f"reply={reply}")
            return " ".join(parts) or record.get("reply_msg")

        if event_type == "weird":
            return record.get("name") or record.get("addl")

        return record.get("service") or record.get("conn_state")

    def _build_event(
        self,
        event_type: str,
        record: dict[str, Any],
        source_id: str | None,
        import_id: str | None,
    ) -> NormalizedEvent:
        source_ip = self._first(record, "id.orig_h", "src")
        destination_ip = self._first(record, "id.resp_h", "dst")
        source_port = self._first(record, "id.orig_p", "p")
        destination_port = self._first(record, "id.resp_p")
        hostname = self._first(record, "host", "server_name", "hostname")

        mapped_fields = {
            "ts",
            "id.orig_h",
            "id.resp_h",
            "id.orig_p",
            "id.resp_p",
            "src",
            "dst",
            "p",
            "proto",
            "host",
            "server_name",
            "hostname",
        }

        return NormalizedEvent(
            source_type="zeek",
            event_type=event_type,
            source_id=source_id,
            import_id=import_id,
            timestamp=record.get("ts"),
            severity=record.get("severity", "unknown"),
            source_ip=source_ip,
            destination_ip=destination_ip,
            source_port=source_port,
            destination_port=destination_port,
            protocol=record.get("proto"),
            hostname=hostname,
            description=self._description(event_type, record),
            raw_event=record,
            normalized_fields={
                key: value
                for key, value in record.items()
                if key not in mapped_fields
            },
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
                yield self._build_event(event_type, record, source_id, import_id)
            except (TypeError, ValueError) as exc:
                raise ParseError(
                    f"Événement Zeek invalide dans {path.name}, "
                    f"ligne {line_number}: {exc}"
                ) from exc


class ZeekTSVParser(ZeekJSONLParser):
    name = "zeek_tsv"

    def can_parse(self, path: Path, first_record: dict) -> bool:
        if first_record or path.name not in self.LOG_TYPES:
            return False
        first_line = _first_non_empty_line(path)
        return first_line.startswith("#separator")

    @staticmethod
    def _cast_tsv_value(val: str, typ: str, unset: str, empty: str) -> Any:
        if val == unset:
            return None
        if val == empty:
            return [] if typ.startswith(("vector", "set")) else ""
        if typ in ("port", "count", "int"):
            try:
                return int(val)
            except ValueError:
                return val
        if typ in ("double", "time", "interval"):
            try:
                return float(val)
            except ValueError:
                return val
        if typ == "bool":
            return val == "T"
        if typ.startswith(("vector", "set")):
            return val.split(",") if val else []
        return val

    def parse(
        self,
        path: Path,
        source_id: str | None = None,
        import_id: str | None = None,
    ) -> Iterator[NormalizedEvent]:
        event_type = self.LOG_TYPES.get(path.name, "zeek_event")
        sep = "\t"
        unset_field = "-"
        empty_field = "(empty)"
        fields: list[str] = []
        types: list[str] = []

        with path.open("r", encoding="utf-8", errors="replace") as file:
            for line_number, raw_line in enumerate(file, start=1):
                line = raw_line.rstrip("\r\n")
                if not line:
                    continue
                if line.startswith("#"):
                    if line.startswith("#separator "):
                        sep_spec = line.split(" ", 1)[1]
                        sep = bytes(sep_spec, "utf-8").decode("unicode_escape")
                    elif line.startswith("#empty_field"):
                        empty_field = line.split(sep, 1)[1] if sep in line else "(empty)"
                    elif line.startswith("#unset_field"):
                        unset_field = line.split(sep, 1)[1] if sep in line else "-"
                    elif line.startswith("#fields"):
                        fields = line.split(sep)[1:]
                    elif line.startswith("#types"):
                        types = line.split(sep)[1:]
                    continue

                if not fields:
                    raise ParseError(f"En-tête #fields manquant dans {path.name}")

                values = line.split(sep)
                record: dict[str, Any] = {}
                for idx, key in enumerate(fields):
                    raw_val = values[idx] if idx < len(values) else unset_field
                    typ = types[idx] if idx < len(types) else "string"
                    record[key] = self._cast_tsv_value(raw_val, typ, unset_field, empty_field)

                try:
                    yield self._build_event(event_type, record, source_id, import_id)
                except (TypeError, ValueError) as exc:
                    raise ParseError(
                        f"Événement Zeek TSV invalide dans {path.name}, "
                        f"ligne {line_number}: {exc}"
                    ) from exc


class SuricataEVEParser:
    name = "suricata_eve"

    def can_parse(self, path: Path, first_record: dict) -> bool:
        return (
            isinstance(first_record, dict)
            and "event_type" in first_record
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
            return "info" if record.get("event_type") in {"dns", "http", "tls", "flow", "fileinfo"} else "unknown"

        severity = alert.get("severity")
        return {
            1: "high",
            2: "medium",
            3: "low",
        }.get(severity, "unknown")

    @staticmethod
    def _hostname(record: dict) -> str | None:
        http = record.get("http") if isinstance(record.get("http"), dict) else {}
        tls = record.get("tls") if isinstance(record.get("tls"), dict) else {}
        dns = record.get("dns") if isinstance(record.get("dns"), dict) else {}
        return (
            record.get("host")
            or http.get("hostname")
            or tls.get("sni")
            or dns.get("rrname")
        )

    @staticmethod
    def _description(record: dict) -> str | None:
        event_type = record.get("event_type")
        alert = record.get("alert") if isinstance(record.get("alert"), dict) else {}
        if alert.get("signature"):
            return str(alert["signature"])
        if event_type == "dns":
            dns = record.get("dns") if isinstance(record.get("dns"), dict) else {}
            return dns.get("rrname") or dns.get("type")
        if event_type == "http":
            http = record.get("http") if isinstance(record.get("http"), dict) else {}
            parts = [str(v) for v in (http.get("http_method"), http.get("hostname"), http.get("url")) if v]
            return " ".join(parts) or None
        if event_type == "tls":
            tls = record.get("tls") if isinstance(record.get("tls"), dict) else {}
            return tls.get("sni") or tls.get("subject")
        if event_type == "fileinfo":
            fi = record.get("fileinfo") if isinstance(record.get("fileinfo"), dict) else {}
            return fi.get("filename") or fi.get("sha256")
        if event_type == "flow":
            flow = record.get("flow") if isinstance(record.get("flow"), dict) else {}
            return flow.get("state") or record.get("app_proto")
        return None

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
                    hostname=self._hostname(record),
                    description=self._description(record),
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

    def __init__(self, field_mapping: Mapping[str, str] | None = None):
        self.field_mapping = dict(field_mapping or {})

    @staticmethod
    def _first(record: dict, fields: tuple):
        for field in fields:
            value = record.get(field)
            if value not in (None, ""):
                return value
        return None

    def _mapped_or_first(self, record: dict, canonical: str, fallbacks: tuple):
        mapped = self.field_mapping.get(canonical)
        if mapped and record.get(mapped) not in (None, ""):
            return record.get(mapped)
        return self._first(record, fallbacks)

    def can_parse(self, path: Path, first_record: dict) -> bool:
        if not isinstance(first_record, dict) or not first_record:
            return False
        has_timestamp = self._mapped_or_first(first_record, "timestamp", self.TIMESTAMP_FIELDS) is not None
        has_network_field = (
            self._mapped_or_first(first_record, "source_ip", self.SOURCE_IP_FIELDS) is not None
            or self._mapped_or_first(first_record, "destination_ip", self.DESTINATION_IP_FIELDS) is not None
        )
        has_firewall_context = (
            self._mapped_or_first(first_record, "action", self.ACTION_FIELDS) is not None
            or "event_type" in first_record
            or "rule" in first_record
        )
        # Éviter d'intercepter une alerte Wazuh
        if isinstance(first_record.get("rule"), dict) and "id" in first_record.get("rule", {}):
            return False
        return has_timestamp and has_network_field and has_firewall_context

    def _to_event(
        self,
        record: dict[str, Any],
        source_id: str | None,
        import_id: str | None,
    ) -> NormalizedEvent:
        action = self._mapped_or_first(record, "action", self.ACTION_FIELDS)
        known = {
            *self.TIMESTAMP_FIELDS,
            *self.SOURCE_IP_FIELDS,
            *self.DESTINATION_IP_FIELDS,
            *self.SOURCE_PORT_FIELDS,
            *self.DESTINATION_PORT_FIELDS,
            *self.PROTOCOL_FIELDS,
            *self.ACTION_FIELDS,
            *self.HOST_FIELDS,
            *self.field_mapping.values(),
        }

        return NormalizedEvent(
            source_type="firewall",
            event_type=str(
                record.get("event_type")
                or record.get("type")
                or "firewall_event"
            ),
            source_id=source_id,
            import_id=import_id,
            timestamp=self._mapped_or_first(record, "timestamp", self.TIMESTAMP_FIELDS),
            severity=record.get("severity", "unknown"),
            source_ip=self._mapped_or_first(record, "source_ip", self.SOURCE_IP_FIELDS),
            destination_ip=self._mapped_or_first(record, "destination_ip", self.DESTINATION_IP_FIELDS),
            source_port=self._mapped_or_first(record, "source_port", self.SOURCE_PORT_FIELDS),
            destination_port=self._mapped_or_first(record, "destination_port", self.DESTINATION_PORT_FIELDS),
            protocol=self._mapped_or_first(record, "protocol", self.PROTOCOL_FIELDS),
            hostname=self._mapped_or_first(record, "hostname", self.HOST_FIELDS),
            description=str(action) if action is not None else (
                record.get("rule") or record.get("message") or record.get("description")
            ),
            raw_event=record,
            normalized_fields={
                key: value
                for key, value in record.items()
                if key not in known
            } | {"action": action},
        )

    def parse(
        self,
        path: Path,
        source_id: str | None = None,
        import_id: str | None = None,
    ) -> Iterator[NormalizedEvent]:
        for line_number, record in _iter_jsonl(path):
            try:
                yield self._to_event(record, source_id, import_id)
            except (TypeError, ValueError) as exc:
                raise ParseError(
                    f"Événement Firewall invalide à la ligne {line_number}: {exc}"
                ) from exc


class FirewallCSVParser(FirewallJSONLParser):
    name = "firewall_csv"

    def can_parse(self, path: Path, first_record: dict) -> bool:
        if first_record or path.suffix.lower() != ".csv":
            return False
        try:
            with path.open("r", encoding="utf-8", errors="replace") as file:
                reader = csv.DictReader(file)
                fieldnames = set(reader.fieldnames or [])
        except csv.Error:
            return False
        if not fieldnames:
            return False
        has_ts = bool(fieldnames & set(self.TIMESTAMP_FIELDS)) or (
            self.field_mapping.get("timestamp") in fieldnames
        )
        has_ip = bool(
            fieldnames & (set(self.SOURCE_IP_FIELDS) | set(self.DESTINATION_IP_FIELDS))
        ) or bool(
            {self.field_mapping.get("source_ip"), self.field_mapping.get("destination_ip")} & fieldnames
        )
        return has_ts and has_ip

    def parse(
        self,
        path: Path,
        source_id: str | None = None,
        import_id: str | None = None,
    ) -> Iterator[NormalizedEvent]:
        with path.open("r", encoding="utf-8", errors="replace", newline="") as file:
            reader = csv.DictReader(file)
            if not reader.fieldnames:
                raise ParseError(f"En-tête CSV manquant dans {path.name}")
            for row_number, row in enumerate(reader, start=2):
                record = {k: v for k, v in row.items() if k is not None and v not in (None, "")}
                if not record:
                    continue
                try:
                    yield self._to_event(record, source_id, import_id)
                except (TypeError, ValueError) as exc:
                    raise ParseError(
                        f"Ligne CSV invalide ({path.name}, ligne {row_number}): {exc}"
                    ) from exc


class WazuhAlertsParser:
    name = "wazuh_alerts"

    def can_parse(self, path: Path, first_record: dict) -> bool:
        if not isinstance(first_record, dict) or not first_record:
            return False
        src = first_record.get("_source", first_record)
        return (
            isinstance(src, dict)
            and isinstance(src.get("rule"), dict)
            and bool(src["rule"].get("id"))
        )

    def parse(
        self,
        path: Path,
        source_id: str | None = None,
        import_id: str | None = None,
    ) -> Iterator[NormalizedEvent]:
        from threat_hunting.tools.wazuh import normalize_alert

        for line_number, record in _iter_jsonl(path):
            alert = normalize_alert(record)
            if alert is None:
                raise ParseError(f"Alerte Wazuh invalide à la ligne {line_number}")
            evidence = alert.get("evidence") if isinstance(alert.get("evidence"), dict) else {}
            agent = evidence.get("agent") if isinstance(evidence.get("agent"), dict) else {}
            try:
                yield NormalizedEvent(
                    source_type="wazuh",
                    event_type="alert",
                    event_id=str(alert.get("id") or ""),
                    source_id=source_id,
                    import_id=import_id,
                    timestamp=alert.get("timestamp"),
                    severity=alert.get("severity", "unknown"),
                    source_ip=alert.get("src_ip"),
                    destination_ip=alert.get("dst_ip"),
                    source_port=evidence.get("src_port"),
                    destination_port=evidence.get("dst_port"),
                    hostname=agent.get("name"),
                    description=alert.get("description"),
                    raw_event=record,
                    normalized_fields={
                        "rule": alert.get("rule"),
                        "behavior": alert.get("behavior"),
                        "confidence": alert.get("confidence"),
                        "score": alert.get("score"),
                        "criteria": alert.get("criteria"),
                        "evidence": evidence,
                        "limitations": alert.get("limitations", []),
                    },
                )
            except (TypeError, ValueError) as exc:
                raise ParseError(f"Alerte Wazuh invalide à la ligne {line_number}: {exc}") from exc


class SyslogFileParser:
    name = "syslog_text"

    SYSLOG_LINE_RE = re.compile(
        r"^(?:<\d{1,3}>(?:1\s+\S+|[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
        r"|[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+)"
    )

    def can_parse(self, path: Path, first_record: dict) -> bool:
        if first_record or path.suffix.lower() not in {".log", ".syslog", ".txt"}:
            return False
        first_line = _first_non_empty_line(path)
        return bool(self.SYSLOG_LINE_RE.match(first_line))

    def parse(
        self,
        path: Path,
        source_id: str | None = None,
        import_id: str | None = None,
    ) -> Iterator[NormalizedEvent]:
        from threat_hunting.receivers.syslog import parse_syslog_message

        with path.open("r", encoding="utf-8", errors="replace") as file:
            for line_number, raw_line in enumerate(file, start=1):
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    mapped = parse_syslog_message(line)
                    yield NormalizedEvent.from_mapping(
                        mapped, source_id=source_id, import_id=import_id
                    )
                except ValueError as exc:
                    raise ParseError(
                        f"Ligne Syslog invalide ({path.name}, ligne {line_number}): {exc}"
                    ) from exc


class NormalizedJSONParser:
    name = "normalized_json"

    def can_parse(self, path: Path, first_record: dict) -> bool:
        return (
            isinstance(first_record, dict)
            and bool(first_record.get("source_type"))
            and bool(first_record.get("event_type"))
        )

    def parse(
        self,
        path: Path,
        source_id: str | None = None,
        import_id: str | None = None,
    ) -> Iterator[NormalizedEvent]:
        for line_number, record in _iter_jsonl(path):
            if not record.get("source_type") or not record.get("event_type"):
                raise ParseError(
                    f"source_type et event_type requis à la ligne {line_number}"
                )
            try:
                yield NormalizedEvent.from_mapping(
                    record, source_id=source_id, import_id=import_id
                )
            except (TypeError, ValueError) as exc:
                raise ParseError(
                    f"Événement normalisé invalide à la ligne {line_number}: {exc}"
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


def create_default_registry(
    firewall_field_mapping: Mapping[str, str] | None = None,
) -> ParserRegistry:
    """Crée le registre avec les parsers disponibles."""
    registry = ParserRegistry()
    registry.register(ZeekJSONLParser())
    registry.register(ZeekTSVParser())
    registry.register(SuricataEVEParser())
    registry.register(WazuhAlertsParser())
    registry.register(FirewallJSONLParser(firewall_field_mapping))
    registry.register(FirewallCSVParser(firewall_field_mapping))
    registry.register(SyslogFileParser())
    registry.register(NormalizedJSONParser())
    return registry
