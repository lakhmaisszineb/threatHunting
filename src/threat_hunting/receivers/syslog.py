"""Récepteur Syslog UDP/TCP avec ingestion par lots."""

from __future__ import annotations

import asyncio
import re
from datetime import datetime, timezone
from typing import Any

from threat_hunting.connectors.base import ConnectorBatch
from threat_hunting.core.event_model import NormalizedEvent


PRI_PATTERN = re.compile(r"^<(\d{1,3})>")
RFC5424_PATTERN = re.compile(
    r"^<\d+>1\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(?:-|(\[.*?\](?:\[.*?\])*))(?:\s+(.*))?$"
)
RFC3164_PATTERN = re.compile(
    r"^(?:<\d+>)?([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
    r"\s+(\S+)\s+(.*)$"
)

SEVERITY_MAP = {
    0: "critical",
    1: "critical",
    2: "critical",
    3: "high",
    4: "medium",
    5: "info",
    6: "info",
    7: "info",
}


def parse_syslog_message(
    message: str,
    source_ip: str | None = None,
) -> dict[str, Any]:
    """Convertit un message Syslog en événement normalisé."""

    message = message.strip()

    if not message:
        raise ValueError("Message Syslog vide.")

    pri_match = PRI_PATTERN.match(message)
    priority = int(pri_match.group(1)) if pri_match else None

    if priority is not None and priority > 191:
        raise ValueError("Valeur PRI Syslog invalide.")

    severity = (
        SEVERITY_MAP[priority % 8]
        if priority is not None
        else "unknown"
    )

    hostname = None
    app_name = None
    procid = None
    msgid = None
    structured_data = None
    timestamp = datetime.now(timezone.utc)

    rfc5424 = RFC5424_PATTERN.match(message)

    if rfc5424:
        timestamp_text, hostname, app_name, procid, msgid, structured_data, content = (
            rfc5424.groups()
        )
        content = content or ""

        if timestamp_text != "-":
            try:
                timestamp = datetime.fromisoformat(
                    timestamp_text.replace("Z", "+00:00")
                )
                if timestamp.tzinfo is None:
                    timestamp = timestamp.replace(tzinfo=timezone.utc)
                timestamp = timestamp.astimezone(timezone.utc)
            except ValueError:
                pass

    else:
        rfc3164 = RFC3164_PATTERN.match(message)

        if rfc3164:
            timestamp_text, hostname, content = rfc3164.groups()

            try:
                parsed = datetime.strptime(
                    timestamp_text,
                    "%b %d %H:%M:%S",
                )
                timestamp = parsed.replace(
                    year=datetime.now(timezone.utc).year,
                    tzinfo=timezone.utc,
                )
            except ValueError:
                pass

        else:
            content = message

    normalized_fields: dict[str, Any] = {
        "priority": priority,
        "facility": priority // 8 if priority is not None else None,
    }
    if app_name and app_name != "-":
        normalized_fields["app_name"] = app_name
    if procid and procid != "-":
        normalized_fields["procid"] = procid
    if msgid and msgid != "-":
        normalized_fields["msgid"] = msgid
    if structured_data:
        normalized_fields["structured_data"] = structured_data

    event = NormalizedEvent(
        source_type="syslog",
        event_type="syslog_message",
        timestamp=timestamp,
        severity=severity,
        source_ip=source_ip,
        hostname=hostname if hostname != "-" else None,
        description=content,
        raw_event=message,
        normalized_fields=normalized_fields,
    )

    return event.to_dict()


class _UDPProtocol(asyncio.DatagramProtocol):
    def __init__(self, receiver):
        self.receiver = receiver

    def datagram_received(self, data, addr):
        self.receiver.accept(data, addr[0])


class SyslogReceiver:
    """Récepteur Syslog pour une source."""

    def __init__(
        self,
        source: dict,
        ingestion,
        batch_size: int = 100,
        flush_interval: float = 0.5,
        queue_limit: int = 10000,
    ):
        self.source = source
        self.ingestion = ingestion
        self.batch_size = batch_size
        self.flush_interval = flush_interval
        self.queue = asyncio.Queue(maxsize=queue_limit)

        self.transport = None
        self.server = None
        self.worker = None
        self.dropped = 0

    def accept(self, data: bytes, source_ip: str | None):
        """Ajoute un message reçu à la file d'attente."""

        try:
            message = data.decode("utf-8", errors="replace").strip()
            event = parse_syslog_message(message, source_ip)

            self.queue.put_nowait(event)

        except (ValueError, asyncio.QueueFull):
            self.dropped += 1

    async def _handle_tcp(self, reader, writer):
        """Lit les messages TCP séparés par des retours à la ligne."""

        peer = writer.get_extra_info("peername")
        source_ip = peer[0] if peer else None

        try:
            while True:
                line = await reader.readline()

                if not line:
                    break

                if len(line) > 65536:
                    break

                self.accept(line, source_ip)

        except (ConnectionError, asyncio.LimitOverrunError, ValueError):
            pass

        finally:
            writer.close()
            await writer.wait_closed()

    async def _flush_worker(self):
        """Envoie les événements vers IngestionService par lots."""

        while True:
            batch = []

            try:
                first = await asyncio.wait_for(
                    self.queue.get(),
                    timeout=self.flush_interval,
                )
                batch.append(first)

            except asyncio.TimeoutError:
                continue

            while len(batch) < self.batch_size:
                try:
                    batch.append(self.queue.get_nowait())
                except asyncio.QueueEmpty:
                    break

            connector_batch = ConnectorBatch(
                source_id=self.source["id"],
                source_type="syslog",
                records=batch,
                collected_at=datetime.now(timezone.utc).isoformat(),
                metadata={"transport": self.source["config"].get("protocol", "udp")},
            )

            try:
                self.ingestion.ingest_batch(connector_batch)

            except Exception:
                self.ingestion.storage.sources.set_health(
                    self.source["id"],
                    status="error",
                    error="Échec de l'ingestion Syslog.",
                )

            finally:
                for _ in batch:
                    self.queue.task_done()

    async def start(self):
        """Démarre le serveur UDP ou TCP."""

        config = self.source.get("config", {})
        protocol = str(config.get("protocol", "udp")).lower()
        host = config.get("host", "127.0.0.1")
        port = int(config.get("port", 5514))

        if protocol not in {"udp", "tcp"}:
            raise ValueError("Le protocole Syslog doit être udp ou tcp.")

        if not 1 <= port <= 65535:
            raise ValueError("Port Syslog invalide.")

        self.worker = asyncio.create_task(self._flush_worker())

        try:
            loop = asyncio.get_running_loop()

            if protocol == "udp":
                self.transport, _ = await loop.create_datagram_endpoint(
                    lambda: _UDPProtocol(self),
                    local_addr=(host, port),
                )

            else:
                self.server = await asyncio.start_server(
                    self._handle_tcp,
                    host,
                    port,
                    limit=65536,
                )

        except Exception:
            await self.stop()
            raise

    async def stop(self):
        """Arrête le serveur et vide les derniers événements."""

        if self.transport:
            self.transport.close()
            self.transport = None

        if self.server:
            self.server.close()
            await self.server.wait_closed()
            self.server = None

        if self.worker:
            try:
                await asyncio.wait_for(self.queue.join(), timeout=2)
            except asyncio.TimeoutError:
                pass

            self.worker.cancel()

            try:
                await self.worker
            except asyncio.CancelledError:
                pass

            self.worker = None


class SyslogReceiverManager:
    """Gère les récepteurs Syslog actifs."""

    def __init__(self, ingestion):
        self.ingestion = ingestion
        self.receivers: dict[str, SyslogReceiver] = {}

    async def start_source(self, source: dict):
        if source["type"] != "syslog" or not source["enabled"]:
            return

        source_id = source["id"]

        try:
            from threat_hunting.storage.repositories import normalize_syslog_config, syslog_endpoints_conflict

            endpoint = normalize_syslog_config(source.get("config") or {})
            for existing_id, existing in self.receivers.items():
                if existing_id == source_id:
                    continue
                existing_endpoint = normalize_syslog_config(existing.source.get("config") or {})
                if syslog_endpoints_conflict(endpoint, existing_endpoint):
                    existing_name = self.ingestion.storage.sources.get(existing_id)
                    existing_name = existing_name["name"] if existing_name else existing_id
                    raise OSError(
                        f"Endpoint Syslog {endpoint['protocol'].upper()} "
                        f"{endpoint['host']}:{endpoint['port']} déjà utilisé par la source '{existing_name}'."
                    )

        except Exception as exc:
            self.ingestion.storage.sources.set_health(
                source_id,
                status="error",
                error=str(exc),
            )
            raise

        await self.stop_source(source_id)

        receiver = SyslogReceiver(source, self.ingestion)

        try:
            await receiver.start()
        except Exception as exc:
            self.ingestion.storage.sources.set_health(
                source_id,
                status="error",
                error=str(exc),
            )
            raise

        self.receivers[source_id] = receiver
        self.ingestion.storage.sources.set_health(
            source_id,
            status="healthy",
            success=True,
        )

    async def stop_source(self, source_id: str):
        receiver = self.receivers.pop(source_id, None)

        if receiver:
            await receiver.stop()

    async def close_all(self):
        for source_id in list(self.receivers):
            await self.stop_source(source_id)
