"""API FastAPI : expose les modes A et B, l'historique, les statistiques et les réglages."""

import logging
import uuid
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

from fastapi import FastAPI, File, HTTPException, Query, Response, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from threat_hunting import config
from threat_hunting.core.alert_mode import JOB_ID_RE
from threat_hunting.core.zeek_runner import PcapError, ZeekError, find_zeek, run_zeek, validate_pcap
from threat_hunting.reporting.export import to_pdf_bytes
from threat_hunting.tools.wazuh import WazuhClient, WazuhError, client_from_config, parse_alert_documents

from .jobs import ALERT_JOB_STEPS, PCAP_STEPS, run_alert_job, run_pcap_job
from .store import InvestigationStore, SettingsStore, valid_id

from threat_hunting.storage import open_storage
from threat_hunting.connectors import IngestionService

from threat_hunting.storage import EventFilters

import json
import os

from fastapi import Request

from threat_hunting.connectors import ConnectorBatch
from threat_hunting.receivers import (
    SyslogReceiverManager,
    verify_webhook_signature,
)




logger = logging.getLogger(__name__)
MAX_ALERT_FILE_BYTES = 5 * 1024 * 1024


class AlertInvestigationRequest(BaseModel):
    alerts: list[dict[str, Any]] = Field(min_length=1, max_length=200)
    zeek_job_id: str | None = None
    source_type: str = Field(default="wazuh", pattern="^(wazuh|import)$")


class DetectionSettings(BaseModel):
    values: dict[str, Any]

class SourceCreate(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    type: str = Field(min_length=1, max_length=50)
    config: dict[str, Any] = Field(default_factory=dict)
    enabled: bool = True


class SourceUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=100)
    config: dict[str, Any] | None = None
    enabled: bool | None = None


def create_app(
    data_dir: str | Path | None = None,
    zeek_runner: Callable = run_zeek,
    wazuh_factory: Callable[[], WazuhClient | None] | None = None,
    executor: Any = None,
    max_pcap_mb: int | None = None,
) -> FastAPI:
    data = Path(data_dir or config.DATA_DIR)
    pcaps_dir, logs_root = data / "pcaps", data / "zeek_logs"
    pcaps_dir.mkdir(parents=True, exist_ok=True)
    logs_root.mkdir(parents=True, exist_ok=True)
    store, settings = InvestigationStore(data), SettingsStore(data)
    event_storage = open_storage(
    data / "event_storage",
    import_legacy=False,
    )
    ingestion = IngestionService(event_storage)
    receiver_manager = SyslogReceiverManager(ingestion)
    pool = executor or ThreadPoolExecutor(max_workers=config.MAX_WORKERS)
    get_wazuh = wazuh_factory or (lambda: client_from_config(config))
    pcap_limit_mb = max_pcap_mb if max_pcap_mb is not None else config.MAX_PCAP_MB

    @asynccontextmanager
    async def lifespan(_app):
        yield

        await receiver_manager.close_all()
        event_storage.db.close_all()

        if hasattr(pool, "shutdown"):
            pool.shutdown(wait=False, cancel_futures=True)

    app = FastAPI(title="Multi-Agent Threat Hunting API", version="0.3.0", lifespan=lifespan)
    # app.add_middleware(CORSMiddleware, allow_origins=config.CORS_ORIGINS,
    #                    allow_methods=["GET", "POST", "PUT", "DELETE"], allow_headers=["Content-Type"])

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    def get_or_404(inv_id: str, with_report: bool = False) -> dict:
        rec = store.get(inv_id, with_report)
        if rec is None:
            raise HTTPException(404, "Investigation introuvable.")
        return rec

    def wazuh_client() -> WazuhClient:
        client = get_wazuh()
        if client is None:
            raise HTTPException(409, {"kind": "not_configured", "message": "Wazuh n'est pas configuré (SIEM_URL, SIEM_USER, SIEM_PASSWORD dans .env)."})
        return client

    #  Santé et réglages 
    @app.get("/api/health")
    def health():
        return {"status": "ok", "version": app.version}

    @app.get("/api/settings")
    def get_settings():
        """Statut des intégrations. Les secrets ne sont JAMAIS renvoyés : seulement des booléens."""
        try:
            zeek = {"installed": True, "path": find_zeek(config.ZEEK_BIN)}
        except ZeekError:
            zeek = {"installed": False, "path": None}
        from threat_hunting.agents.mitre import _get_index
        wazuh_cfg = bool(config.SIEM_URL and config.SIEM_USER and config.SIEM_PASSWORD)
        host = urlparse(config.SIEM_URL).netloc.split("@")[-1] if config.SIEM_URL else None
        return {
            "zeek": zeek,
            "mitre": {"techniques_loaded": len(_get_index())},
            "cti": {"virustotal_configured": bool(config.VIRUSTOTAL_API_KEY), "max_lookups": config.CTI_MAX_LOOKUPS},
            "wazuh": {"configured": wazuh_cfg, "host": host, "index": config.SIEM_INDEX,
                      "tls_verification": bool(config.SIEM_CA_CERT or config.SIEM_VERIFY_TLS)},
            "limits": {"max_pcap_mb": pcap_limit_mb},
            "detection": {"overrides": settings.overrides(), "effective": settings.effective()},
        }

    @app.put("/api/settings/detection")
    def put_detection(body: DetectionSettings):
        try:
            return {"effective": settings.set_detection(body.values)}
        except ValueError as e:
            raise HTTPException(422, str(e)) from None

    @app.delete("/api/settings/detection")
    def reset_detection():
        return {"effective": settings.reset_detection()}

    #  Wazuh (Mode A) 
    @app.get("/api/wazuh/status")
    def wazuh_status():
        client = get_wazuh()
        if client is None:
            return {"configured": False, "reachable": None, "error": None}
        try:
            return {"configured": True, "reachable": True, "error": None, **client.ping()}
        except WazuhError as e:
            return {"configured": True, "reachable": False, "error": {"kind": e.kind, "message": str(e)}}

    @app.get("/api/wazuh/alerts")
    def wazuh_alerts(limit: int = Query(50, ge=1, le=200), min_level: int = Query(3, ge=0, le=15),
                     hours: int = Query(24, ge=1, le=720)):
        client = wazuh_client()
        try:
            return {"alerts": client.fetch_alerts(limit, min_level, hours)}
        except WazuhError as e:
            raise HTTPException(503, {"kind": e.kind, "message": str(e)}) from None

    @app.post("/api/alerts/import")
    async def import_alerts(alerts_file: UploadFile = File(...)):
        """Importe un fichier d'alertes Wazuh (tableau JSON ou alerts.json en NDJSON), sans Wazuh en ligne."""
        raw = await alerts_file.read(MAX_ALERT_FILE_BYTES + 1)
        if len(raw) > MAX_ALERT_FILE_BYTES:
            raise HTTPException(413, "Fichier d'alertes trop volumineux (> 5 Mo).")
        alerts, skipped = parse_alert_documents(raw.decode("utf-8", errors="replace"))
        if not alerts:
            raise HTTPException(400, "Aucune alerte Wazuh exploitable dans ce fichier.")
        return {"alerts": alerts, "skipped": skipped}

    #  Investigations 
    @app.post("/api/investigations/pcap", status_code=202)
    async def start_pcap(file: UploadFile = File(...)):
        inv_id = uuid.uuid4().hex[:12]
        dest = pcaps_dir / f"{inv_id}.pcap"
        limit, size = pcap_limit_mb * 1024 * 1024, 0
        try:
            with open(dest, "wb") as out:
                while chunk := await file.read(1 << 20):
                    size += len(chunk)
                    if size > limit:
                        raise HTTPException(413, f"Fichier trop volumineux (> {pcap_limit_mb} Mo).")
                    out.write(chunk)
            validate_pcap(dest, pcap_limit_mb)
        except PcapError as e:
            dest.unlink(missing_ok=True)
            raise HTTPException(400, str(e)) from None
        except HTTPException:
            dest.unlink(missing_ok=True)
            raise
        name = Path(file.filename or "upload.pcap").name[:100]
        store.create("proactive_hunting", {"type": "pcap", "file": name, "size_bytes": size}, PCAP_STEPS, inv_id)
        pool.submit(run_pcap_job, store, inv_id, dest, logs_root, settings.effective(), zeek_runner)
        return {"id": inv_id, "status": "queued"}

    @app.post("/api/investigations/alerts", status_code=202)
    def start_alerts(body: AlertInvestigationRequest):
        if any("rule" not in a for a in body.alerts):
            raise HTTPException(422, "Chaque alerte doit contenir un champ 'rule'.")
        if body.zeek_job_id and not (JOB_ID_RE.fullmatch(body.zeek_job_id) and (logs_root / body.zeek_job_id).is_dir()):
            raise HTTPException(422, "zeek_job_id invalide ou sans logs Zeek.")
        source = {"type": body.source_type, "alert_count": len(body.alerts), "zeek_job_id": body.zeek_job_id}
        rec = store.create("alert_triggered", source, ALERT_JOB_STEPS)
        pool.submit(run_alert_job, store, rec["id"], body.alerts, logs_root, body.zeek_job_id, body.source_type)
        return {"id": rec["id"], "status": "queued"}

    @app.get("/api/investigations")
    def list_investigations(mode: str | None = None, status: str | None = None, severity: str | None = None,
                            q: str | None = None, limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0)):
        items = store.list()
        if mode:
            items = [r for r in items if r["mode"] == mode]
        if status:
            items = [r for r in items if r["status"] == status]
        if severity:
            items = [r for r in items if r["highest_severity"] == severity]
        if q:
            needle = q.lower()
            items = [r for r in items if needle in " ".join([r["id"], str(r["source"].get("file", "")),
                                                              " ".join(r["behaviors"])]).lower()]
        return {"total": len(items), "items": items[offset:offset + limit]}

    @app.get("/api/investigations/{inv_id}")
    def get_investigation(inv_id: str):
        return get_or_404(inv_id, with_report=True)

    @app.get("/api/investigations/{inv_id}/report.pdf")
    def report_pdf(inv_id: str):
        rec = get_or_404(inv_id, with_report=True)
        if rec["status"] != "completed" or not rec.get("report"):
            raise HTTPException(409, "Le rapport n'est pas encore disponible.")
        return Response(to_pdf_bytes(rec["report"]), media_type="application/pdf",
                        headers={"Content-Disposition": f'attachment; filename="investigation-{inv_id}.pdf"'})

    @app.delete("/api/investigations/{inv_id}", status_code=204)
    def delete_investigation(inv_id: str):
        if not store.delete(inv_id):
            raise HTTPException(404, "Investigation introuvable.")
        (pcaps_dir / f"{inv_id}.pcap").unlink(missing_ok=True)
        import shutil
        shutil.rmtree(logs_root / inv_id, ignore_errors=True)
        return Response(status_code=204)

    #  Alertes et statistiques (pages Alerts et Dashboard) 
    @app.get("/api/alerts")
    def all_alerts(severity: str | None = None, behavior: str | None = None):
        out = []
        for rec in store.list():
            if rec["status"] != "completed":
                continue
            full = store.get(rec["id"], with_report=True)
            for a in (full.get("report") or {}).get("alerts", []):
                if (severity and a.get("severity") != severity) or (behavior and a.get("behavior") != behavior):
                    continue
                out.append({**a, "investigation_id": rec["id"], "investigation_mode": rec["mode"],
                            "investigated_at": rec["created_at"]})
        return {"total": len(out), "items": out}

    @app.get("/api/stats")
    def stats():
        recs = store.list()
        completed = [r for r in recs if r["status"] == "completed"]
        sev, beh = Counter(), Counter()
        for r in completed:
            full = store.get(r["id"], with_report=True)
            for a in (full.get("report") or {}).get("alerts", []):
                sev[a.get("severity", "low")] += 1
                beh[a.get("behavior") or a.get("rule", "unknown")] += 1
        today = datetime.now(timezone.utc).date()
        per_day = Counter(r["created_at"][:10] for r in recs)
        return {
            "total_investigations": len(recs),
            "by_status": dict(Counter(r["status"] for r in recs)),
            "by_mode": dict(Counter(r["mode"] for r in recs)),
            "total_alerts": sum(sev.values()),
            "severity_distribution": dict(sev),
            "behavior_distribution": dict(beh),
            "investigations_per_day": [{"date": str(d), "count": per_day.get(str(d), 0)}
                                       for d in (today - timedelta(days=i) for i in range(6, -1, -1))],
            "recent": recs[:5],
        }
        # Sources et événements normalisés

    @app.post("/api/sources", status_code=201)
    async def create_source(body: SourceCreate):
        try:
            source = ingestion.register_source(
                name=body.name,
                source_type=body.type,
                config=body.config,
                enabled=body.enabled,
            )

            if source["type"] == "syslog" and source["enabled"]:
                await receiver_manager.start_source(source)

            return source

        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None
        except OSError as exc:
            raise HTTPException(409, f"Impossible de démarrer Syslog : {exc}") from None

    @app.get("/api/sources")
    def list_sources(enabled_only: bool = False):
        sources = event_storage.sources.list(enabled_only=enabled_only)
        return {"total": len(sources), "items": sources}

    @app.get("/api/sources/{source_id}")
    def get_source(source_id: str):
        source = event_storage.sources.get(source_id)
        if source is None:
            raise HTTPException(404, "Source introuvable.")
        return source

    @app.put("/api/sources/{source_id}")
    async def update_source(source_id: str, body: SourceUpdate):
        current = event_storage.sources.get(source_id)

        if current is None:
            raise HTTPException(404, "Source introuvable.")

        updates = body.model_dump(exclude_unset=True)

        try:
            await receiver_manager.stop_source(source_id)

            source = event_storage.sources.update(source_id, **updates)

            if source["type"] == "syslog" and source["enabled"]:
                await receiver_manager.start_source(source)

            return source

        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None
        except OSError as exc:
            raise HTTPException(409, f"Impossible de redémarrer Syslog : {exc}") from None

    @app.delete("/api/sources/{source_id}", status_code=204)
    async def delete_source(source_id: str):
        await receiver_manager.stop_source(source_id)

        if not event_storage.sources.delete(source_id):
            raise HTTPException(404, "Source introuvable.")

        return Response(status_code=204)

    @app.get("/api/events")
    def list_events(
        source_id: str | None = None,
        source_type: str | None = None,
        event_type: str | None = None,
        severity: str | None = None,
        ip: str | None = None,
        hostname: str | None = None,
        username: str | None = None,
        text: str | None = None,
        start: datetime | None = None,
        end: datetime | None = None,
        limit: int = Query(100, ge=1, le=1000),
        offset: int = Query(0, ge=0),
    ):
        filters = EventFilters(
            source_id=source_id,
            source_type=source_type,
            event_type=event_type,
            severity=severity,
            ip=ip,
            hostname=hostname,
            username=username,
            text=text,
            start=start,
            end=end,
        )

        items, total = event_storage.events.query(
            filters=filters,
            limit=limit,
            offset=offset,
        )

        return {
            "total": total,
            "limit": limit,
            "offset": offset,
            "items": items,
        }

    @app.get("/api/events/{event_id}")
    def get_event(event_id: str):
        event = event_storage.events.get(event_id)

        if event is None:
            raise HTTPException(404, "Événement introuvable.")

        return event
    @app.post("/api/ingestion/webhooks/{source_id}", status_code=202)
    async def receive_webhook(source_id: str, request: Request):
        source = event_storage.sources.get(source_id)

        if source is None:
            raise HTTPException(404, "Source introuvable.")

        if not source["enabled"]:
            raise HTTPException(409, "Source désactivée.")

        if source["type"] != "webhook":
            raise HTTPException(400, "Cette source n'est pas un Webhook.")

        config = source["config"]
        secret_env = config.get("webhook_secret_env")

        if not secret_env:
            raise HTTPException(409, "Variable webhook_secret_env absente.")

        secret = os.getenv(secret_env)

        if not secret:
            raise HTTPException(409, "Secret Webhook non configuré.")

        body = bytearray()

        async for chunk in request.stream():
            body.extend(chunk)

            if len(body) > 1024 * 1024:
                raise HTTPException(413, "Payload supérieur à 1 Mo.")

        raw_body = bytes(body)

        signature = request.headers.get("X-ThreatHunt-Signature")

        if not verify_webhook_signature(raw_body, signature, secret):
            raise HTTPException(401, "Signature Webhook invalide.")

        try:
            payload = json.loads(raw_body)
        except (ValueError, UnicodeDecodeError):
            raise HTTPException(400, "JSON invalide.") from None

        records = payload if isinstance(payload, list) else [payload]

        if not records or len(records) > 500:
            raise HTTPException(400, "Nombre d'événements invalide.")

        normalized_records = []

        for record in records:
            if not isinstance(record, dict):
                raise HTTPException(400, "Chaque événement doit être un objet JSON.")

            normalized_records.append({
                **record,
                "source_type": "webhook",
                "event_type": record.get(
                    "event_type",
                    config.get("event_type", "webhook_event"),
                ),
                "raw_event": record,
            })

        batch = ConnectorBatch(
            source_id=source_id,
            source_type="webhook",
            records=normalized_records,
            collected_at=datetime.now(timezone.utc).isoformat(),
            metadata={"transport": "http"},
        )

        try:
            result = ingestion.ingest_batch(batch)
        except Exception as exc:
            logger.exception("Webhook ingestion failed for source %s", source_id)
            raise HTTPException(422, "Échec de l'ingestion Webhook.") from exc

        return {
            "source_id": result.source_id,
            "fetched": result.fetched,
            "inserted": result.inserted,
            "duplicates": result.duplicates,
        }

    return app