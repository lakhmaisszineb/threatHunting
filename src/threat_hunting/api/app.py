"""API FastAPI : expose les modes A, B, C, les connecteurs/récepteurs, les événements, la CTI et les réglages."""

import hmac
import json
import logging
import os
import shutil
import uuid
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

import orjson
from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, Request, Response, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from threat_hunting import config
from threat_hunting.connectors.secrets import source_secret
from threat_hunting.connectors import (
    ConnectorBatch,
    ConnectorError,
    FileImportConnector,
    IngestionError,
    IngestionService,
    SplunkConnector,
    WazuhAlertsConnector,
)
from threat_hunting.core.alert_mode import JOB_ID_RE
from threat_hunting.core.monitoring import ContinuousMonitor
from threat_hunting.core.zeek_runner import PcapError, ZeekError, find_zeek, run_zeek, validate_pcap
from threat_hunting.receivers import (
    SyslogReceiverManager,
    verify_webhook_signature,
    verify_webhook_token,
)
from threat_hunting.reporting.export import to_pdf_bytes
from threat_hunting.storage import AlertFilters, EventFilters, open_storage
from threat_hunting.tools.local_ioc import LocalIOCFeedStore
from threat_hunting.tools.wazuh import WazuhClient, WazuhError, client_from_config, parse_alert_documents

from .jobs import (
    ALERT_JOB_STEPS,
    PCAP_STEPS,
    STORED_HUNT_JOB_STEPS,
    run_alert_job,
    run_pcap_job,
    run_stored_hunt_job,
)
from .store import InvestigationStore, SettingsStore

logger = logging.getLogger(__name__)
MAX_ALERT_FILE_BYTES = 5 * 1024 * 1024
MAX_INGEST_FILE_BYTES = 50 * 1024 * 1024


class AlertInvestigationRequest(BaseModel):
    alerts: list[dict[str, Any]] = Field(min_length=1, max_length=200)
    zeek_job_id: str | None = None
    source_type: str = Field(default="wazuh", pattern="^(wazuh|import|monitoring)$")


class StoredHuntRequest(BaseModel):
    source_id: str | None = None
    source_type: str | None = None
    ip: str | None = None
    behavior: str | None = None
    start: datetime | None = None
    end: datetime | None = None
    limit: int = Field(default=1000, ge=1, le=5000)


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


class SourceCollectRequest(BaseModel):
    limit: int = Field(default=200, ge=1, le=5000)
    min_level: int = Field(default=3, ge=0, le=15)
    hours: int = Field(default=24, ge=1, le=720)
    query: str | None = None
    earliest_time: str | None = None
    latest_time: str = "now"


class AlertStatusUpdate(BaseModel):
    status: str | None = Field(default=None, pattern="^(open|acknowledged|resolved|false_positive)$")
    is_read: bool | None = None


class LocalIOCEntryCreate(BaseModel):
    type: str = Field(pattern="^(ip|domain|url|hash)$")
    value: str = Field(min_length=1, max_length=500)
    verdict: str = Field(default="malicious", pattern="^(malicious|suspicious|benign)$")
    description: str = Field(default="", max_length=500)


class CleanupRequest(BaseModel):
    retention_days: int = Field(default=30, ge=1, le=3650)


def create_app(
    data_dir: str | Path | None = None,
    zeek_runner: Callable = run_zeek,
    wazuh_factory: Callable[[], WazuhClient | None] | None = None,
    executor: Any = None,
    max_pcap_mb: int | None = None,
) -> FastAPI:
    data = Path(data_dir or config.DATA_DIR)
    pcaps_dir, logs_root, uploads_dir = data / "pcaps", data / "zeek_logs", data / "uploads"
    pcaps_dir.mkdir(parents=True, exist_ok=True)
    logs_root.mkdir(parents=True, exist_ok=True)
    uploads_dir.mkdir(parents=True, exist_ok=True)

    store, settings = InvestigationStore(data), SettingsStore(data)
    event_storage = open_storage(
        data / "event_storage",
        import_legacy=False,
    )
    ingestion = IngestionService(event_storage)
    receiver_manager = SyslogReceiverManager(ingestion)
    local_iocs = LocalIOCFeedStore(data / "ioc_feeds")
    pool = executor or ThreadPoolExecutor(max_workers=config.MAX_WORKERS)
    get_wazuh = wazuh_factory or (lambda: client_from_config(config))
    pcap_limit_mb = max_pcap_mb if max_pcap_mb is not None else config.MAX_PCAP_MB

    monitor = ContinuousMonitor(
        storage=event_storage,
        investigation_store=store,
        detection_config_provider=settings.effective,
        interval_seconds=config.MONITORING_INTERVAL_SECONDS,
    )

    def require_api_key(request: Request) -> None:
        if not config.API_KEY:
            return
        auth = request.headers.get("Authorization") or ""
        header_key = request.headers.get("X-API-Key") or ""
        token = auth[7:].strip() if auth.lower().startswith("bearer ") else header_key.strip()
        if not token or not hmac.compare_digest(config.API_KEY, token):
            raise HTTPException(401, "Clé API invalide ou manquante.")

    @asynccontextmanager
    async def lifespan(_app):
        if not config.API_KEY:
            logger.warning("THREATHUNT_API_KEY absente : API sans authentification, à réserver à 127.0.0.1.")
        event_storage.runs.fail_stale()
        for src in event_storage.sources.list(enabled_only=True):
            if src["type"] == "syslog":
                try:
                    await receiver_manager.start_source(src)
                except OSError as exc:
                    logger.warning("Impossible de démarrer Syslog %s : %s", src["name"], exc)
        if config.MONITORING_ENABLED:
            monitor.start()

        yield

        monitor.stop()
        await receiver_manager.close_all()
        event_storage.db.close_all()
        store.storage.db.close_all()

        if hasattr(pool, "shutdown"):
            pool.shutdown(wait=False, cancel_futures=True)

    app = FastAPI(title="Multi-Agent Threat Hunting API", version="0.4.0", lifespan=lifespan)

    app.add_middleware(
        CORSMiddleware,
        allow_origins=config.CORS_ORIGINS,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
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

    def _ensure_file_source(source_id: str | None) -> str:
        if source_id:
            src = event_storage.sources.get(source_id)
            if src is None:
                raise HTTPException(404, "Source introuvable.")
            if not src["enabled"]:
                raise HTTPException(409, "Source désactivée.")
            return source_id
        default_name = "Local File Imports"
        for src in event_storage.sources.list():
            if src["name"] == default_name:
                return src["id"]
        created = ingestion.register_source(name=default_name, source_type="file_import", config={}, enabled=True)
        return created["id"]

    #  Santé et réglages
    @app.get("/api/health")
    def health():
        return {"status": "ok", "version": app.version}

    @app.get("/api/settings", dependencies=[Depends(require_api_key)])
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
            "cti": {
                "virustotal_configured": bool(config.VIRUSTOTAL_API_KEY),
                "threatfox_enabled": bool(config.CTI_ENABLE_THREATFOX or config.THREATFOX_API_KEY),
                "local_iocs_count": len(local_iocs.list_entries()),
                "max_lookups": config.CTI_MAX_LOOKUPS,
            },
            "llm": {
                "enabled": bool(config.LLM_API_KEY and config.LLM_ENABLED),
                "model": config.LLM_MODEL if config.LLM_ENABLED else None,
            },
            "wazuh": {"configured": wazuh_cfg, "host": host, "index": config.SIEM_INDEX,
                      "tls_verification": bool(config.SIEM_CA_CERT or config.SIEM_VERIFY_TLS)},
            "monitoring": monitor.status(),
            "limits": {"max_pcap_mb": pcap_limit_mb, "retention_days": config.RETENTION_DAYS},
            "detection": {"overrides": settings.overrides(), "effective": settings.effective()},
        }

    @app.put("/api/settings/detection", dependencies=[Depends(require_api_key)])
    def put_detection(body: DetectionSettings):
        try:
            return {"effective": settings.set_detection(body.values)}
        except ValueError as e:
            raise HTTPException(422, str(e)) from None

    @app.delete("/api/settings/detection", dependencies=[Depends(require_api_key)])
    def reset_detection():
        return {"effective": settings.reset_detection()}

    #  Wazuh (Mode A)
    @app.get("/api/wazuh/status", dependencies=[Depends(require_api_key)])
    def wazuh_status():
        client = get_wazuh()
        if client is None:
            return {"configured": False, "reachable": None, "error": None}
        try:
            return {"configured": True, "reachable": True, "error": None, **client.ping()}
        except WazuhError as e:
            return {"configured": True, "reachable": False, "error": {"kind": e.kind, "message": str(e)}}

    @app.get("/api/wazuh/alerts", dependencies=[Depends(require_api_key)])
    def wazuh_alerts(limit: int = Query(50, ge=1, le=500), min_level: int = Query(3, ge=0, le=15),
                     hours: int = Query(24, ge=1, le=720)):
        client = wazuh_client()
        try:
            return {"alerts": client.fetch_alerts(limit, min_level, hours)}
        except WazuhError as e:
            raise HTTPException(503, {"kind": e.kind, "message": str(e)}) from None

    @app.post("/api/alerts/import", dependencies=[Depends(require_api_key)])
    async def import_alerts(alerts_file: UploadFile = File(...)):
        """Importe un fichier d'alertes Wazuh (tableau JSON ou alerts.json en NDJSON), sans Wazuh en ligne."""
        raw = await alerts_file.read(MAX_ALERT_FILE_BYTES + 1)
        if len(raw) > MAX_ALERT_FILE_BYTES:
            raise HTTPException(413, "Fichier d'alertes trop volumineux (> 5 Mo).")
        alerts, skipped = parse_alert_documents(raw.decode("utf-8", errors="replace"))
        if not alerts:
            raise HTTPException(400, "Aucune alerte Wazuh exploitable dans ce fichier.")
        return {"alerts": alerts, "skipped": skipped}

    #  Investigations (Modes A, B, C)
    @app.post("/api/investigations/pcap", status_code=202, dependencies=[Depends(require_api_key)])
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

    @app.post("/api/investigations/alerts", status_code=202, dependencies=[Depends(require_api_key)])
    def start_alerts(body: AlertInvestigationRequest):
        if any("rule" not in a for a in body.alerts):
            raise HTTPException(422, "Chaque alerte doit contenir un champ 'rule'.")
        if body.zeek_job_id and not (JOB_ID_RE.fullmatch(body.zeek_job_id) and (logs_root / body.zeek_job_id).is_dir()):
            raise HTTPException(422, "zeek_job_id invalide ou sans logs Zeek.")
        source = {"type": body.source_type, "alert_count": len(body.alerts), "zeek_job_id": body.zeek_job_id}
        rec = store.create("alert_triggered", source, ALERT_JOB_STEPS)
        pool.submit(run_alert_job, store, rec["id"], body.alerts, logs_root, body.zeek_job_id, body.source_type)
        return {"id": rec["id"], "status": "queued"}

    @app.post("/api/investigations/hunt", status_code=202, dependencies=[Depends(require_api_key)])
    def start_stored_hunt(body: StoredHuntRequest):
        """Mode B (On-Demand) : chasse proactive sur la télémétrie stockée dans SQLite."""
        filters = EventFilters(
            start=body.start,
            end=body.end,
            source_id=body.source_id,
            source_type=body.source_type,
            ip=body.ip,
        )
        source_meta = {
            "type": "stored_telemetry",
            "source_id": body.source_id,
            "source_type": body.source_type,
            "ip": body.ip,
            "behavior": body.behavior,
        }
        rec = store.create("proactive_hunting", source_meta, STORED_HUNT_JOB_STEPS)
        pool.submit(
            run_stored_hunt_job,
            store,
            rec["id"],
            event_storage,
            filters,
            settings.effective(),
            body.limit,
            body.behavior,
        )
        return {"id": rec["id"], "status": "queued"}

    @app.get("/api/investigations", dependencies=[Depends(require_api_key)])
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
                                                              str(r["source"].get("entity", "")),
                                                              " ".join(r["behaviors"])]).lower()]
        return {"total": len(items), "items": items[offset:offset + limit]}

    @app.get("/api/investigations/{inv_id}", dependencies=[Depends(require_api_key)])
    def get_investigation(inv_id: str):
        rec = get_or_404(inv_id, with_report=True)
        rec["evidence"] = store.storage.investigations.list_evidence(inv_id)
        return rec

    @app.get("/api/investigations/{inv_id}/report.pdf", dependencies=[Depends(require_api_key)])
    def report_pdf(inv_id: str):
        rec = get_or_404(inv_id, with_report=True)
        if rec["status"] != "completed" or not rec.get("report"):
            raise HTTPException(409, "Le rapport n'est pas encore disponible.")
        return Response(to_pdf_bytes(rec["report"]), media_type="application/pdf",
                        headers={"Content-Disposition": f'attachment; filename="investigation-{inv_id}.pdf"'})

    @app.get("/api/investigations/{inv_id}/report.json", dependencies=[Depends(require_api_key)])
    def report_json(inv_id: str):
        rec = get_or_404(inv_id, with_report=True)
        if rec["status"] != "completed" or not rec.get("report"):
            raise HTTPException(409, "Le rapport n'est pas encore disponible.")
        return Response(
            orjson.dumps(rec["report"], option=orjson.OPT_INDENT_2),
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="investigation-{inv_id}.json"'},
        )

    @app.delete("/api/investigations/{inv_id}", status_code=204, dependencies=[Depends(require_api_key)])
    def delete_investigation(inv_id: str):
        if not store.delete(inv_id):
            raise HTTPException(404, "Investigation introuvable.")
        (pcaps_dir / f"{inv_id}.pcap").unlink(missing_ok=True)
        shutil.rmtree(logs_root / inv_id, ignore_errors=True)
        return Response(status_code=204)

    #  Alertes et statistiques
    @app.get("/api/alerts", dependencies=[Depends(require_api_key)])
    def all_alerts(
        severity: str | None = None,
        behavior: str | None = None,
        status: str | None = None,
        investigation_id: str | None = None,
        unread: bool | None = None,
        is_read: bool | None = None,
        limit: int = Query(100, ge=1, le=500),
        offset: int = Query(0, ge=0),
    ):
        read_filter = is_read
        if unread is True:
            read_filter = False
        elif unread is False:
            read_filter = True
        rows, total = store.storage.alerts.list(
            AlertFilters(
                severity=severity,
                status=status,
                behavior=behavior,
                investigation_id=investigation_id,
                is_read=read_filter,
            ),
            limit=limit,
            offset=offset,
        )
        inv_map = {r["id"]: r for r in store.list()}
        items = []
        for row in rows:
            inv = inv_map.get(row["investigation_id"], {})
            items.append({
                **row["alert"],
                "id": row["id"],
                "status": row["status"],
                "recommended_steps": row["recommended_steps"],
                "investigation_id": row["investigation_id"],
                "investigation_mode": inv.get("mode"),
                "investigated_at": row["created_at"],
                "updated_at": row["updated_at"],
                "is_read": row["is_read"],
                "read_at": row.get("read_at"),
                "unread": not row["is_read"],
            })
        return {"total": total, "items": items}

    @app.get("/api/alerts/unread-count", dependencies=[Depends(require_api_key)])
    def unread_alert_count():
        count = store.storage.alerts.count_unread()
        return {"unread": count, "count": count}

    @app.post("/api/alerts/mark-all-read", dependencies=[Depends(require_api_key)])
    def mark_all_alerts_read():
        marked = store.storage.alerts.mark_all_read()
        return {"marked": marked, "unread": store.storage.alerts.count_unread()}

    @app.patch("/api/alerts/{alert_id}/read", dependencies=[Depends(require_api_key)])
    def mark_alert_read(alert_id: str):
        updated = store.storage.alerts.mark_read(alert_id)
        if updated is None:
            raise HTTPException(404, "Alerte introuvable.")
        updated["unread"] = False
        return updated

    @app.patch("/api/alerts/{alert_id}", dependencies=[Depends(require_api_key)])
    def update_alert_status(alert_id: str, body: AlertStatusUpdate):
        updated = None
        if body.status is not None:
            updated = store.storage.alerts.set_status(alert_id, body.status)
        if body.is_read is not None:
            updated = store.storage.alerts.mark_read(alert_id, body.is_read)
        if updated is None:
            existing = store.storage.alerts.get(alert_id)
            if existing is None:
                raise HTTPException(404, "Alerte introuvable.")
            updated = existing
        updated["unread"] = not bool(updated.get("is_read", False))
        return updated

    @app.get("/api/stats", dependencies=[Depends(require_api_key)])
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

        sources = event_storage.sources.list()
        healthy_sources = sum(1 for s in sources if s.get("status") == "healthy" and s.get("enabled"))
        total_events = event_storage.events.count()
        _, open_alerts = store.storage.alerts.list(AlertFilters(status="open"), limit=1, offset=0)

        return {
            "total_investigations": len(recs),
            "by_status": dict(Counter(r["status"] for r in recs)),
            "by_mode": dict(Counter(r["mode"] for r in recs)),
            "total_alerts": sum(sev.values()),
            "open_alerts": open_alerts,
            "total_events": total_events,
            "total_sources": len(sources),
            "healthy_sources": healthy_sources,
            "monitoring_running": monitor.status()["running"],
            "severity_distribution": dict(sev),
            "behavior_distribution": dict(beh),
            "investigations_per_day": [{"date": str(d), "count": per_day.get(str(d), 0)}
                                       for d in (today - timedelta(days=i) for i in range(6, -1, -1))],
            "recent": recs[:5],
        }

    #  Sources et connecteurs
    @app.post("/api/sources", status_code=201, dependencies=[Depends(require_api_key)])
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
            if "source" in locals():
                await receiver_manager.stop_source(source["id"])
                event_storage.sources.delete(source["id"])
            raise HTTPException(409, f"Impossible de démarrer Syslog : {exc}") from None

    @app.get("/api/sources", dependencies=[Depends(require_api_key)])
    def list_sources(enabled_only: bool = False):
        sources = event_storage.sources.list(enabled_only=enabled_only)
        return {"total": len(sources), "items": sources}

    @app.get("/api/sources/{source_id}", dependencies=[Depends(require_api_key)])
    def get_source(source_id: str):
        source = event_storage.sources.get(source_id)
        if source is None:
            raise HTTPException(404, "Source introuvable.")
        return source

    @app.put("/api/sources/{source_id}", dependencies=[Depends(require_api_key)])
    async def update_source(source_id: str, body: SourceUpdate):
        current = event_storage.sources.get(source_id)

        if current is None:
            raise HTTPException(404, "Source introuvable.")

        updates = body.model_dump(exclude_unset=True)

        try:
            source = event_storage.sources.update(source_id, **updates)

            if source is None:
                raise HTTPException(404, "Source introuvable.")

            await receiver_manager.stop_source(source_id)

            if source["type"] == "syslog" and source["enabled"]:
                await receiver_manager.start_source(source)

            return source

        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None
        except OSError as exc:
            await receiver_manager.stop_source(source_id)
            event_storage.sources.update(
                source_id,
                name=current["name"],
                config=current["config"],
                enabled=current["enabled"],
            )
            if current["type"] == "syslog" and current["enabled"]:
                await receiver_manager.start_source(current)
            raise HTTPException(409, f"Impossible de redémarrer Syslog : {exc}") from None

    @app.delete("/api/sources/{source_id}", status_code=204, dependencies=[Depends(require_api_key)])
    async def delete_source(source_id: str):
        await receiver_manager.stop_source(source_id)

        if not event_storage.sources.delete(source_id):
            raise HTTPException(404, "Source introuvable.")

        return Response(status_code=204)

    @app.post("/api/sources/{source_id}/test", dependencies=[Depends(require_api_key)])
    def test_source(source_id: str):
        source = event_storage.sources.get(source_id)
        if source is None:
            raise HTTPException(404, "Source introuvable.")

        stype = source["type"]
        cfg = source.get("config") or {}
        try:
            if stype == "wazuh":
                conn = (
                    WazuhAlertsConnector(get_wazuh(), source_id=source_id)
                    if wazuh_factory is not None and get_wazuh() is not None
                    else WazuhAlertsConnector.from_source(source)
                )
                result = conn.test_connection()
            elif stype == "splunk":
                conn = SplunkConnector.from_source(source)
                result = conn.test_connection()
            elif stype == "syslog":
                active = source_id in receiver_manager.receivers
                result = {"connected": active, "source": "syslog", "protocol": cfg.get("protocol", "udp")}
                if not active and source["enabled"]:
                    raise ConnectorError("syslog", "Récepteur Syslog non démarré.")
            elif stype == "webhook":
                secret_env = cfg.get("webhook_secret_env")
                configured = bool(source_secret(secret_env))
                if not configured:
                    raise ConnectorError("webhook", "Variable d'environnement webhook_secret_env non définie.")
                result = {"connected": True, "source": "webhook"}
            elif stype in ("file", "file_import"):
                path = cfg.get("path")
                if path:
                    result = FileImportConnector(path, source_id=source_id).test_connection()
                else:
                    result = {"connected": True, "source": stype}
            else:
                result = {"connected": True, "source": stype}

            event_storage.sources.set_health(source_id, status="healthy", success=True)
            return result
        except (ConnectorError, ValueError) as exc:
            event_storage.sources.set_health(source_id, status="error", error=str(exc))
            raise HTTPException(503, str(exc)) from None

    @app.post("/api/sources/{source_id}/collect", dependencies=[Depends(require_api_key)])
    def collect_source(source_id: str, body: SourceCollectRequest | None = None):
        source = event_storage.sources.get(source_id)
        if source is None:
            raise HTTPException(404, "Source introuvable.")
        if not source["enabled"]:
            raise HTTPException(409, "Source désactivée.")

        req = body or SourceCollectRequest()
        stype = source["type"]
        cfg = source.get("config") or {}
        checkpoint = event_storage.sources.get_checkpoint(source_id)

        try:
            if stype == "wazuh":
                conn = (
                    WazuhAlertsConnector(get_wazuh(), source_id=source_id)
                    if wazuh_factory is not None and get_wazuh() is not None
                    else WazuhAlertsConnector.from_source(source)
                )
                batch = conn.collect(
                    limit=req.limit,
                    min_level=req.min_level,
                    hours=req.hours,
                    after_timestamp=checkpoint.get("last_timestamp"),
                )
            elif stype == "splunk":
                conn = SplunkConnector.from_source(source)
                batch = conn.collect(
                    query=req.query or str(cfg.get("query") or "search index=*"),
                    earliest_time=req.earliest_time or str(checkpoint.get("last_timestamp") or cfg.get("earliest_time") or "-24h"),
                    latest_time=req.latest_time,
                    limit=req.limit,
                )
            else:
                raise HTTPException(400, f"La collecte active n'est pas supportée pour le type '{stype}'.")

            next_cp = (
                {"last_timestamp": batch.metadata["latest_timestamp"]}
                if batch.metadata.get("latest_timestamp")
                else checkpoint
            )
            res = ingestion.ingest_batch(batch, checkpoint_after=next_cp)
            return {
                "source_id": res.source_id,
                "fetched": res.fetched,
                "inserted": res.inserted,
                "duplicates": res.duplicates,
                "errors": res.errors,
                "run_id": res.run_id,
            }
        except HTTPException:
            raise
        except (ConnectorError, IngestionError, ValueError) as exc:
            event_storage.sources.set_health(source_id, status="error", error=str(exc))
            raise HTTPException(503, str(exc)) from None

    @app.get("/api/sources/{source_id}/runs", dependencies=[Depends(require_api_key)])
    def list_source_runs(source_id: str, limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0)):
        if event_storage.sources.get(source_id) is None:
            raise HTTPException(404, "Source introuvable.")
        items, total = event_storage.runs.list(source_id=source_id, limit=limit, offset=offset)
        return {"total": total, "items": items}

    #  Ingestion de fichiers et Webhooks
    @app.post("/api/ingestion/files", status_code=202, dependencies=[Depends(require_api_key)])
    async def ingest_file_upload(
        file: UploadFile = File(...),
        source_id: str | None = Form(default=None),
        field_mapping: str | None = Form(default=None),
    ):
        resolved_source = _ensure_file_source(source_id)
        safe_name = Path(file.filename or "upload.log").name[:120]
        if safe_name in {"", ".", ".."}:
            safe_name = "upload.log"
        # Un dossier par envoi : le parseur Zeek reconnaît les logs à leur nom exact.
        dest = uploads_dir / uuid.uuid4().hex[:8] / safe_name
        dest.parent.mkdir(parents=True)

        size = 0
        try:
            with dest.open("wb") as out:
                while chunk := await file.read(1 << 20):
                    size += len(chunk)
                    if size > MAX_INGEST_FILE_BYTES:
                        raise HTTPException(413, "Fichier trop volumineux (> 50 Mo).")
                    out.write(chunk)

            if size == 0:
                raise HTTPException(400, "Le fichier est vide.")

            mapping_dict = None
            if field_mapping:
                try:
                    parsed = json.loads(field_mapping)
                    if not isinstance(parsed, dict):
                        raise ValueError("field_mapping doit être un objet JSON.")
                    mapping_dict = {str(k): str(v) for k, v in parsed.items()}
                except ValueError as exc:
                    raise HTTPException(422, f"field_mapping invalide : {exc}") from None

            suffix = dest.suffix.lower()
            if suffix in {".pcap", ".pcapng"}:
                # Zeek peut durer plusieurs minutes : hors de la boucle asynchrone.
                res = await run_in_threadpool(
                    ingestion.import_pcap,
                    dest,
                    source_id=resolved_source,
                    logs_root=logs_root,
                    zeek_runner=zeek_runner,
                    max_pcap_mb=pcap_limit_mb,
                )
            else:
                connector = FileImportConnector(
                    dest,
                    source_id=resolved_source,
                    field_mapping=mapping_dict,
                )
                res = await run_in_threadpool(ingestion.import_file, connector)

            return {
                "source_id": res.source_id,
                "import_id": res.import_id,
                "detected_format": res.detected_format,
                "fetched": res.fetched,
                "inserted": res.inserted,
                "duplicates": res.duplicates,
                "errors": res.errors,
                "run_id": res.run_id,
            }
        except HTTPException:
            dest.unlink(missing_ok=True)
            raise
        except (PcapError, ZeekError, ConnectorError, IngestionError) as exc:
            dest.unlink(missing_ok=True)
            raise HTTPException(400, str(exc)) from None

    @app.get("/api/imports", dependencies=[Depends(require_api_key)])
    def list_imports(limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0)):
        items, total = event_storage.files.list_imports(limit=limit, offset=offset)
        return {"total": total, "items": items}

    @app.get("/api/events", dependencies=[Depends(require_api_key)])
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

    @app.get("/api/events/{event_id}", dependencies=[Depends(require_api_key)])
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

        src_cfg = source["config"]
        secret_env = src_cfg.get("webhook_secret_env")

        if not secret_env:
            raise HTTPException(409, "Variable webhook_secret_env absente.")

        secret = source_secret(secret_env)

        if not secret:
            raise HTTPException(409, "Secret Webhook non configuré.")

        token_env = src_cfg.get("webhook_token_env")
        expected_token = source_secret(token_env) if token_env else None
        if token_env and not expected_token:
            raise HTTPException(409, "Jeton Webhook configuré mais introuvable.")
        if expected_token and not verify_webhook_token(
            request.headers.get("Authorization"),
            request.headers.get("X-API-Key"),
            expected_token,
        ):
            raise HTTPException(401, "Jeton Webhook invalide.")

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
                    src_cfg.get("event_type", "webhook_event"),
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
            "errors": result.errors,
        }

    #  MITRE ATT&CK
    @app.get("/api/mitre/techniques", dependencies=[Depends(require_api_key)])
    def list_mitre_techniques(
        q: str | None = None,
        tactic: str | None = None,
        limit: int = Query(50, ge=1, le=500),
        offset: int = Query(0, ge=0),
    ):
        from threat_hunting.agents.mitre import _get_index

        index = _get_index()
        items = []
        needle = q.lower().strip() if q else None
        for tid, entry in sorted(index.items()):
            if tactic and tactic not in entry.get("tactics", []):
                continue
            if needle:
                hay = f"{tid} {entry.get('name', '')} {entry.get('description', '')}".lower()
                if needle not in hay:
                    continue
            items.append({"technique_id": tid, **entry})
        return {"total": len(items), "items": items[offset:offset + limit]}

    @app.get("/api/mitre/techniques/{technique_id}", dependencies=[Depends(require_api_key)])
    def get_mitre_technique(technique_id: str):
        from threat_hunting.agents.mitre import _get_index

        entry = _get_index().get(technique_id.upper())
        if entry is None:
            raise HTTPException(404, "Technique MITRE introuvable.")
        return {"technique_id": technique_id.upper(), **entry}

    @app.post("/api/mitre/refresh", dependencies=[Depends(require_api_key)])
    def refresh_mitre():
        from threat_hunting.agents.mitre import refresh_mitre_index
        from threat_hunting.core.mitre_data import refresh_stix

        try:
            index = refresh_stix(config.MITRE_STIX_PATH)
        except Exception as exc:
            logger.warning("MITRE refresh failed", exc_info=True)
            raise HTTPException(502, f"Actualisation MITRE impossible ({type(exc).__name__}) ; données précédentes conservées.") from None
        refresh_mitre_index()
        return {"refreshed": True, "techniques_loaded": len(index)}

    #  Threat Intelligence & flux locaux
    @app.get("/api/intel/iocs", dependencies=[Depends(require_api_key)])
    def list_observed_iocs(limit: int = Query(200, ge=1, le=1000)):
        aggregated: dict[tuple[str, str], dict[str, Any]] = {}
        for rec in store.list():
            if rec["status"] != "completed":
                continue
            full = store.get(rec["id"], with_report=True)
            for ioc in (full.get("report") or {}).get("ioc_findings", []):
                key = (str(ioc.get("type")), str(ioc.get("value")))
                if key not in aggregated:
                    aggregated[key] = {**ioc, "investigation_ids": [rec["id"]]}
                elif rec["id"] not in aggregated[key]["investigation_ids"]:
                    aggregated[key]["investigation_ids"].append(rec["id"])
        items = list(aggregated.values())[:limit]
        return {"total": len(aggregated), "items": items}

    @app.get("/api/intel/local-feeds", dependencies=[Depends(require_api_key)])
    def list_local_iocs():
        items = local_iocs.list_entries()
        return {"total": len(items), "items": items}

    @app.post("/api/intel/local-feeds", status_code=201, dependencies=[Depends(require_api_key)])
    def add_local_ioc(body: LocalIOCEntryCreate):
        try:
            return local_iocs.add_entry(
                ioc_type=body.type,
                value=body.value,
                verdict=body.verdict,
                description=body.description,
            )
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None

    @app.delete("/api/intel/local-feeds/{entry_id}", status_code=204, dependencies=[Depends(require_api_key)])
    def delete_local_ioc(entry_id: str):
        if not local_iocs.delete_entry(entry_id):
            raise HTTPException(404, "Entrée IOC introuvable.")
        return Response(status_code=204)

    #  Surveillance continue (Mode C) et rétention
    @app.get("/api/monitoring/status", dependencies=[Depends(require_api_key)])
    def monitoring_status():
        return monitor.status()

    @app.post("/api/monitoring/start", dependencies=[Depends(require_api_key)])
    def monitoring_start():
        return monitor.start()

    @app.post("/api/monitoring/stop", dependencies=[Depends(require_api_key)])
    def monitoring_stop():
        return monitor.stop()

    @app.post("/api/monitoring/tick", dependencies=[Depends(require_api_key)])
    def monitoring_tick():
        return monitor.tick()

    @app.post("/api/storage/cleanup", dependencies=[Depends(require_api_key)])
    def storage_cleanup(body: CleanupRequest | None = None):
        days = body.retention_days if body else config.RETENTION_DAYS
        return event_storage.cleanup_old_data(days)

    @app.get("/api/formats", dependencies=[Depends(require_api_key)])
    def supported_formats():
        return {
            "formats": [
                {"name": "pcap", "supported": True, "extensions": [".pcap", ".pcapng"]},
                {"name": "zeek", "supported": True, "extensions": [".log", ".json", ".jsonl"]},
                {"name": "suricata", "supported": True, "extensions": [".json", ".jsonl", ".eve"]},
                {"name": "firewall", "supported": True, "extensions": [".json", ".jsonl", ".csv"]},
                {"name": "ids_ips", "supported": True, "extensions": [".json", ".jsonl"]},
                {"name": "syslog", "supported": True, "extensions": [".log", ".txt"]},
                {"name": "json", "supported": True, "extensions": [".json", ".jsonl"]},
                {"name": "csv", "supported": True, "extensions": [".csv"]},
            ],
        }

    return app
