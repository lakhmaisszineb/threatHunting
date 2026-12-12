"""Mode C : surveillance continue avec collecte incrémentale, corrélation et déclenchement borné."""

from __future__ import annotations

import hashlib
import logging
import threading
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from threat_hunting.connectors.base import ConnectorError
from threat_hunting.connectors.ingestion import IngestionError, IngestionService
from threat_hunting.connectors.splunk import SplunkConnector
from threat_hunting.connectors.wazuh import WazuhAlertsConnector
from threat_hunting.core.correlator import EventCorrelator
from threat_hunting.core.detection_engine import DetectionEngine
from threat_hunting.core.graph import AGENT_ORDER, run_investigation
from threat_hunting.storage.repositories import DuplicateInvestigation, EventFilters

logger = logging.getLogger(__name__)

MONITOR_STEPS = ["collect", "detect_and_correlate"] + AGENT_ORDER
WATERMARK_KEY = "continuous_monitoring_last_ts"


class ContinuousMonitor:
    """Orchestrateur du Mode C : agrège la télémétrie et ne lance le workflow complet qu'au-dessus d'un seuil."""

    def __init__(
        self,
        storage,
        investigation_store,
        detection_config_provider: Callable[[], dict[str, Any]],
        interval_seconds: int = 60,
        min_trigger_score: float = 0.6,
        min_correlated_alerts: int = 1,
        batch_limit: int = 1000,
        cooldown_seconds: int = 3600,
    ):
        self.storage = storage
        self.cooldown_seconds = max(0, int(cooldown_seconds))
        self.investigation_store = investigation_store
        self.detection_config_provider = detection_config_provider
        self.ingestion = IngestionService(storage)
        self.interval_seconds = max(5, int(interval_seconds))
        self.min_trigger_score = float(min_trigger_score)
        self.min_correlated_alerts = max(1, int(min_correlated_alerts))
        self.batch_limit = max(10, int(batch_limit))

        self._lock = threading.Lock()
        self._tick_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._running = False
        self._last_tick_at: str | None = None
        self._last_summary: dict[str, Any] | None = None
        self._last_error: str | None = None

    def status(self) -> dict[str, Any]:
        active = self._running and self._last_tick_at is not None and self._last_error is None
        return {
            "running": active,
            "interval_seconds": self.interval_seconds,
            "min_trigger_score": self.min_trigger_score,
            "min_correlated_alerts": self.min_correlated_alerts,
            "last_tick_at": self._last_tick_at,
            "last_summary": self._last_summary,
            "last_error": self._last_error,
            "status": "error" if self._last_error else ("running" if active else "starting" if self._running else "stopped"),
        }

    def start(self) -> dict[str, Any]:
        with self._lock:
            if self._running:
                return self.status()
            self._stop_event.clear()
            self._last_tick_at = None
            self._last_summary = None
            self._last_error = None
            self._running = True
            self._thread = threading.Thread(
                target=self._loop, name="continuous-monitor", daemon=True
            )
            self._thread.start()
        return self.status()

    def stop(self) -> dict[str, Any]:
        with self._lock:
            self._running = False
            self._stop_event.set()
            thread = self._thread
            self._thread = None
        if thread and thread.is_alive():
            thread.join(timeout=2)
        return self.status()

    def _loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self.tick()
            except Exception as exc:  # noqa: BLE001
                self._last_error = f"{type(exc).__name__}: {exc}"[:500]
                logger.exception("Erreur lors du cycle de surveillance continue")
            self._stop_event.wait(self.interval_seconds)

    def _poll_sources(self) -> dict[str, Any]:
        polled = 0
        new_events = 0
        errors: list[str] = []

        for source in self.storage.sources.list(enabled_only=True):
            stype = source["type"]
            if stype not in {"wazuh", "splunk"}:
                continue
            polled += 1
            checkpoint = self.storage.sources.get_checkpoint(source["id"])
            try:
                if stype == "wazuh":
                    conn = WazuhAlertsConnector.from_source(source)
                    cfg = source.get("config") or {}
                    batch = conn.collect(
                        limit=int(cfg.get("limit", 100)),
                        min_level=int(cfg.get("min_level", 3)),
                        hours=int(cfg.get("hours", 24)),
                        after_timestamp=checkpoint.get("last_timestamp"),
                    )
                else:
                    conn = SplunkConnector.from_source(source)
                    cfg = source.get("config") or {}
                    batch = conn.collect(
                        query=str(cfg.get("query") or "search index=*"),
                        earliest_time=str(checkpoint.get("last_timestamp") or cfg.get("earliest_time") or "-1h"),
                        limit=int(cfg.get("limit", 500)),
                    )
                next_cp = (
                    {"last_timestamp": batch.metadata["latest_timestamp"]}
                    if batch.metadata.get("latest_timestamp")
                    else checkpoint
                )
                res = self.ingestion.ingest_batch(batch, checkpoint_after=next_cp)
                new_events += res.inserted
            except (ConnectorError, IngestionError, ValueError) as exc:
                errors.append(f"{source['name']}: {exc}")
                self.storage.sources.set_health(source["id"], status="error", error=str(exc))

        return {"sources_polled": polled, "events_ingested": new_events, "poll_errors": errors}

    def _get_watermark(self) -> str | None:
        row = self.storage.db.read().execute(
            "SELECT value FROM app_meta WHERE key=?", (WATERMARK_KEY,)
        ).fetchone()
        return row["value"] if row else None

    def _set_watermark(self, value: str) -> None:
        with self.storage.db.transaction() as c:
            c.execute(
                "INSERT OR REPLACE INTO app_meta(key, value) VALUES (?, ?)",
                (WATERMARK_KEY, value),
            )

    def _recently_investigated(self, dedup_key: str) -> bool:
        """Même entité et mêmes règles déjà enquêtées avec succès pendant le délai de garde."""
        since = datetime.now(timezone.utc) - timedelta(seconds=self.cooldown_seconds)
        rows = self.storage.db.read().execute(
            "SELECT created_at FROM investigations WHERE dedup_key=? AND status='completed'", (dedup_key,)
        ).fetchall()
        return any(
            datetime.fromisoformat(str(r["created_at"]).replace("Z", "+00:00")) >= since for r in rows
        )

    def tick(self) -> dict[str, Any]:
        """Un seul cycle à la fois (thread périodique et POST /api/monitoring/tick)."""
        with self._tick_lock:
            return self._tick()

    def _tick(self) -> dict[str, Any]:
        """Exécute un cycle : collecte -> détection incrémentale -> corrélation -> déclenchement borné."""
        poll_stats = self._poll_sources()
        watermark = self._get_watermark()

        # Lire les événements ingérés depuis le dernier cycle (fenêtre bornée)
        c = self.storage.db.read()
        if watermark:
            # The cursor is `ingested_at,id`, not only a timestamp. SQLite timestamps
            # have finite precision and several events can legitimately share one.
            try:
                cursor_ts, cursor_id = watermark.split("\x00", 1)
            except ValueError:
                cursor_ts, cursor_id = watermark, ""
            rows = c.execute(
                "SELECT * FROM events WHERE ingested_at > ? "
                "OR (ingested_at = ? AND id > ?) "
                "ORDER BY ingested_at ASC, id ASC LIMIT ?",
                (cursor_ts, cursor_ts, cursor_id, self.batch_limit),
            ).fetchall()
        else:
            rows = c.execute(
                "SELECT * FROM events ORDER BY ingested_at ASC, id ASC LIMIT ?",
                (self.batch_limit,),
            ).fetchall()

        events = [self.storage.events._row(r) for r in rows]

        det_cfg = self.detection_config_provider()
        normalized, alerts = DetectionEngine(det_cfg).detect_stored_events(events)
        correlated = EventCorrelator.correlate_alerts(alerts)

        triggered_ids: list[str] = []
        suppressed = 0

        processing_failed = False
        for group in correlated:
            qualifies = (
                group["max_score"] >= self.min_trigger_score
                or group["alert_count"] >= max(2, self.min_correlated_alerts)
            )
            if not qualifies:
                suppressed += 1
                continue

            dedup_basis = f"monitor:{group['entity']}:{'+'.join(group['rules'])}"
            dedup_key = hashlib.sha256(dedup_basis.encode("utf-8")).hexdigest()[:24]
            if self._recently_investigated(dedup_key):
                suppressed += 1
                continue
            source_meta = {
                "type": "continuous_monitoring",
                "entity": group["entity"],
                "rules": group["rules"],
                "event_count": len(events),
            }
            try:
                rec = self.investigation_store.create(
                    "continuous_monitoring",
                    source_meta,
                    MONITOR_STEPS,
                    dedup_key=dedup_key,
                )
            except DuplicateInvestigation:
                suppressed += 1
                continue

            inv_id = rec["id"]
            self.investigation_store.set_status(inv_id, "running")
            self.investigation_store.set_step(inv_id, "collect", "done")
            self.investigation_store.set_step(inv_id, "detect_and_correlate", "done")
            try:
                state = run_investigation(
                    normalized,
                    group["alerts"],
                    mode="continuous_monitoring",
                    source=source_meta,
                    on_progress=lambda s, st, iid=inv_id: self.investigation_store.set_step(iid, s, st),
                )
                self.investigation_store.complete(inv_id, state["final_report"])
                triggered_ids.append(inv_id)
            except Exception as exc:  # noqa: BLE001
                processing_failed = True
                self.investigation_store.fail(inv_id, f"{type(exc).__name__}: {exc}"[:300])

        # Do not acknowledge a batch before detection and all triggered workflows
        # have completed. A failed cycle is retried after restart instead of losing
        # events permanently. The id tie-breaker preserves same-timestamp events.
        if events and not processing_failed:
            last = events[-1]
            self._set_watermark(f"{last.get('ingested_at', '')}\x00{last.get('id', '')}")

        summary = {
            **poll_stats,
            "events_scanned": len(events),
            "alerts_detected": len(alerts),
            "correlated_groups": len(correlated),
            "investigations_triggered": triggered_ids,
            "groups_suppressed_or_deduped": suppressed,
        }
        self._last_tick_at = datetime.now(timezone.utc).isoformat()
        self._last_summary = summary
        self._last_error = None if not processing_failed else "Une ou plusieurs investigations ont échoué ; le curseur sera rejoué."
        return summary
