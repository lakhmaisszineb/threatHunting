"""Exécution des investigations en arrière-plan et suivi de leur progression."""

import logging
from pathlib import Path
from typing import Any

from threat_hunting.core.alert_mode import ALERT_STEPS, investigate_alerts
from threat_hunting.core.graph import AGENT_ORDER
from threat_hunting.core.hunting import HUNT_STEPS, STORED_HUNT_STEPS, hunt_pcap, hunt_stored_events
from threat_hunting.storage.repositories import EventFilters

from .store import InvestigationStore

logger = logging.getLogger(__name__)

PCAP_STEPS = HUNT_STEPS + AGENT_ORDER
ALERT_JOB_STEPS = ALERT_STEPS + AGENT_ORDER
STORED_HUNT_JOB_STEPS = STORED_HUNT_STEPS + AGENT_ORDER


def _safe_error(exc: Exception) -> str:
    """Message affiché au client : type + texte tronqué, jamais de trace complète."""
    return f"{type(exc).__name__}: {exc}"[:300]


def _record_evidence(store: InvestigationStore, inv_id: str, report: dict[str, Any]) -> None:
    try:
        meta = report.get("meta") or {}
        src = meta.get("source") or {}
        if src:
            store.storage.investigations.add_evidence(
                inv_id,
                kind="pcap" if src.get("type") == "pcap" else "external",
                ref=str(src.get("file") or src.get("job_id") or src.get("type") or ""),
                summary=str(report.get("summary") or "")[:300],
                data={"source": src},
            )
        for ioc in (report.get("ioc_findings") or [])[:25]:
            if (ioc.get("cti") or {}).get("verdict") in ("malicious", "suspicious"):
                store.storage.investigations.add_evidence(
                    inv_id,
                    kind="ioc",
                    ref=str(ioc.get("value")),
                    summary=f"{ioc.get('type')} verdict={(ioc.get('cti') or {}).get('verdict')}",
                    data=ioc,
                )
    except Exception:  # noqa: BLE001
        logger.debug("Enregistrement des preuves ignoré pour %s", inv_id, exc_info=True)


def run_pcap_job(store: InvestigationStore, inv_id: str, pcap_path: Path, logs_root: Path,
                 detection_config: dict[str, Any], zeek_runner) -> None:
    store.set_status(inv_id, "running")
    try:
        state = hunt_pcap(pcap_path, logs_root=logs_root, job_id=inv_id, detection_config=detection_config,
                          zeek_runner=zeek_runner, on_progress=lambda s, st: store.set_step(inv_id, s, st))
        store.complete(inv_id, state["final_report"])
        _record_evidence(store, inv_id, state["final_report"])
    except Exception as exc:  # noqa: BLE001 - un job ne doit jamais faire tomber le serveur
        logger.exception("Investigation %s en échec", inv_id)
        store.fail(inv_id, _safe_error(exc))


def run_alert_job(store: InvestigationStore, inv_id: str, alerts: list[dict[str, Any]], logs_root: Path,
                  zeek_job_id: str | None, source_type: str) -> None:
    store.set_status(inv_id, "running")
    try:
        state = investigate_alerts(alerts, logs_root, zeek_job_id, source_type,
                                   on_progress=lambda s, st: store.set_step(inv_id, s, st))
        store.complete(inv_id, state["final_report"])
        _record_evidence(store, inv_id, state["final_report"])
    except Exception as exc:  # noqa: BLE001
        logger.exception("Investigation %s en échec", inv_id)
        store.fail(inv_id, _safe_error(exc))


def run_stored_hunt_job(
    store: InvestigationStore,
    inv_id: str,
    event_storage: Any,
    filters: EventFilters,
    detection_config: dict[str, Any],
    limit: int = 1000,
    behavior: str | None = None,
) -> None:
    store.set_status(inv_id, "running")
    try:
        state = hunt_stored_events(
            event_storage,
            filters=filters,
            detection_config=detection_config,
            limit=limit,
            behavior_filter=behavior,
            on_progress=lambda s, st: store.set_step(inv_id, s, st),
        )
        store.complete(inv_id, state["final_report"])
        _record_evidence(store, inv_id, state["final_report"])
    except Exception as exc:  # noqa: BLE001
        logger.exception("Investigation stored hunt %s en échec", inv_id)
        store.fail(inv_id, _safe_error(exc))
