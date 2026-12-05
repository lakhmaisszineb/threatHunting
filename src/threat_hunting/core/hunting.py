"""Mode B : chasse proactive sur PCAP (Zeek) ou sur événements stockés en base."""

import uuid
from pathlib import Path
from typing import Any, Callable

from threat_hunting.storage.repositories import EventFilters

from .detection_engine import DetectionEngine
from .graph import run_investigation
from .normalizer import DataNormalizer
from .zeek_runner import run_zeek, validate_pcap

HUNT_STEPS = ["validate_pcap", "zeek", "parse", "detect"]
STORED_HUNT_STEPS = ["query_events", "detect"]


def hunt_pcap(
    pcap_path: str | Path,
    logs_root: str | Path | None = None,
    job_id: str | None = None,
    detection_config: dict | None = None,
    zeek_runner=run_zeek,
    on_progress: Callable[[str, str], None] | None = None,
) -> dict[str, Any]:
    """Lance une investigation proactive sans alerte préalable à partir d'un PCAP."""
    from threat_hunting import config

    emit = on_progress or (lambda step, status: None)
    job_id = job_id or uuid.uuid4().hex[:12]

    emit("validate_pcap", "running")
    pcap = validate_pcap(pcap_path, config.MAX_PCAP_MB)
    emit("validate_pcap", "done")

    emit("zeek", "running")
    out_dir = Path(logs_root or config.ZEEK_LOGS_DIR) / job_id
    zeek_runner(pcap, out_dir, config.ZEEK_BIN, config.ZEEK_TIMEOUT)
    emit("zeek", "done")

    emit("parse", "running")
    normalized = DataNormalizer(str(out_dir)).normalize()   # pas de Scapy : rdpcap charge tout en RAM
    emit("parse", "done")

    emit("detect", "running")
    alerts = DetectionEngine(detection_config).detect(normalized)
    emit("detect", "done")

    return run_investigation(
        normalized, alerts, mode="proactive_hunting",
        source={"type": "pcap", "file": pcap.name, "job_id": job_id},
        on_progress=on_progress,
    )


def hunt_stored_events(
    storage,
    filters: EventFilters | None = None,
    detection_config: dict[str, Any] | None = None,
    limit: int = 1000,
    behavior_filter: str | None = None,
    on_progress: Callable[[str, str], None] | None = None,
) -> dict[str, Any]:
    """Mode B (On-Demand) : chasse proactive sur la télémétrie déjà stockée dans SQLite."""
    emit = on_progress or (lambda step, status: None)
    f = filters or EventFilters()

    emit("query_events", "running")
    events, total_matching = storage.events.query(filters=f, limit=limit, offset=0, newest_first=False)
    emit("query_events", "done")

    emit("detect", "running")
    normalized, alerts = DetectionEngine(detection_config).detect_stored_events(events)
    if behavior_filter:
        alerts = [a for a in alerts if a.get("behavior") == behavior_filter]
    emit("detect", "done")

    source_desc = {
        "type": "stored_telemetry",
        "event_count": len(events),
        "total_matching": total_matching,
        "source_id": f.source_id,
        "source_type": f.source_type,
        "ip": f.ip,
        "start": f.start.isoformat() if hasattr(f.start, "isoformat") else f.start,
        "end": f.end.isoformat() if hasattr(f.end, "isoformat") else f.end,
        "behavior": behavior_filter,
    }
    return run_investigation(
        normalized,
        alerts,
        mode="proactive_hunting",
        source=source_desc,
        on_progress=on_progress,
    )
