"""Mode B : PCAP -> Zeek -> parsing -> détection -> workflow multi-agents."""

import uuid
from pathlib import Path
from typing import Any, Callable

from .detection_engine import DetectionEngine
from .graph import run_investigation
from .normalizer import DataNormalizer
from .zeek_runner import run_zeek, validate_pcap

HUNT_STEPS = ["validate_pcap", "zeek", "parse", "detect"]


def hunt_pcap(
    pcap_path: str | Path,
    logs_root: str | Path | None = None,
    job_id: str | None = None,
    detection_config: dict | None = None,
    zeek_runner=run_zeek,
    on_progress: Callable[[str, str], None] | None = None,
) -> dict[str, Any]:
    """Lance une investigation proactive sans alerte préalable."""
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