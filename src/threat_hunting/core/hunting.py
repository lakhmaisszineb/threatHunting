"""Mode B : PCAP -> Zeek -> parsing -> détection -> workflow multi-agents."""

import uuid
from pathlib import Path
from typing import Any

from .detection_engine import DetectionEngine
from .graph import run_investigation
from .normalizer import DataNormalizer
from .zeek_runner import run_zeek, validate_pcap


def hunt_pcap(
    pcap_path: str | Path,
    logs_root: str | Path | None = None,
    job_id: str | None = None,
    detection_config: dict | None = None,
    zeek_runner=run_zeek,
) -> dict[str, Any]:
    """Lance une investigation proactive sans alerte préalable."""
    from threat_hunting import config

    job_id = job_id or uuid.uuid4().hex[:12]
    pcap = validate_pcap(pcap_path, config.MAX_PCAP_MB)
    out_dir = Path(logs_root or config.ZEEK_LOGS_DIR) / job_id
    zeek_runner(pcap, out_dir, config.ZEEK_BIN, config.ZEEK_TIMEOUT)

    normalized = DataNormalizer(str(out_dir)).normalize()   # pas de Scapy : rdpcap charge tout en RAM
    alerts = DetectionEngine(detection_config).detect(normalized)
    return run_investigation(
        normalized, alerts, mode="proactive_hunting",
        source={"type": "pcap", "file": pcap.name, "job_id": job_id},
    )