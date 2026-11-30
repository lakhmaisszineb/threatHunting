"""Mode A : alertes SIEM (Wazuh ou import) -> même workflow multi-agents que le Mode B."""

import re
from pathlib import Path
from typing import Any, Callable

from .graph import run_investigation
from .normalizer import DataNormalizer

ALERT_STEPS = ["load_alerts"]
JOB_ID_RE = re.compile(r"^[0-9a-f]{12}$")


def investigate_alerts(
    alerts: list[dict[str, Any]],
    logs_root: str | Path,
    zeek_job_id: str | None = None,
    source_type: str = "wazuh",
    on_progress: Callable[[str, str], None] | None = None,
) -> dict[str, Any]:
    """Investigue des alertes. Si zeek_job_id est fourni, les logs Zeek d'un PCAP déjà analysé servent de contexte réseau."""
    emit = on_progress or (lambda step, status: None)
    emit("load_alerts", "running")
    if zeek_job_id:
        if not JOB_ID_RE.fullmatch(zeek_job_id):
            raise ValueError("Identifiant de logs Zeek invalide.")
        logs_dir = Path(logs_root) / zeek_job_id
        if not logs_dir.is_dir():
            raise ValueError(f"Aucun log Zeek pour l'identifiant {zeek_job_id}.")
        normalized = DataNormalizer(str(logs_dir)).normalize()
    else:
        normalized = {"source": "alerts_only", "zeek": {"conn": [], "dns": [], "weird": []},
                      "scapy": None, "summary": {"total_connections": 0, "unique_src_ips": 0, "unique_dst_ips": 0}}
    emit("load_alerts", "done")

    return run_investigation(
        normalized, alerts, mode="alert_triggered",
        source={"type": source_type, "alert_count": len(alerts), "zeek_job_id": zeek_job_id},
        on_progress=on_progress,
    )