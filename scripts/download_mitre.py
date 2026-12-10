"""Télécharge le bundle STIX officiel MITRE ATT&CK Enterprise. Usage : python scripts/download_mitre.py"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from threat_hunting import config  # noqa: E402
from threat_hunting.core.mitre_data import STIX_URL, refresh_stix  # noqa: E402

dest = Path(config.MITRE_STIX_PATH)
print(f"Téléchargement de {STIX_URL} ...")
index = refresh_stix(dest)
print(f"OK : {dest} ({dest.stat().st_size // 1_000_000} Mo), {len(index)} techniques indexées.")
