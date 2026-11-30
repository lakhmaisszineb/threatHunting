"""Télécharge le bundle STIX officiel MITRE ATT&CK Enterprise. Usage : python scripts/download_mitre.py"""
import sys
from pathlib import Path

import requests

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from threat_hunting import config  # noqa: E402
from threat_hunting.core.mitre_data import STIX_URL, load_attack_index  # noqa: E402

dest = Path(config.MITRE_STIX_PATH)
dest.parent.mkdir(parents=True, exist_ok=True)
print(f"Téléchargement de {STIX_URL} ...")
with requests.get(STIX_URL, stream=True, timeout=60) as r:
    r.raise_for_status()
    with open(dest, "wb") as f:
        for chunk in r.iter_content(1 << 20):
            f.write(chunk)
index = load_attack_index(dest)
print(f"OK : {dest} ({dest.stat().st_size // 1_000_000} Mo), {len(index)} techniques indexées.")