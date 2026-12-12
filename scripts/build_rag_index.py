"""Construit l'index vectoriel du RAG (E5 + ChromaDB). Usage : python scripts/build_rag_index.py

Étape explicite : le premier lancement télécharge le modèle d'embeddings
(quelques centaines de Mo). À relancer après une mise à jour du corpus MITRE.
"""
import logging
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from threat_hunting import config  # noqa: E402
from threat_hunting.core.rag_hybrid import rebuild_index  # noqa: E402

logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
if not Path(config.MITRE_STIX_PATH).exists():
    print("Bundle MITRE absent : seul le corpus SOC sera indexé (python scripts/download_mitre.py).")
result = rebuild_index(allow_download=True)
print(result)
sys.exit(0 if result["status"] == "ok" else 1)
