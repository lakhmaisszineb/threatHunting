"""
Données officielles MITRE ATT&CK (STIX 2.x, domaine Enterprise).

Le bundle (~55 Mo) est lu avec orjson, sans bibliothèque stix2 : on n'a besoin que
des objets `attack-pattern`. Un index compact (~150 Ko) est mis en cache pour les
lancements suivants. Téléchargement : `python scripts/download_mitre.py`.
"""

import logging
from pathlib import Path
from typing import Any

import orjson

logger = logging.getLogger(__name__)

STIX_URL = ("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/"
            "master/enterprise-attack/enterprise-attack.json")


def build_index(stix_path: str | Path) -> dict[str, dict[str, Any]]:
    """{technique_id: {name, tactics, url, description, references, is_subtechnique, stix_id}} hors révoquées/dépréciées."""
    bundle = orjson.loads(Path(stix_path).read_bytes())
    index: dict[str, dict[str, Any]] = {}
    for obj in bundle.get("objects", []):
        if obj.get("type") != "attack-pattern" or obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        ext_refs = obj.get("external_references", [])
        ref = next((r for r in ext_refs
                    if r.get("source_name") == "mitre-attack" and r.get("external_id", "").startswith("T")), None)
        if not ref:
            continue
        desc = (obj.get("description") or "").strip()
        refs = [
            {"source": r.get("source_name"), "url": r.get("url"), "description": r.get("description")}
            for r in ext_refs if r.get("url")
        ][:5]
        index[ref["external_id"]] = {
            "name": obj.get("name"),
            "tactics": [p["phase_name"] for p in obj.get("kill_chain_phases", [])
                        if p.get("kill_chain_name") == "mitre-attack"],
            "url": ref.get("url"),
            "description": desc[:600] + ("..." if len(desc) > 600 else ""),
            "references": refs,
            "is_subtechnique": bool(obj.get("x_mitre_is_subtechnique")),
            "stix_id": obj.get("id"),
        }
    return index


def load_attack_index(stix_path: str | Path, cache_path: str | Path | None = None) -> dict[str, dict[str, Any]]:
    """Charge l'index depuis le cache, sinon le construit depuis le STIX. {} si aucune donnée."""
    stix = Path(stix_path)
    cache = Path(cache_path) if cache_path else stix.with_name("attack_index.json")
    try:
        if cache.exists() and (not stix.exists() or cache.stat().st_mtime >= stix.stat().st_mtime):
            cached = orjson.loads(cache.read_bytes())
            # Reconstruire si le cache date d'avant l'ajout de description
            sample = next(iter(cached.values()), None)
            if sample is not None and "description" not in sample and stix.exists():
                index = build_index(stix)
                cache.write_bytes(orjson.dumps(index))
                return index
            return cached
        if stix.exists():
            index = build_index(stix)
            cache.write_bytes(orjson.dumps(index))
            return index
    except (OSError, orjson.JSONDecodeError) as e:
        logger.warning("Données MITRE illisibles (%s)", e)
    return {}