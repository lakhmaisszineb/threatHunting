"""
Données officielles MITRE ATT&CK (STIX 2.x, domaine Enterprise).

Le bundle (~55 Mo) est lu avec orjson, sans bibliothèque stix2 : on n'a besoin que
des objets `attack-pattern`. Un index compact (~150 Ko) est mis en cache pour les
lancements suivants. Téléchargement : `python scripts/download_mitre.py`.
"""

import logging
import os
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

MIN_TECHNIQUES = 400     # le bundle Enterprise en compte plus de 600


def _validate_bundle(path: Path) -> None:
    bundle = orjson.loads(path.read_bytes())
    if not isinstance(bundle, dict) or bundle.get("type") != "bundle" or not isinstance(bundle.get("objects"), list):
        raise ValueError("Le fichier téléchargé n'est pas un bundle STIX.")
    if not all(isinstance(o, dict) and o.get("type") and o.get("id") for o in bundle["objects"]):
        raise ValueError("Objets STIX incomplets dans le bundle.")


def refresh_stix(dest: str | Path, url: str = STIX_URL, min_techniques: int | None = None) -> dict[str, Any]:
    """Télécharge, valide et indexe dans des fichiers temporaires ; ne remplace qu'après succès."""
    import requests

    dest = Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    cache = dest.with_name("attack_index.json")
    temp, temp_cache, backup = (p.with_name(p.name + s) for p, s in
                                ((dest, ".download"), (cache, ".new"), (dest, ".previous")))
    try:
        with requests.get(url, stream=True, timeout=60) as response:
            response.raise_for_status()
            with temp.open("wb") as out:
                for chunk in response.iter_content(1 << 20):
                    out.write(chunk)
        _validate_bundle(temp)
        index = build_index(temp)
        required = MIN_TECHNIQUES if min_techniques is None else min_techniques
        if len(index) < max(1, required):
            raise ValueError(f"Bundle incomplet : {len(index)} technique(s).")
        temp_cache.write_bytes(orjson.dumps(index))
        had_previous = dest.exists()
        if had_previous:
            os.replace(dest, backup)
        try:
            os.replace(temp, dest)
            os.replace(temp_cache, cache)    # écrit après le STIX : mtime plus récent ou égal
            os.utime(cache)
        except OSError:
            if had_previous:
                os.replace(backup, dest)
            raise
        return index
    finally:
        for leftover in (temp, temp_cache, backup):
            leftover.unlink(missing_ok=True)
