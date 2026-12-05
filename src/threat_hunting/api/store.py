"""Stockage des investigations (SQLite, via threat_hunting.storage) et des réglages de détection (settings.json)."""

import re
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import orjson

from threat_hunting.core.detection_engine import DEFAULT_CONFIG as ENGINE_DEFAULTS
from threat_hunting.core.detector import SimpleRuleDetector
from threat_hunting.storage import open_storage

ID_RE = re.compile(r"^[0-9a-f]{12}$")


def valid_id(value: Any) -> bool:
    return isinstance(value, str) and bool(ID_RE.fullmatch(value))


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _write(path: Path, obj: Any) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_bytes(orjson.dumps(obj, option=orjson.OPT_INDENT_2))
    tmp.replace(path)                      # écriture atomique


class InvestigationStore:
    """Façade de compatibilité : même API qu'avant (create/get/set_status/set_step/complete/fail/list/delete),
    mais adossée à SQLite. `app.py` et `jobs.py` n'ont pas besoin de changer.

    `self.storage` donne accès aux nouveaux dépôts (événements, sources, alertes, audit...).
    """

    def __init__(self, data_dir: str | Path):
        self.root = Path(data_dir) / "investigations"          # anciens JSON, conservés tels quels
        self.storage = open_storage(data_dir)
        self._repo = self.storage.investigations

    def create(self, mode: str, source: dict, steps: list[str], inv_id: str | None = None,
               dedup_key: str | None = None) -> dict:
        return self._repo.create(mode, source, steps, inv_id, dedup_key)

    def get(self, inv_id: str, with_report: bool = False) -> dict | None:
        if not valid_id(inv_id):
            return None
        return self._repo.get(inv_id, with_report)

    def set_status(self, inv_id: str, status: str) -> None:
        self._repo.set_status(inv_id, status)

    def set_step(self, inv_id: str, name: str, status: str) -> None:
        self._repo.set_step(inv_id, name, status)

    def complete(self, inv_id: str, report: dict) -> None:
        self._repo.complete(inv_id, report)

    def fail(self, inv_id: str, error: str) -> None:
        self._repo.fail(inv_id, error)

    def list(self) -> list[dict]:
        return self._repo.list()

    def delete(self, inv_id: str) -> bool:
        return valid_id(inv_id) and self._repo.delete(inv_id)


ALLOWED_DETECTION_KEYS = {**SimpleRuleDetector.DEFAULT_CONFIG, **ENGINE_DEFAULTS}
RATIO_KEYS = {"failed_conn_ratio", "beacon_max_cv"}


class SettingsStore:
    """Réglages de détection non secrets. Les secrets ne passent que par .env, jamais par l'API."""

    def __init__(self, data_dir: str | Path):
        self.path = Path(data_dir) / "settings.json"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def overrides(self) -> dict[str, Any]:
        try:
            return orjson.loads(self.path.read_bytes()).get("detection", {})
        except (OSError, orjson.JSONDecodeError):
            return {}

    def effective(self) -> dict[str, Any]:
        return {**ALLOWED_DETECTION_KEYS, **self.overrides()}

    def set_detection(self, values: dict[str, Any]) -> dict[str, Any]:
        clean: dict[str, Any] = {}
        for key, val in values.items():
            if key not in ALLOWED_DETECTION_KEYS:
                raise ValueError(f"Paramètre inconnu : {key}")
            default = ALLOWED_DETECTION_KEYS[key]
            if isinstance(default, list):
                if not isinstance(val, list) or not all(isinstance(v, (int, str)) and not isinstance(v, bool) for v in val):
                    raise ValueError(f"{key} doit être une liste d'entiers ou de chaînes.")
            elif isinstance(default, int) and not isinstance(default, bool):
                if isinstance(val, bool) or not isinstance(val, int) or val < 0:
                    raise ValueError(f"{key} doit être un entier >= 0.")
            else:
                if isinstance(val, bool) or not isinstance(val, (int, float)) or val < 0:
                    raise ValueError(f"{key} doit être un nombre >= 0.")
                val = float(val)
            if key in RATIO_KEYS and val > 1:
                raise ValueError(f"{key} doit être compris entre 0 et 1.")
            clean[key] = val
        with self._lock:
            current = self.overrides()
            current.update(clean)
            _write(self.path, {"detection": current})
        return self.effective()

    def reset_detection(self) -> dict[str, Any]:
        with self._lock:
            _write(self.path, {"detection": {}})
        return self.effective()