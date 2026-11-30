"""Stockage fichier des investigations et des réglages de détection (aucune base de données)."""

import re
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import orjson

from threat_hunting.core.detection_engine import DEFAULT_CONFIG as ENGINE_DEFAULTS
from threat_hunting.core.detector import SimpleRuleDetector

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
    """<root>/investigations/<id>.json (métadonnées) et <id>.report.json (rapport complet)."""

    def __init__(self, data_dir: str | Path):
        self.root = Path(data_dir) / "investigations"
        self.root.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()

    def _meta(self, inv_id: str) -> Path:
        return self.root / f"{inv_id}.json"

    def _report(self, inv_id: str) -> Path:
        return self.root / f"{inv_id}.report.json"

    def create(self, mode: str, source: dict, steps: list[str], inv_id: str | None = None) -> dict:
        inv_id = inv_id or uuid.uuid4().hex[:12]
        rec = {
            "id": inv_id, "mode": mode, "status": "queued", "source": source,
            "created_at": _now(), "updated_at": _now(), "current_step": None,
            "steps": [{"name": s, "status": "pending", "started_at": None, "finished_at": None} for s in steps],
            "alert_count": 0, "highest_severity": "none", "behaviors": [], "confidence": None, "error": None,
        }
        with self._lock:
            _write(self._meta(inv_id), rec)
        return rec

    def get(self, inv_id: str, with_report: bool = False) -> dict | None:
        if not valid_id(inv_id) or not self._meta(inv_id).exists():
            return None
        with self._lock:
            rec = orjson.loads(self._meta(inv_id).read_bytes())
            if with_report:
                rp = self._report(inv_id)
                rec["report"] = orjson.loads(rp.read_bytes()) if rp.exists() else None
        return rec

    def _mutate(self, inv_id: str, fn) -> None:
        with self._lock:
            rec = self.get(inv_id)
            if rec is None:
                return
            fn(rec)
            rec["updated_at"] = _now()
            _write(self._meta(inv_id), rec)

    def set_status(self, inv_id: str, status: str) -> None:
        self._mutate(inv_id, lambda r: r.update(status=status))

    def set_step(self, inv_id: str, name: str, status: str) -> None:
        def fn(rec):
            for s in rec["steps"]:
                if s["name"] == name:
                    s["status"] = status
                    if status == "running":
                        s["started_at"] = _now()
                        rec["current_step"] = name
                    elif status in ("done", "failed"):
                        s["finished_at"] = _now()
        self._mutate(inv_id, fn)

    def complete(self, inv_id: str, report: dict) -> None:
        with self._lock:
            _write(self._report(inv_id), report)

            def fn(rec):
                rec.update(status="completed", current_step=None,
                           alert_count=len(report.get("alerts", [])),
                           highest_severity=report.get("highest_severity", "none"),
                           behaviors=[b["behavior"] for b in report.get("suspicious_behaviors", [])],
                           confidence=report.get("confidence"))
                for s in rec["steps"]:
                    if s["status"] in ("pending", "running"):
                        s["status"] = "done"
            self._mutate(inv_id, fn)

    def fail(self, inv_id: str, error: str) -> None:
        def fn(rec):
            rec.update(status="failed", error=error[:500], current_step=None)
            for s in rec["steps"]:
                if s["status"] == "running":
                    s["status"] = "failed"
        self._mutate(inv_id, fn)

    def list(self) -> list[dict]:
        with self._lock:
            recs = [orjson.loads(p.read_bytes()) for p in self.root.glob("*.json") if not p.name.endswith(".report.json")]
        return sorted(recs, key=lambda r: r["created_at"], reverse=True)

    def delete(self, inv_id: str) -> bool:
        if not valid_id(inv_id) or not self._meta(inv_id).exists():
            return False
        with self._lock:
            self._meta(inv_id).unlink(missing_ok=True)
            self._report(inv_id).unlink(missing_ok=True)
        return True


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