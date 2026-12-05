"""Gestion locale de listes IOC hors ligne (IP, domaines, URL, empreintes MD5/SHA1/SHA256)."""

from __future__ import annotations

import csv
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class LocalIOCFeedStore:
    """Stocke et interroge des IOC locaux sans accès Internet."""

    def __init__(self, feed_dir: str | Path):
        self.feed_dir = Path(feed_dir)
        self.feed_dir.mkdir(parents=True, exist_ok=True)
        self.store_path = self.feed_dir / "local_iocs.json"

    def _read_store(self) -> list[dict[str, Any]]:
        if not self.store_path.is_file():
            return []
        try:
            data = json.loads(self.store_path.read_text(encoding="utf-8"))
            return data if isinstance(data, list) else []
        except (OSError, json.JSONDecodeError):
            return []

    def _write_store(self, items: list[dict[str, Any]]) -> None:
        tmp = self.store_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(items, indent=2), encoding="utf-8")
        tmp.replace(self.store_path)

    def list_entries(self) -> list[dict[str, Any]]:
        entries = list(self._read_store())
        for path in sorted(self.feed_dir.iterdir()):
            if path == self.store_path or not path.is_file():
                continue
            entries.extend(self._load_external_file(path))
        return entries

    @staticmethod
    def _load_external_file(path: Path) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        suffix = path.suffix.lower()
        try:
            if suffix == ".json":
                raw = json.loads(path.read_text(encoding="utf-8"))
                items = raw if isinstance(raw, list) else [raw]
                for item in items:
                    if isinstance(item, dict) and item.get("value"):
                        out.append({
                            "id": f"file-{path.name}-{item['value']}",
                            "type": str(item.get("type") or "unknown").lower(),
                            "value": str(item["value"]).strip(),
                            "verdict": str(item.get("verdict") or "malicious").lower(),
                            "source": path.name,
                            "description": item.get("description") or "",
                        })
            elif suffix == ".csv":
                with path.open("r", encoding="utf-8", errors="replace") as fh:
                    for row in csv.DictReader(fh):
                        val = (row.get("value") or row.get("ioc") or "").strip()
                        if val:
                            out.append({
                                "id": f"file-{path.name}-{val}",
                                "type": str(row.get("type") or "unknown").lower(),
                                "value": val,
                                "verdict": str(row.get("verdict") or "malicious").lower(),
                                "source": path.name,
                                "description": row.get("description") or "",
                            })
            elif suffix == ".txt":
                for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    out.append({
                        "id": f"file-{path.name}-{line}",
                        "type": "unknown",
                        "value": line,
                        "verdict": "suspicious",
                        "source": path.name,
                        "description": f"Imported from {path.name}",
                    })
        except (OSError, json.JSONDecodeError, csv.Error):
            pass
        return out

    def add_entry(
        self,
        ioc_type: str,
        value: str,
        verdict: str = "malicious",
        description: str = "",
        source: str = "analyst_local_feed",
    ) -> dict[str, Any]:
        ioc_type = ioc_type.strip().lower()
        value = value.strip()
        if ioc_type not in {"ip", "domain", "url", "hash"}:
            raise ValueError("type doit être ip, domain, url ou hash.")
        if not value:
            raise ValueError("value est obligatoire.")
        verdict = verdict.strip().lower()
        if verdict not in {"malicious", "suspicious", "benign"}:
            raise ValueError("verdict doit être malicious, suspicious ou benign.")

        items = self._read_store()
        for item in items:
            if item.get("type") == ioc_type and item.get("value", "").lower() == value.lower():
                item["verdict"] = verdict
                item["description"] = description
                item["updated_at"] = datetime.now(timezone.utc).isoformat()
                self._write_store(items)
                return item

        entry = {
            "id": uuid.uuid4().hex[:12],
            "type": ioc_type,
            "value": value,
            "verdict": verdict,
            "source": source,
            "description": description,
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
        items.append(entry)
        self._write_store(items)
        return entry

    def delete_entry(self, entry_id: str) -> bool:
        items = self._read_store()
        remaining = [item for item in items if item.get("id") != entry_id]
        if len(remaining) == len(items):
            return False
        self._write_store(remaining)
        return True

    def lookup(self, ioc_type: str, value: str) -> dict[str, Any]:
        """Recherche un IOC dans les flux locaux. Ne lève jamais."""
        needle = value.strip().lower()
        for entry in self.list_entries():
            etype = entry.get("type", "unknown")
            if etype not in {"unknown", ioc_type}:
                continue
            if entry.get("value", "").strip().lower() == needle:
                return {
                    "status": "enriched",
                    "provider": f"local_feed:{entry.get('source', 'local')}",
                    "verdict": entry.get("verdict", "suspicious"),
                    "stats": {},
                    "reputation": None,
                    "country": None,
                    "owner": entry.get("description") or entry.get("source"),
                }
        return {"status": "not_found"}
