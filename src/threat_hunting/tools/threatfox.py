"""Client optionnel ThreatFox (abuse.ch) pour IP, domaines, URL et hashes."""

from __future__ import annotations

from typing import Any

import requests

THREATFOX_URL = "https://threatfox-api.abuse.ch/api/v1/"


class ThreatFoxClient:
    name = "threatfox"

    def __init__(
        self,
        api_key: str | None = None,
        timeout: int = 10,
        session: requests.Session | None = None,
    ):
        self._key = api_key
        self.timeout = timeout
        self.session = session or requests.Session()
        self._cache: dict[tuple[str, str], dict[str, Any]] = {}

    def lookup(self, ioc_type: str, value: str) -> dict[str, Any]:
        """Interroge ThreatFox pour un IOC. Retourne toujours un dict {status, ...}."""
        if ioc_type not in {"ip", "domain", "url", "hash"}:
            return {"status": "unsupported_type"}
        key = (ioc_type, value)
        if key in self._cache:
            return self._cache[key]

        payload = (
            {"query": "search_hash", "hash": value}
            if ioc_type == "hash"
            else {"query": "search_ioc", "search_term": value}
        )
        headers = {"Auth-Key": self._key} if self._key else {}

        try:
            r = self.session.post(
                THREATFOX_URL, json=payload, headers=headers, timeout=self.timeout
            )
        except requests.Timeout:
            return {"status": "timeout"}
        except requests.RequestException:
            return {"status": "unavailable"}

        if r.status_code in (401, 403):
            return {"status": "auth_error"}
        if r.status_code == 429:
            return {"status": "rate_limited"}
        if r.status_code >= 400:
            return {"status": "error", "http_status": r.status_code}

        try:
            body = r.json()
        except ValueError:
            return {"status": "error"}

        if body.get("query_status") != "ok" or not body.get("data"):
            res = {"status": "not_found"}
            self._cache[key] = res
            return res

        first = body["data"][0] if isinstance(body["data"], list) else body["data"]
        conf = int(first.get("confidence_level") or 0)
        verdict = "malicious" if conf >= 75 else "suspicious" if conf >= 30 else "no_detection"
        res = {
            "status": "enriched",
            "provider": "threatfox",
            "verdict": verdict,
            "stats": {"confidence_level": conf},
            "reputation": conf,
            "country": None,
            "owner": first.get("malware_printable") or first.get("threat_type"),
        }
        self._cache[key] = res
        return res
