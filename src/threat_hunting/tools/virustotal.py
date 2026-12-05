"""Client VirusTotal API v3 (IP et domaines) : timeouts, quotas, erreurs explicites."""

import base64
import time
from typing import Any

import requests

BASE = "https://www.virustotal.com/api/v3"
ENDPOINTS = {"ip": "ip_addresses", "domain": "domains", "hash": "files", "url": "urls"}


class VirusTotalClient:
    name = "virustotal"

    def __init__(self, api_key: str, timeout: int = 10, min_interval: float = 15.0,
                 session=None, sleep=time.sleep, clock=time.monotonic):
        self._key = api_key                      # jamais loggé ni retourné
        self.timeout = timeout
        self.min_interval = min_interval
        self.session = session or requests.Session()
        self._sleep, self._clock = sleep, clock
        self._last = None
        self._cache: dict[tuple[str, str], dict] = {}

    def lookup(self, ioc_type: str, value: str) -> dict[str, Any]:
        """Retourne toujours un dict {status, ...}. Ne lève jamais."""
        if ioc_type not in ENDPOINTS:
            return {"status": "unsupported_type"}
        key = (ioc_type, value)
        if key in self._cache:
            return self._cache[key]
        self._throttle()
        lookup_id = value
        if ioc_type == "url":
            lookup_id = base64.urlsafe_b64encode(value.encode("utf-8")).decode("ascii").rstrip("=")
        try:
            r = self.session.get(f"{BASE}/{ENDPOINTS[ioc_type]}/{lookup_id}",
                                 headers={"x-apikey": self._key}, timeout=self.timeout)
        except requests.Timeout:
            return {"status": "timeout"}
        except requests.RequestException:
            return {"status": "unavailable"}

        if r.status_code == 200:
            result = self._parse(r.json())
            self._cache[key] = result
            return result
        if r.status_code == 404:
            result = {"status": "not_found"}
            self._cache[key] = result
            return result
        if r.status_code in (401, 403):
            return {"status": "auth_error"}
        if r.status_code == 429:
            return {"status": "rate_limited"}
        return {"status": "error", "http_status": r.status_code}

    def _throttle(self) -> None:
        if self._last is not None:
            wait = self.min_interval - (self._clock() - self._last)
            if wait > 0:
                self._sleep(wait)
        self._last = self._clock()

    @staticmethod
    def _parse(body: dict) -> dict[str, Any]:
        attrs = body.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        mal, sus = stats.get("malicious", 0), stats.get("suspicious", 0)
        verdict = "malicious" if mal >= 3 else "suspicious" if (mal >= 1 or sus >= 2) else "no_detection"
        return {
            "status": "enriched", "provider": "virustotal", "verdict": verdict,
            "stats": {k: stats.get(k, 0) for k in ("malicious", "suspicious", "harmless", "undetected")},
            "reputation": attrs.get("reputation"),
            "country": attrs.get("country"),
            "owner": attrs.get("as_owner"),
        }