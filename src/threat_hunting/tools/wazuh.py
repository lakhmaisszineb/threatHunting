"""
Client Wazuh Indexer (Mode A) + normalisation des alertes.

Les alertes vivent dans l'Indexer (OpenSearch, :9200, index wazuh-alerts-*), interrogé en
HTTPS avec authentification basique. L'API manager (:55000) ne les expose pas.
Aucune erreur ne contient le mot de passe.
"""

import ipaddress
import time
from datetime import datetime
from typing import Any

import orjson
import requests


class WazuhError(Exception):
    """kind : not_configured | unreachable | timeout | tls_error | auth_error | index_not_found | bad_response | http_error"""

    def __init__(self, kind: str, message: str):
        super().__init__(message)
        self.kind = kind


def severity_from_level(level: int) -> str:
    return "low" if level <= 6 else "medium" if level <= 11 else "high" if level <= 14 else "critical"


def _ip(value: Any) -> str | None:
    try:
        return str(ipaddress.ip_address(value))
    except (ValueError, TypeError):
        return None


def normalize_alert(doc: Any) -> dict[str, Any] | None:
    """Alerte Wazuh (document brut ou hit de l'Indexer) -> alerte du projet. None si inexploitable."""
    if not isinstance(doc, dict):
        return None
    src = doc.get("_source", doc)
    rule = src.get("rule") or {}
    if not isinstance(rule, dict) or not rule.get("id"):
        return None
    data = src.get("data") if isinstance(src.get("data"), dict) else {}
    agent = src.get("agent") if isinstance(src.get("agent"), dict) else {}
    try:
        level = int(rule.get("level", 0))
    except (TypeError, ValueError):
        level = 0
    alert_id = str(doc.get("_id") or src.get("id") or f"{rule['id']}-{src.get('timestamp', '')}")
    return {
        "id": f"wazuh-{alert_id}",
        "source": "wazuh",
        "rule": f"wazuh_{rule['id']}",
        "behavior": "siem_alert",
        "severity": severity_from_level(level),
        "confidence": "medium" if level >= 12 else "low",
        "score": round(min(level, 15) / 15, 2),
        "src_ip": _ip(data.get("srcip") or data.get("src_ip")),
        "dst_ip": _ip(data.get("dstip") or data.get("dst_ip")),
        "description": rule.get("description", ""),
        "timestamp": src.get("timestamp"),
        "criteria": f"Règle Wazuh {rule['id']} (niveau {level}).",
        "evidence": {
            "wazuh_rule_id": rule["id"], "wazuh_level": level,
            "wazuh_groups": rule.get("groups", []),
            "wazuh_mitre": rule.get("mitre"),
            "agent": {"id": agent.get("id"), "name": agent.get("name")},
            "src_port": data.get("srcport"), "dst_port": data.get("dstport"),
            "location": src.get("location"),
            "full_log": str(src.get("full_log", ""))[:500],
        },
        "limitations": ["Alerte issue du SIEM : non revalidée par le Detection Engine local.",
                        "Les correspondances MITRE de Wazuh ne sont pas reprises sans validation."],
    }


def parse_alert_documents(text: str, max_alerts: int = 500) -> tuple[list[dict[str, Any]], int]:
    """Accepte un tableau JSON, une réponse _search, un document unique ou du NDJSON (alerts.json de Wazuh)."""
    text = text.strip()
    docs: list[Any] = []
    try:
        parsed = orjson.loads(text)
        if isinstance(parsed, list):
            docs = parsed
        elif isinstance(parsed, dict) and "hits" in parsed:
            docs = parsed["hits"].get("hits", [])
        else:
            docs = [parsed]
    except orjson.JSONDecodeError:
        for line in text.splitlines():
            line = line.strip()
            if line:
                try:
                    docs.append(orjson.loads(line))
                except orjson.JSONDecodeError:
                    docs.append(None)
    alerts = [a for a in (normalize_alert(d) for d in docs[:max_alerts]) if a]
    return alerts, len(docs[:max_alerts]) - len(alerts)


class WazuhClient:
    def __init__(self, url: str, user: str, password: str, index: str = "wazuh-alerts-*",
                 verify: bool | str = True, timeout: int = 15, session=None):
        self.url = url.rstrip("/")
        self.index = index
        self.verify, self.timeout = verify, timeout
        self.session = session or requests.Session()
        self._auth = (user, password)             # jamais loggé ni retourné

    def _request(self, method: str, path: str, **kw) -> dict:
        try:
            r = self.session.request(method, f"{self.url}{path}", auth=self._auth,
                                     verify=self.verify, timeout=self.timeout, **kw)
        except requests.exceptions.SSLError:
            raise WazuhError("tls_error", "Certificat TLS non valide : renseignez SIEM_CA_CERT (ou SIEM_VERIFY_TLS=false en test).") from None
        except requests.exceptions.Timeout:
            raise WazuhError("timeout", "Délai dépassé en contactant l'Indexer Wazuh.") from None
        except requests.exceptions.ConnectionError:
            raise WazuhError("unreachable", "Indexer Wazuh injoignable (URL, port 9200, réseau).") from None
        if r.status_code in (401, 403):
            raise WazuhError("auth_error", "Authentification refusée par l'Indexer Wazuh.")
        if r.status_code == 404:
            raise WazuhError("index_not_found", f"Index introuvable : {self.index}")
        if r.status_code >= 400:
            raise WazuhError("http_error", f"Erreur HTTP {r.status_code} de l'Indexer Wazuh.")
        try:
            return r.json()
        except ValueError:
            raise WazuhError("bad_response", "Réponse non JSON de l'Indexer Wazuh.") from None

    def ping(self) -> dict[str, Any]:
        info = self._request("GET", "/")
        return {"cluster_name": info.get("cluster_name"), "version": (info.get("version") or {}).get("number")}

    def fetch_alerts(
        self,
        limit: int = 50,
        min_level: int = 3,
        hours: int = 24,
        after_timestamp: str | None = None,
    ) -> list[dict[str, Any]]:
        target = max(1, min(int(limit), 2000))
        page_size = min(target, 200)
        filters: list[dict[str, Any]] = [
            {"range": {"rule.level": {"gte": min_level}}},
        ]
        if after_timestamp:
            filters.append({"range": {"timestamp": {"gt": after_timestamp}}})
        else:
            filters.append({"range": {"timestamp": {"gte": f"now-{max(1, hours)}h"}}})

        results: list[dict[str, Any]] = []
        search_after: list[Any] | None = None

        while len(results) < target:
            body: dict[str, Any] = {
                "size": min(page_size, target - len(results)),
                "sort": [{"timestamp": {"order": "desc"}}],
                "query": {"bool": {"filter": filters}},
            }
            if search_after is not None:
                body["search_after"] = search_after

            data = self._request("POST", f"/{self.index}/_search", json=body)
            hits = (data.get("hits") or {}).get("hits")
            if hits is None:
                raise WazuhError("bad_response", "Réponse _search inattendue.")
            if not hits:
                break

            for hit in hits:
                norm = normalize_alert(hit)
                if norm:
                    results.append(norm)

            if len(hits) < body["size"]:
                break
            last_sort = hits[-1].get("sort")
            if not last_sort:
                break
            search_after = last_sort

        return results[:target]


def client_from_config(cfg) -> "WazuhClient | None":
    """None si Wazuh n'est pas configuré : le Mode B n'en dépend jamais."""
    if not (cfg.SIEM_URL and cfg.SIEM_USER and cfg.SIEM_PASSWORD):
        return None
    verify: bool | str = cfg.SIEM_CA_CERT or cfg.SIEM_VERIFY_TLS
    return WazuhClient(cfg.SIEM_URL, cfg.SIEM_USER, cfg.SIEM_PASSWORD, cfg.SIEM_INDEX, verify, cfg.SIEM_TIMEOUT)