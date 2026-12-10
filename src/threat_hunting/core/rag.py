"""RAG local léger partagé par les agents.

Sans dépendance vectorielle lourde : classement lexical BM25 déterministe sur les connaissances
MITRE locales et un petit corpus réseau/SOC intégré. Les résultats restent liés aux
preuves disponibles et peuvent être désactivés sans affecter le workflow.
"""

from __future__ import annotations

import json
import hashlib
import math
import re
import unicodedata
from collections import Counter
from typing import Any

try:
    import numpy as np
except ImportError:  # pragma: no cover - optional fallback for minimal installs
    np = None


KNOWLEDGE = tuple(
    {"id": i, "title": t, "text": x, "tags": g, "mitre": m,
     "references": [f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/" for tid in m]}
    for i, t, x, g, m in (
        ('network-port-scan', 'Reconnaissance de ports', 'Plusieurs ports ciblés depuis une même source dans une courte fenêtre. Vérifier états S0/REJ, scanner autorisé, supervision et inventaire.', ['possible_port_scan', 'port scan', 'reconnaissance', 'service discovery', 'balayage de ports'], ['T1046', 'T1595']),
        ('network-host-scan', "Balayage horizontal d'hôtes", "Un même port ou service testé sur de nombreux hôtes : découverte réseau ou propagation latérale. Vérifier outils d'inventaire et de supervision.", ['possible_host_scan', 'host sweep', 'horizontal scan', 'balayage horizontal'], ['T1046', 'T1018']),
        ('network-burst', 'Rafale de connexions', "Volume élevé de connexions en peu de temps. Comparer au rôle de l'hôte : proxy, serveur, résolveur ou client légitime très actif.", ['connection_burst', 'burst', 'flood', 'volume de connexions'], []),
        ('network-failed', 'Connexions échouées', "Un fort taux de S0 ou REJ peut venir d'un sondage, d'un service arrêté, d'un pare-feu ou d'une erreur de configuration. Regarder la dispersion des cibles.", ['high_failed_connections', 'failed connections', 'rejected', 'S0', 'REJ', 'échec'], ['T1046']),
        ('network-dns-tunnel', 'Tunneling DNS', 'Nombreux sous-domaines uniques à forte entropie, requêtes TXT ou NULL. Exclure CDN, antivirus et télémétrie, vérifier le résolveur.', ['possible_dns_tunneling', 'dns', 'tunneling', 'entropy', 'TXT'], ['T1071.004', 'T1572']),
        ('network-dga', 'Domaines générés algorithmiquement', 'Beaucoup de domaines parents aléatoires et de réponses NXDOMAIN suggèrent un DGA. Corréler avec les connexions qui suivent une résolution réussie.', ['dga', 'nxdomain', 'random domains', 'domaines aléatoires'], ['T1568.002']),
        ('network-beaconing', 'Beaconing réseau', 'Connexions périodiques à faible jitter vers une destination externe. Vérifier processus, volumes, réputation ; mises à jour et heartbeats sont aussi périodiques.', ['possible_beaconing', 'beacon', 'periodic', 'command and control', 'C2', 'intervalles réguliers'], ['T1071', 'T1573']),
        ('network-exfiltration', 'Exfiltration de données', 'Volume envoyé très supérieur au volume reçu vers une destination externe. Vérifier sauvegardes, synchronisation cloud et autorisation métier.', ['possible_data_exfiltration', 'exfiltration', 'upload', 'data transfer', 'volume sortant'], ['T1048', 'T1041', 'T1567']),
        ('network-odd-port', 'Port sortant inhabituel', 'Flux sortant vers 4444, 1337, 6667 ou 9001. Un port seul ne prouve rien : identifier le protocole réel et la destination.', ['suspicious_outbound_port', 'non-standard port', 'reverse shell', 'port non standard'], ['T1571']),
        ('network-bruteforce', "Force brute sur services d'authentification", "Tentatives répétées sur SSH, RDP, SMB ou FTP. Rechercher un succès après les échecs dans les journaux d'authentification.", ['brute force', 'password spraying', 'ssh', 'rdp', 'authentication failure', 'mot de passe'], ['T1110']),
        ('network-lateral', 'Mouvement latéral', 'Connexions SMB, RDP, WinRM ou SSH inhabituelles entre postes internes. Vérifier le compte utilisé et la chronologie.', ['lateral movement', 'smb', 'winrm', 'psexec', 'remote services', 'mouvement latéral'], ['T1021', 'T1570']),
        ('network-proxy-tor', 'Proxy, Tor et tunnels', "Relais intermédiaires ou nœuds Tor masquant la destination. Vérifier VPN d'entreprise et proxys autorisés.", ['proxy', 'tor', 'anonymization', 'relay'], ['T1090']),
        ('network-tls', 'Anomalies TLS', 'Certificat auto-signé, SNI absent ou incohérent, empreinte rare. À corréler avec la périodicité et la réputation.', ['tls', 'ssl', 'certificate', 'sni', 'certificat auto-signé'], ['T1573']),
        ('network-http', "Trafic HTTP suspect et transfert d'outils", "Téléchargement d'exécutables, User-Agent inhabituel, POST répétés. Contrôler les hashes des fichiers transférés.", ['http', 'user-agent', 'download', 'executable', 'tool transfer'], ['T1105', 'T1071.001']),
        ('network-ddos', 'Déni de service', 'Débit ou nombre de connexions massif vers une cible, souvent multi-sources, SYN sans réponse ou amplification UDP.', ['ddos', 'dos', 'syn flood', 'amplification'], ['T1498', 'T1499']),
        ('network-arp', 'Interception sur le réseau local', 'Réponses ARP, LLMNR ou NBT-NS anormales pouvant indiquer une interception.', ['arp spoofing', 'llmnr', 'nbt-ns', 'man in the middle', 'poisoning'], ['T1557']),
        ('guide-triage', "Méthode de triage d'une alerte IDS/SIEM", "Vérifier la signature, retrouver les flux correspondants, chercher les éléments contraires et ne conclure qu'avec des preuves indépendantes.", ['ids', 'siem', 'suricata', 'wazuh', 'triage', 'alert', 'alerte'], []),
        ('guide-cti', 'Interprétation de la CTI', "Un résultat de recherche n'est pas un verdict. Une absence de correspondance n'innocente pas ; les IP partagées et les anciens indicateurs donnent des faux positifs.", ['ioc', 'cti', 'reputation', 'threat intelligence', 'indicator'], []),
    )
)

_STOPWORDS = frozenset(
    "une des les dans pour avec sur par est pas que qui peut aux vers plus mais cette sont "
    "the and for with from that this are not may pourrait observe observed comportement".split()
)


def _tokens(text: Any) -> list[str]:
    if not isinstance(text, str):
        text = json.dumps(text, sort_keys=True, default=str)
    flat = unicodedata.normalize("NFKD", text.lower()).encode("ascii", "ignore").decode()
    words = (w.strip(".:-") for w in re.findall(r"[a-z0-9_.:-]+", flat))
    return [w for w in words if len(w) >= 2 and w not in _STOPWORDS]


VECTOR_DIMENSIONS = 384


def _embedding(text: Any):
    """Create a small local embedding without downloading a model.

    This is a feature-hashing embedding: deterministic, offline, bounded in RAM,
    and suitable for the small built-in SOC corpus. It is deliberately isolated
    behind this function so a sentence-transformers model can be plugged in later.
    """
    if np is None:
        return None
    vector = np.zeros(VECTOR_DIMENSIONS, dtype=np.float32)
    tokens = _tokens(text)
    for token in tokens:
        digest = hashlib.blake2b(token.encode(), digest_size=8).digest()
        index = int.from_bytes(digest[:4], "big") % VECTOR_DIMENSIONS
        sign = 1.0 if digest[4] & 1 else -1.0
        vector[index] += sign
    for left, right in zip(tokens, tokens[1:]):
        digest = hashlib.blake2b(f"{left}:{right}".encode(), digest_size=8).digest()
        index = int.from_bytes(digest[:4], "big") % VECTOR_DIMENSIONS
        vector[index] += 0.5 if digest[4] & 1 else -0.5
    norm = np.linalg.norm(vector)
    return vector / norm if norm else vector


def _vector_retrieve(query: str, candidates: list[dict[str, Any]], limit: int) -> list[dict[str, Any]]:
    if np is None:
        return []
    query_vector = _embedding(query)
    if query_vector is None or not np.any(query_vector):
        return []
    scored = []
    query_tokens = set(_tokens(query))
    for item in candidates:
        text = f"{item['id']} {item['title']} {item['text']} {' '.join(map(str, item.get('tags', [])))}"
        vector = _embedding(text)
        score = float(np.dot(query_vector, vector)) if vector is not None else 0.0
        # Exact rule/IOC labels are high-confidence evidence and must outrank
        # hash collisions or broad semantic neighbours.
        exact = query_tokens & set(_tokens(f"{item['id']} {' '.join(map(str, item.get('tags', [])))}"))
        score += 0.75 * len(exact)
        if score > 0:
            scored.append((score, item))
    scored.sort(key=lambda pair: (-pair[0], pair[1]["id"]))
    return [dict(item, relevance=round(score, 3), retrieval="vector", embedding_dimensions=VECTOR_DIMENSIONS)
            for score, item in scored[:limit]]


def retrieve_knowledge(query: str, limit: int = 5, mitre_index: dict[str, dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """Semantic local vector retrieval with deterministic BM25 fallback.

    The vector path has no network/model download requirement and is bounded to
    384 dimensions. BM25 remains available when NumPy is absent or vectors have
    no usable signal, preserving offline operation and backwards compatibility.
    """
    candidates: list[dict[str, Any]] = list(KNOWLEDGE)
    for tid, entry in (mitre_index or {}).items():
        candidates.append({
            "id": tid,
            "title": entry.get("name") or tid,
            "text": str(entry.get("description") or "")[:800],
            "tags": entry.get("tactics", []),
            "url": entry.get("url"),
            "references": [entry["url"]] if entry.get("url") else [],
        })

    vector_results = _vector_retrieve(query, candidates, limit)
    if vector_results:
        return vector_results

    docs = [
        Counter(_tokens(f"{c['id']} {c['title']} {c['text']}") + 3 * _tokens(" ".join(map(str, c.get("tags", [])))))
        for c in candidates
    ]
    terms = set(_tokens(query))
    if not terms or not docs:
        return []
    average = sum(sum(d.values()) for d in docs) / len(docs)
    scored = []
    for item, doc in zip(candidates, docs):
        length = sum(doc.values())
        score = 0.0
        for term in terms & doc.keys():
            frequency = sum(term in d for d in docs)
            idf = math.log(1 + (len(docs) - frequency + 0.5) / (frequency + 0.5))
            score += idf * doc[term] * 2.2 / (doc[term] + 1.2 * (0.25 + 0.75 * length / average))
        if score:
            scored.append((score, item))

    scored.sort(key=lambda pair: (-pair[0], pair[1]["id"]))
    return [dict(item, relevance=round(score, 3), retrieval="bm25") for score, item in scored[:limit]]
