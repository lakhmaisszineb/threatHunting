"""RAG hybride persistant : E5, ChromaDB, BM25 et RRF."""

from __future__ import annotations

import json
import logging
import re
import unicodedata

from pathlib import Path
from threading import Lock
from typing import Any

from threat_hunting import config

try:
    import numpy as np
except ImportError:
    np = None

KNOWLEDGE = (
    ('network-port-scan','Reconnaissance de ports','Plusieurs ports ciblés depuis une même source dans une courte fenêtre. Vérifier états S0/REJ, scanner autorisé et inventaire.', ['possible_port_scan','port scan','reconnaissance','service discovery','balayage de ports'], ['T1046','T1595']),
    ('network-host-scan','Balayage horizontal d’hôtes','Un même port testé sur de nombreux hôtes peut indiquer découverte réseau ou mouvement latéral.', ['possible_host_scan','host sweep','horizontal scan','many hosts','balayage horizontal'], ['T1046','T1018']),
    ('network-burst','Rafale de connexions','Volume élevé de connexions en peu de temps. Comparer au rôle de l’hôte et aux usages légitimes.', ['connection_burst','burst','flood','volume de connexions'], []),
    ('network-failed','Connexions échouées','Un fort taux de S0 ou REJ peut venir d’un sondage, d’un service arrêté, d’un pare-feu ou d’une erreur.', ['high_failed_connections','failed connections','rejected','S0','REJ','échec'], ['T1046']),
    ('network-dns-tunnel','Tunneling DNS','Nombreux sous-domaines uniques à forte entropie, requêtes TXT ou NULL; exclure CDN, antivirus et télémétrie.', ['possible_dns_tunneling','dns','tunneling','entropy','TXT','subdomains','NXDOMAIN'], ['T1071.004','T1572']),
    ('network-dga','Domaines générés algorithmiquement','Domaines aléatoires et réponses NXDOMAIN suggèrent un DGA. Corréler avec les connexions suivantes.', ['dga','nxdomain','random domains','algorithm','domaines aléatoires'], ['T1568.002']),
    ('network-beaconing','Beaconing réseau','Connexions périodiques à faible jitter vers une destination externe. Vérifier processus, volumes et réputation.', ['possible_beaconing','beacon','periodic','periodic outbound','regular interval','command and control','C2'], ['T1071','T1573']),
    ('network-exfiltration','Exfiltration de données','Volume sortant supérieur au reçu vers une destination externe. Vérifier sauvegardes et autorisations.', ['possible_data_exfiltration','exfiltration','upload','large upload','data transfer','volume sortant'], ['T1048','T1041','T1567']),
    ('network-odd-port','Port sortant inhabituel','Flux sortant vers un port peu courant. Un port seul ne prouve rien.', ['suspicious_outbound_port','non-standard port','reverse shell','port non standard'], ['T1571']),
    ('network-bruteforce','Force brute sur services','Tentatives répétées SSH, RDP, SMB ou FTP. Rechercher un succès après les échecs.', ['brute force','password spraying','ssh','rdp','authentication failure','repeated failure'], ['T1110']),
    ('network-lateral','Mouvement latéral','Connexions SMB, RDP, WinRM ou SSH inhabituelles entre postes internes.', ['lateral movement','smb','winrm','psexec','remote services','internal workstations'], ['T1021','T1570']),
    ('network-proxy-tor','Proxy, Tor et tunnels','Relais intermédiaires ou nœuds Tor peuvent masquer la destination. Vérifier les usages autorisés.', ['proxy','tor','anonymization','relay'], ['T1090']),
    ('network-tls','Anomalies TLS','Certificat auto-signé, SNI absent ou incohérent, empreinte rare. Corréler périodicité et réputation.', ['tls','ssl','certificate','sni','self-signed','missing SNI'], ['T1573']),
    ('network-http','Trafic HTTP suspect','Téléchargements d’exécutables, User-Agent inhabituel ou POST répétés. Contrôler les hashes.', ['http','user-agent','download','executable','tool transfer'], ['T1105','T1071.001']),
    ('network-ddos','Déni de service','Débit massif, SYN sans réponse ou amplification UDP vers une cible.', ['ddos','dos','syn flood','amplification'], ['T1498','T1499']),
    ('network-arp','Interception réseau local','Réponses ARP, LLMNR ou NBT-NS anormales pouvant indiquer une interception.', ['arp spoofing','llmnr','nbt-ns','man in the middle','poisoning'], ['T1557']),
    ('guide-triage','Triage IDS/SIEM','Vérifier la signature, retrouver les flux associés, chercher les éléments contraires et conclure avec des preuves indépendantes.', ['ids','siem','suricata','wazuh','triage','alert','alerte'], []),
    ('guide-cti','Interprétation CTI','Une recherche CTI n’est pas un verdict. Une absence de correspondance n’innocente pas un IOC.', ['ioc','cti','reputation','threat intelligence','indicator','nothing found'], []),
)



VECTOR_DIMENSIONS = 384

_STOPWORDS = frozenset(
    """
    une des les dans pour avec sur par est pas que qui peut aux vers
    plus mais cette sont the and for from that this are not may
    pourrait observed
    """.split()
)

logger = logging.getLogger(__name__)

_collection = None
_client = None
_embedder = None
_lock = Lock()

_documents_cache = {}


def _tokens(text: Any) -> list[str]:
    """Normalise un texte et extrait ses termes pour BM25."""
    if not isinstance(text, str):
        text = json.dumps(text, sort_keys=True, default=str)

    flat = unicodedata.normalize("NFKD", text.lower())
    flat = flat.encode("ascii", "ignore").decode()

    return [
        word
        for word in re.findall(r"[a-z0-9_.:-]+", flat)
        if len(word) >= 2 and word not in _STOPWORDS
    ]


def _get_embedder():
    """Charge une seule fois le modèle E5 sur CPU."""
    global _embedder

    if _embedder is False:
        return None

    if _embedder is not None:
        return _embedder

    try:
        from sentence_transformers import SentenceTransformer

        model = SentenceTransformer(
            config.RAG_EMBEDDING_MODEL,
            device="cpu",
        )

        dimension = model.get_sentence_embedding_dimension()

        if dimension != config.RAG_EMBEDDING_DIMENSION:
            raise ValueError(
                f"Dimension E5 incorrecte : {dimension}, "
                f"attendu : {config.RAG_EMBEDDING_DIMENSION}"
            )

        _embedder = model
        logger.info(
            "Modèle d'embeddings chargé : %s (%s dimensions)",
            config.RAG_EMBEDDING_MODEL,
            dimension,
        )

        return _embedder

    except Exception:
        _embedder = False
        logger.exception("Impossible de charger le modèle d'embeddings.")
        return None


def _encode_documents(texts: list[str]):
    """Encode les documents avec le préfixe attendu par E5."""
    model = _get_embedder()

    if model is None:
        raise RuntimeError("Modèle d'embeddings indisponible.")

    passages = [f"passage: {text}" for text in texts]

    return model.encode(
        passages,
        normalize_embeddings=True,
        convert_to_numpy=True,
        show_progress_bar=False,
    )


def _encode_query(query: str):
    """Encode une question avec le préfixe query d'E5."""
    model = _get_embedder()

    if model is None:
        return None

    vectors = model.encode(
        [f"query: {query}"],
        normalize_embeddings=True,
        convert_to_numpy=True,
        show_progress_bar=False,
    )

    return vectors[0].tolist()


def _get_collection():
    """Ouvre la collection ChromaDB persistante."""
    global _collection, _client

    if not config.RAG_CHROMA_ENABLED:
        return None

    if _collection is not None:
        return _collection

    try:
        import chromadb

        config.RAG_PERSIST_DIR.mkdir(parents=True, exist_ok=True)

        _client = chromadb.PersistentClient(
            path=str(config.RAG_PERSIST_DIR)
        )

        _collection = _client.get_or_create_collection(
            name=config.RAG_COLLECTION,
            metadata={"hnsw:space": "cosine"},
        )

        return _collection

    except Exception:
        logger.exception("Impossible d'ouvrir la collection ChromaDB.")
        return None


def _chunk_text(text: str) -> list[str]:
    """Découpe le texte en passages de taille limitée."""
    text = str(text).strip()

    if not text:
        return []

    size = max(100, config.RAG_CHUNK_SIZE)
    overlap = min(config.RAG_CHUNK_OVERLAP, size // 2)

    chunks = []
    start = 0

    while start < len(text):
        end = min(start + size, len(text))

        if end < len(text):
            boundary = text.rfind(" ", start, end)

            if boundary > start + size // 2:
                end = boundary

        chunk = text[start:end].strip()

        if chunk:
            chunks.append(chunk)

        if end >= len(text):
            break

        start = max(start + 1, end - overlap)

    return chunks


def _build_documents() -> list[dict[str, Any]]:
    """Construit le corpus SOC et MITRE à indexer."""
    documents = []

    for ident, title, text, tags, mitre in KNOWLEDGE:
        content = (
            f"{title}\n{text}\n"
            f"Tags: {' '.join(tags)}\n"
            f"MITRE: {' '.join(mitre)}"
        )

        documents.append({
            "id": f"soc::{ident}",
            "title": title,
            "text": content,
            "source": "KONAN built-in SOC knowledge",
            "source_type": "soc",
            "document_type": "soc_playbook",
            "language": "fr",
            "technique_id": ",".join(mitre),
            "stix_type": "",
            "url": "",
        })

    stix_path = Path(config.MITRE_STIX_PATH)

    if stix_path.exists():
        with stix_path.open("r", encoding="utf-8") as file:
            bundle = json.load(file)

        allowed_types = {
            "attack-pattern",
            "x-mitre-tactic",
            "intrusion-set",
            "malware",
            "tool",
            "campaign",
            "x-mitre-data-source",
            "x-mitre-data-component",
            "x-mitre-detection-strategy",
            "x-mitre-analytic",
        }

        for obj in bundle.get("objects", []):
            if obj.get("type") not in allowed_types:
                continue

            if obj.get("revoked") or obj.get("x_mitre_deprecated"):
                continue

            external_ref = next(
                (
                    ref
                    for ref in obj.get("external_references", [])
                    if ref.get("source_name") == "mitre-attack"
                ),
                {},
            )

            technique_id = external_ref.get("external_id", "")
            title = obj.get("name") or technique_id or obj["type"]

            description = obj.get("description") or ""

            tactics = [
                phase.get("phase_name", "")
                for phase in obj.get("kill_chain_phases", [])
                if phase.get("phase_name")
            ]

            platforms = obj.get("x_mitre_platforms", [])

            content = (
                f"{title}\n"
                f"{technique_id}\n"
                f"{description}\n"
                f"Tactics: {' '.join(tactics)}\n"
                f"Platforms: {' '.join(platforms)}"
            )

            documents.append({
                "id": f"mitre::{obj.get('id', technique_id or title)}",
                "title": title,
                "text": content,
                "source": "MITRE ATT&CK Enterprise STIX",
                "source_type": "mitre",
                "document_type": obj.get("type", "stix"),
                "language": "en",
                "technique_id": technique_id,
                "stix_type": obj.get("type", ""),
                "url": external_ref.get("url", ""),
            })

    return documents


def _prepare_chunks(documents: list[dict[str, Any]]):
    """Prépare les textes et leurs métadonnées pour ChromaDB."""
    ids = []
    texts = []
    metadatas = []

    for document in documents:
        chunks = _chunk_text(document["text"])

        for index, chunk in enumerate(chunks):
            chunk_id = (
                f"{document['id']}::chunk::{index}"
            )

            ids.append(chunk_id)
            texts.append(chunk)

            metadata = {
                key: str(value)[:500]
                for key, value in document.items()
                if key not in {"id", "text"}
            }

            metadata["chunk_id"] = str(index)
            metadatas.append(metadata)

    return ids, texts, metadatas


def rebuild_index(force: bool = False) -> dict[str, Any]:
    """
    Construit l'index vectoriel E5 dans ChromaDB.

    force est conservé pour compatibilité avec les anciens appels.
    La nouvelle collection doit être utilisée pour éviter de mélanger
    les anciens vecteurs hash avec les embeddings E5.
    """
    collection = _get_collection()

    if collection is None:
        return {
            "status": "unavailable",
            "indexed": 0,
            "reason": "ChromaDB indisponible ou désactivé",
        }

    if _get_embedder() is None:
        return {
            "status": "error",
            "indexed": 0,
            "reason": "Modèle d'embeddings indisponible",
        }

    try:
        documents = _build_documents()
        ids, texts, metadatas = _prepare_chunks(documents)

        if not ids:
            return {
                "status": "ok",
                "indexed": 0,
                "total": 0,
            }

        batch_size = 64
        indexed = 0

        with _lock:
            for start in range(0, len(ids), batch_size):
                end = start + batch_size

                batch_ids = ids[start:end]
                batch_texts = texts[start:end]
                batch_metadata = metadatas[start:end]

                embeddings = _encode_documents(batch_texts)

                collection.upsert(
                    ids=batch_ids,
                    documents=batch_texts,
                    embeddings=embeddings.tolist(),
                    metadatas=batch_metadata,
                )

                indexed += len(batch_ids)
        _documents_cache.clear()

        return {
            "status": "ok",
            "indexed": indexed,
            "total": len(ids),
            "collection": config.RAG_COLLECTION,
            "embedding_model": config.RAG_EMBEDDING_MODEL,
        }

    except Exception:
        logger.exception("Échec de la construction de l'index RAG.")

        return {
            "status": "error",
            "indexed": 0,
            "reason": "Échec de l'indexation. Consulter les logs.",
        }


def _metadata_filter(document_types: list[str] | None):
    """Construit le filtre ChromaDB."""
    if not document_types:
        return None

    return {
        "document_type": {
            "$in": document_types
        }
    }


def _get_indexed_documents(collection, where):
    """Récupère toutes les pages ChromaDB pour alimenter BM25."""

    cache_key = (
        id(collection),
        collection.count(),
        json.dumps(where or {}, sort_keys=True),
    )

    if cache_key in _documents_cache:
        return _documents_cache[cache_key]

    results = []
    offset = 0
    batch_size = 500

    while offset < cache_key[1]:
        limit = min(batch_size, cache_key[1] - offset)

        kwargs = {
            "limit": limit,
            "offset": offset,
            "include": ["documents", "metadatas"],
        }

        if where:
            kwargs["where"] = where

        data = collection.get(**kwargs)

        ids = data.get("ids") or []
        texts = data.get("documents") or []
        metadatas = data.get("metadatas") or []

        if not ids:
            break

        for ident, text, metadata in zip(ids, texts, metadatas):
            metadata = metadata or {}

            results.append({
                "id": ident,
                "title": metadata.get("title", ident),
                "text": text or "",
                "source": metadata.get("source", ""),
                "source_type": metadata.get("source_type", ""),
                "document_type": metadata.get("document_type", ""),
                "technique_id": metadata.get("technique_id", ""),
                "url": metadata.get("url", ""),
                "language": metadata.get("language", ""),
                "metadata": metadata,
            })

        offset += len(ids)

        if len(ids) < limit:
            break

    _documents_cache[cache_key] = results

    return results

def _fallback_documents(
    mitre_index: dict[str, dict[str, Any]] | None,
    document_types: list[str] | None,
):
    """Corpus lexical utilisable même si ChromaDB est indisponible."""
    documents = []

    for ident, title, text, tags, mitre in KNOWLEDGE:
        item = {
            "id": ident,
            "title": title,
            "text": f"{text} {' '.join(tags)} {' '.join(mitre)}",
            "source": "KONAN built-in SOC knowledge",
            "source_type": "soc",
            "document_type": "soc_playbook",
            "technique_id": ",".join(mitre),
            "url": "",
        }

        documents.append(item)

    for tid, entry in (mitre_index or {}).items():
        documents.append({
            "id": f"mitre::{tid}",
            "title": entry.get("name") or tid,
            "text": str(entry.get("description") or ""),
            "source": "MITRE ATT&CK Enterprise STIX",
            "source_type": "mitre",
            "document_type": "attack-pattern",
            "technique_id": tid,
            "url": entry.get("url", ""),
        })

    if document_types:
        allowed = set(document_types)
        documents = [
            item
            for item in documents
            if item["document_type"] in allowed
        ]

    return documents


def _bm25_search(
    query: str,
    documents: list[dict[str, Any]],
    limit: int,
):
    """Recherche lexicale BM25 avec rank-bm25."""
    if not documents:
        return []

    from rank_bm25 import BM25Okapi

    corpus = [
        _tokens(
            f"{item['title']} {item['text']} "
            f"{item.get('technique_id', '')}"
        )
        for item in documents
    ]

    query_tokens = _tokens(query)

    if not query_tokens:
        return []

    model = BM25Okapi(corpus)
    scores = model.get_scores(query_tokens)

    ranked = sorted(
        zip(scores, documents),
        key=lambda pair: (-float(pair[0]), str(pair[1]["id"])),
    )

    positive_results = [
        (dict(item), float(score))
        for score, item in ranked
        if score > 0
    ]

    if positive_results:
        return positive_results[:limit]

    # BM25 peut produire des scores non positifs sur un petit corpus.
    # On conserve alors les documents ayant des termes en commun.
    matched_results = []

    for score, item in ranked:
        document_tokens = set(
            _tokens(
                f"{item['title']} {item['text']} "
                f"{item.get('technique_id', '')}"
            )
        )

        overlap = len(set(query_tokens) & document_tokens)

        if overlap:
            matched_results.append(
                (dict(item), float(overlap))
            )

    return matched_results[:limit]


def _vector_search(
    query: str,
    collection,
    where,
    limit: int,
):
    """Recherche sémantique réelle dans ChromaDB."""
    embedding = _encode_query(query)

    if embedding is None or collection.count() == 0:
        return []

    kwargs = {
        "query_embeddings": [embedding],
        "n_results": min(limit, collection.count()),
        "include": ["documents", "metadatas", "distances"],
    }

    if where:
        kwargs["where"] = where

    result = collection.query(**kwargs)

    ids = (result.get("ids") or [[]])[0]
    texts = (result.get("documents") or [[]])[0]
    metadatas = (result.get("metadatas") or [[]])[0]
    distances = (result.get("distances") or [[]])[0]

    hits = []

    for ident, text, metadata, distance in zip(
        ids, texts, metadatas, distances
    ):
        metadata = metadata or {}

        hits.append({
            "id": ident,
            "title": metadata.get("title", ident),
            "text": text or "",
            "source": metadata.get("source", ""),
            "source_type": metadata.get("source_type", ""),
            "document_type": metadata.get("document_type", ""),
            "technique_id": metadata.get("technique_id", ""),
            "url": metadata.get("url", ""),
            "language": metadata.get("language", ""),
            "vector_distance": float(distance),
        })

    return hits


def _rrf_fusion(
    lexical_hits,
    vector_hits,
    limit: int,
):
    """Fusionne les classements BM25 et vectoriel avec RRF."""

    k = config.RAG_RRF_K
    fused = {}

    for rank, (item, score) in enumerate(lexical_hits, start=1):
        ident = str(item["id"])

        if ident not in fused:
            fused[ident] = {
                **item,
                "rrf_score": 0.0,
                "bm25_rank": None,
                "vector_rank": None,
            }

        fused[ident]["rrf_score"] += 1.0 / (k + rank)
        fused[ident]["bm25_rank"] = rank
        fused[ident]["bm25_score"] = float(score)

    for rank, (item, score) in enumerate(vector_hits, start=1):
        ident = str(item["id"])

        if ident not in fused:
            fused[ident] = {
                **item,
                "rrf_score": 0.0,
                "bm25_rank": None,
                "vector_rank": None,
            }

        fused[ident]["rrf_score"] += 1.0 / (k + rank)
        fused[ident]["vector_rank"] = rank

    ordered = sorted(
        fused.values(),
        key=lambda item: (
            -item["rrf_score"],
            str(item["id"]),
        ),
    )

    return [
        {
            **item,
            "relevance": round(item["rrf_score"], 6),
            "retrieval": "hybrid_rrf",
        }
        for item in ordered[:limit]
    ]



def retrieve_knowledge(
    query: str,
    limit: int = 5,
    mitre_index: dict[str, dict[str, Any]] | None = None,
    agent: str | None = None,
    document_types: list[str] | None = None,
) -> list[dict[str, Any]]:
    """
    Recherche hybride :
    - BM25 sur les documents indexés.
    - Similarité vectorielle avec E5 et ChromaDB.
    - Fusion des classements avec RRF.

    Si une méthode de recherche est indisponible,
    les résultats de l'autre méthode restent utilisables.
    """
    if not query or not query.strip() or limit <= 0:
        return []

    collection = _get_collection()
    where = _metadata_filter(document_types)

    if collection is not None and collection.count() > 0:
        documents = _get_indexed_documents(collection, where)
    else:
        documents = _fallback_documents(
            mitre_index,
            document_types,
        )

    lexical_hits = _bm25_search(
        query,
        documents,
        max(limit, config.RAG_BM25_TOP_K),
    )

    vector_hits = []

    if collection is not None and collection.count() > 0:
        try:
            vector_hits = _vector_search(
                query,
                collection,
                where,
                config.RAG_VECTOR_TOP_K,
            )
        except Exception:
            logger.exception("La recherche vectorielle a échoué.")

    if lexical_hits and vector_hits:
        vector_ranked = [
            (item, item.get("vector_distance", 0.0))
            for item in vector_hits
        ]

        results = _rrf_fusion(
            lexical_hits,
            vector_ranked,
            limit,
        )

    elif vector_hits:
        results = [
            {
                **item,
                "relevance": round(
                    1.0 / (config.RAG_RRF_K + rank),
                    6,
                ),
                "retrieval": "vector_only",
            }
            for rank, item in enumerate(
                vector_hits[:limit],
                start=1,
            )
        ]

    else:
        results = [
            {
                **item,
                "relevance": round(score, 4),
                "retrieval": "bm25_fallback",
            }
            for item, score in lexical_hits[:limit]
        ]

    for item in results:
        item["agent"] = agent

    return results
