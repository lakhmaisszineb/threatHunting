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
    ('network-ftp','Uploads FTP','Des commandes STOR vers une destination externe montrent un envoi de fichiers sur un protocole non chiffré. Vérifier la connexion de données associée, les codes de réponse, le compte utilisé et l’autorisation du transfert.', ['ftp_external_upload','ftp_multiple_uploads','ftp_sensitive_upload','ftp_cleartext_authentication','FTP','upload','uploads','STOR','PASV','cleartext'], ['T1048.003']),
    ('guide-triage','Triage IDS/SIEM','Vérifier la signature, retrouver les flux associés, chercher les éléments contraires et conclure avec des preuves indépendantes.', ['ids','siem','suricata','wazuh','triage','alert','alerte'], []),
    ('guide-cti','Interprétation CTI','Une recherche CTI n’est pas un verdict. Une absence de correspondance n’innocente pas un IOC.', ['ioc','cti','reputation','threat intelligence','indicator','nothing found'], []),
)



VECTOR_DIMENSIONS = 384

_STOPWORDS = frozenset(
    """
    une des les dans pour avec sur par est pas que qui peut aux vers
    plus mais cette sont the and for from that this are not may
    pourrait observed
    de la le du et en un au ce ou se sa son ces il
    of to in is on an or by be as at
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

    # La ponctuation de fin de phrase ("dns.", "T1048.003.") ne fait pas partie du terme.
    words = (word.strip(".:-_") for word in re.findall(r"[a-z0-9_.:-]+", flat))

    return [
        word
        for word in words
        if len(word) >= 2 and word not in _STOPWORDS
    ]


def _get_embedder(allow_download: bool = False):
    """Charge une seule fois le modèle E5 sur CPU.

    Pendant une investigation, seul le cache local est lu : aucun téléchargement
    ni appel réseau implicite. Le téléchargement est réservé à l'indexation
    explicite (scripts/build_rag_index.py).
    """
    global _embedder

    if _embedder is False and not allow_download:
        return None

    if _embedder:
        return _embedder

    try:
        from sentence_transformers import SentenceTransformer

        model = SentenceTransformer(
            config.RAG_EMBEDDING_MODEL,
            device="cpu",
            local_files_only=not allow_download,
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
            path=str(config.RAG_PERSIST_DIR),
            settings=chromadb.Settings(anonymized_telemetry=False),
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


def _public_id(document: dict[str, Any]) -> str:
    """Identifiant stable d'un document, identique avec ou sans ChromaDB."""
    if document.get("source_type") == "soc":
        return document["id"].removeprefix("soc::")

    if document.get("stix_type") == "attack-pattern" and document.get("technique_id"):
        return f"mitre::{document['technique_id']}"

    return document["id"]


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
            metadata["document_id"] = _public_id(document)
            metadata["embedding_model"] = config.RAG_EMBEDDING_MODEL
            metadatas.append(metadata)

    return ids, texts, metadatas


def rebuild_index(force: bool = False, allow_download: bool = False) -> dict[str, Any]:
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

    if _get_embedder(allow_download) is None:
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

            # Supprimer les passages disparus (technique révoquée, texte raccourci...).
            stale = sorted(set(collection.get(include=[])["ids"]) - set(ids))
            for start in range(0, len(stale), batch_size):
                collection.delete(ids=stale[start:start + batch_size])

        _documents_cache.clear()

        return {
            "status": "ok",
            "indexed": indexed,
            "removed": len(stale),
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


def _parent_document_id(chunk_id: str) -> str:
    """Retrouve l'identifiant public depuis un identifiant de chunk."""
    parent_id = re.sub(r"::chunk::\\d+$", "", str(chunk_id))

    if parent_id.startswith("soc::"):
        return parent_id.removeprefix("soc::")

    return parent_id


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
                "id": metadata.get("document_id") or _parent_document_id(ident),
                "chunk_id": ident,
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
            "id": metadata.get("document_id") or _parent_document_id(ident),
            "chunk_id": ident,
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

    # Les recherches générales privilégient la base de connaissances SOC.
    # L'agent MITRE peut accéder aux deux corpus en passant mitre_index.
    if mitre_index is None:
        soc_filter = {"source_type": "soc"}
        where = (
            {"$and": [where, soc_filter]}
            if where
            else soc_filter
        )

    documents = []

    if collection is not None:
        try:
            if collection.count() > 0:
                documents = _get_indexed_documents(collection, where)
        except Exception:
            logger.exception("Index ChromaDB illisible : repli sur le corpus intégré.")

        models = {(d.get("metadata") or {}).get("embedding_model") for d in documents}
        if models - {None, config.RAG_EMBEDDING_MODEL}:
            logger.warning(
                "Index construit avec un autre modèle d'embeddings : ignoré. "
                "Relancer scripts/build_rag_index.py."
            )
            documents = []

    use_index = bool(documents)

    if not use_index:
        documents = _fallback_documents(mitre_index, document_types)

    # Plusieurs passages d'un même document peuvent sortir : on élargit puis on déduplique.
    depth = max(limit, config.RAG_BM25_TOP_K) * 3

    try:
        lexical_hits = _dedupe_hits(
            _bm25_search(query, documents, depth),
            lambda pair: pair[0]["id"],
        )
    except Exception:
        logger.exception("La recherche BM25 a échoué.")
        lexical_hits = []

    vector_hits = []

    if use_index:
        try:
            vector_hits = _dedupe_hits(
                _vector_search(
                    query,
                    collection,
                    where,
                    max(limit, config.RAG_VECTOR_TOP_K) * 3,
                ),
                lambda item: item["id"],
            )
        except Exception:
            logger.exception("La recherche vectorielle a échoué.")

    # Une technique citée par son identifiant doit sortir en premier.
    cited = set(re.findall(r"\bT\d{4}(?:\.\d{3})?\b", query.upper()))
    pool = max(limit, len(lexical_hits), len(vector_hits))

    if lexical_hits and vector_hits:
        results = _rrf_fusion(
            lexical_hits,
            [(item, item.get("vector_distance", 0.0)) for item in vector_hits],
            pool,
        )

    elif vector_hits:
        results = [
            {
                **item,
                "relevance": round(1.0 / (config.RAG_RRF_K + rank), 6),
                "retrieval": "vector_only",
            }
            for rank, item in enumerate(vector_hits, start=1)
        ]

    else:
        results = [
            {
                **item,
                "relevance": round(score, 4),
                "retrieval": "bm25_fallback",
            }
            for item, score in lexical_hits
        ]

    if cited:
        results.sort(key=lambda item: item.get("technique_id") not in cited)

    results = results[:limit]

    for item in results:
        item["agent"] = agent

    return results


def _dedupe_hits(hits: list, key) -> list:
    """Conserve le meilleur passage de chaque document, dans l'ordre du classement."""
    seen = set()
    unique = []

    for hit in hits:
        ident = key(hit)

        if ident not in seen:
            seen.add(ident)
            unique.append(hit)

    return unique
