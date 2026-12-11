"""
Configuration centralisée du projet.
Tout ce qui peut changer (clés, chemins, seuils...) se trouve ici.
"""

import logging
import os
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()
logger = logging.getLogger(__name__)

#  Chemins 
BASE_DIR = Path(__file__).resolve().parent.parent.parent
DATA_DIR = Path(os.getenv("DATA_DIR", BASE_DIR / "data"))
REPORTS_DIR = DATA_DIR / "reports"
ZEEK_LOGS_DIR = DATA_DIR / "zeek_logs"
PCAPS_DIR = DATA_DIR / "pcaps"

#  Zeek / PCAP 
ZEEK_BIN = os.getenv("ZEEK_BIN", "")          # vide = recherche auto (PATH, /opt/zeek/bin)
ZEEK_TIMEOUT = int(os.getenv("ZEEK_TIMEOUT", "300"))
MAX_PCAP_MB = int(os.getenv("MAX_PCAP_MB", "200"))

#  LLM (optionnel : désactivé par défaut tant que LLM_ENABLED != true)
LLM_PROVIDER = os.getenv("LLM_PROVIDER", "groq").strip().lower()

GROQ_API_KEY = os.getenv("GROQ_API_KEY") or None
LLM_API_KEY = os.getenv("LLM_API_KEY") or GROQ_API_KEY

LLM_BASE_URL = os.getenv("LLM_BASE_URL", "").strip() or None
LLM_ENABLED = os.getenv("LLM_ENABLED", "false").lower() == "true"

# GPT-OSS 120B par défaut pour Groq
LLM_MODEL = os.getenv("LLM_MODEL", "openai/gpt-oss-120b")

LLM_TEMPERATURE = float(os.getenv("LLM_TEMPERATURE", "0.4"))
LLM_MAX_TOKENS = int(os.getenv("LLM_MAX_TOKENS", "1200"))
LLM_AGENT_MAX_TOKENS = int(os.getenv("LLM_AGENT_MAX_TOKENS", "500"))
LLM_SUPERVISOR_MAX_TOKENS = int(os.getenv("LLM_SUPERVISOR_MAX_TOKENS", "1200"))
LLM_TIMEOUT_SECONDS = float(os.getenv("LLM_TIMEOUT_SECONDS", "30"))
LLM_MAX_RETRIES = int(os.getenv("LLM_MAX_RETRIES", "2"))

if not (LLM_API_KEY and LLM_ENABLED):
    logger.info("LLM externe désactivé : les agents tournent en mode déterministe.")


LLM_REASONING_EFFORT = os.getenv(
    "LLM_REASONING_EFFORT",
    "low",
)

# RAG hybride persistant
RAG_CHROMA_ENABLED = os.getenv("RAG_CHROMA_ENABLED", "true").lower() == "true"

RAG_PERSIST_DIR = Path(
    os.getenv("RAG_PERSIST_DIR", DATA_DIR / "chroma")
)

# Nouvelle collection : embeddings E5, pas les anciens vecteurs hash.
RAG_COLLECTION = os.getenv(
    "RAG_COLLECTION",
    "konan_knowledge_e5_v2",
)

RAG_EMBEDDING_MODEL = os.getenv(
    "RAG_EMBEDDING_MODEL",
    "intfloat/multilingual-e5-small",
)

RAG_EMBEDDING_DIMENSION = int(
    os.getenv("RAG_EMBEDDING_DIMENSION", "384")
)

RAG_CHUNK_SIZE = int(os.getenv("RAG_CHUNK_SIZE", "600"))
RAG_CHUNK_OVERLAP = int(os.getenv("RAG_CHUNK_OVERLAP", "100"))

RAG_VECTOR_TOP_K = int(os.getenv("RAG_VECTOR_TOP_K", "7"))
RAG_BM25_TOP_K = int(os.getenv("RAG_BM25_TOP_K", "7"))
RAG_RRF_K = int(os.getenv("RAG_RRF_K", "60"))

# Construction explicite de l'index, pas de téléchargement au démarrage.
RAG_AUTO_INDEX = os.getenv("RAG_AUTO_INDEX", "false").lower() == "true"


#  Noms des agents 
AGENT_SUPERVISOR = "supervisor"
AGENT_HYPOTHESIS = "hypothesis_agent"
AGENT_NETWORK = "network_agent"
AGENT_IOC_CTI = "ioc_cti_agent"
AGENT_MITRE = "mitre_agent"

#  SIEM (Mode A, optionnel) 
SIEM_ENABLED = os.getenv("SIEM_ENABLED", "false").lower() == "true"
SIEM_TYPE = os.getenv("SIEM_TYPE", "wazuh")
SIEM_URL = os.getenv("SIEM_URL", "")
SIEM_USER = os.getenv("SIEM_USER", "")
SIEM_PASSWORD = os.getenv("SIEM_PASSWORD", "")

#  CTI (optionnel) 
VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY") or None
THREATFOX_API_KEY = os.getenv("THREATFOX_API_KEY") or None
CTI_ENABLE_THREATFOX = os.getenv("CTI_ENABLE_THREATFOX", "false").lower() == "true"
LOCAL_IOC_DIR = Path(os.getenv("LOCAL_IOC_DIR", DATA_DIR / "ioc_feeds"))

MAX_RELATED_EVENTS = 50


#  MITRE ATT&CK  
MITRE_STIX_PATH = Path(os.getenv("MITRE_STIX_PATH", DATA_DIR / "mitre" / "enterprise-attack.json"))

#  CTI  
CTI_MAX_LOOKUPS = int(os.getenv("CTI_MAX_LOOKUPS", "10"))      # IOC enrichis par investigation
CTI_TIMEOUT = int(os.getenv("CTI_TIMEOUT", "10"))
VT_MIN_INTERVAL = float(os.getenv("VT_MIN_INTERVAL", "15"))


#  Wazuh Indexer (Mode A, Phase 3) 
# Les alertes Wazuh sont stockées dans l'Indexer (port 9200, index wazuh-alerts-*), pas dans l'API manager (55000).
SIEM_INDEX = os.getenv("SIEM_INDEX", "wazuh-alerts-*")
SIEM_VERIFY_TLS = os.getenv("SIEM_VERIFY_TLS", "true").lower() != "false"
SIEM_CA_CERT = os.getenv("SIEM_CA_CERT", "")      # chemin d'un certificat CA (certificat auto-signé)
SIEM_TIMEOUT = int(os.getenv("SIEM_TIMEOUT", "15"))

#  API (Phase 3) 
CORS_ORIGINS = [o.strip() for o in os.getenv("CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(",") if o.strip()]
MAX_WORKERS = int(os.getenv("MAX_WORKERS", "2"))    # 4 req/min en offre gratuite
API_KEY = os.getenv("THREATHUNT_API_KEY") or None

#  Surveillance continue et rétention 
MONITORING_ENABLED = os.getenv("MONITORING_ENABLED", "false").lower() == "true"
MONITORING_INTERVAL_SECONDS = int(os.getenv("MONITORING_INTERVAL_SECONDS", "60"))
RETENTION_DAYS = int(os.getenv("RETENTION_DAYS", "30"))
