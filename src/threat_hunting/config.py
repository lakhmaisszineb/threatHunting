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

# --- Chemins ---
BASE_DIR = Path(__file__).resolve().parent.parent.parent
DATA_DIR = Path(os.getenv("DATA_DIR", BASE_DIR / "data"))
REPORTS_DIR = DATA_DIR / "reports"
ZEEK_LOGS_DIR = DATA_DIR / "zeek_logs"
PCAPS_DIR = DATA_DIR / "pcaps"

# --- Zeek / PCAP ---
ZEEK_BIN = os.getenv("ZEEK_BIN", "")          # vide = recherche auto (PATH, /opt/zeek/bin)
ZEEK_TIMEOUT = int(os.getenv("ZEEK_TIMEOUT", "300"))
MAX_PCAP_MB = int(os.getenv("MAX_PCAP_MB", "200"))

# --- LLM (optionnel : aucun agent actuel n'en a besoin) ---
GROQ_API_KEY = os.getenv("GROQ_API_KEY") or None
if not GROQ_API_KEY:
    logger.info("GROQ_API_KEY absente : les agents tournent en mode déterministe.")
LLM_MODEL = os.getenv("LLM_MODEL", "llama-3.3-70b-versatile")
LLM_TEMPERATURE = float(os.getenv("LLM_TEMPERATURE", "0.2"))

# --- Noms des agents ---
AGENT_SUPERVISOR = "supervisor"
AGENT_HYPOTHESIS = "hypothesis_agent"
AGENT_NETWORK = "network_agent"
AGENT_IOC_CTI = "ioc_cti_agent"
AGENT_MITRE = "mitre_agent"

# --- SIEM (Mode A, optionnel) ---
SIEM_ENABLED = os.getenv("SIEM_ENABLED", "false").lower() == "true"
SIEM_TYPE = os.getenv("SIEM_TYPE", "wazuh")
SIEM_URL = os.getenv("SIEM_URL", "")
SIEM_USER = os.getenv("SIEM_USER", "")
SIEM_PASSWORD = os.getenv("SIEM_PASSWORD", "")

# --- CTI (optionnel) ---
VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY") or None

MAX_RELATED_EVENTS = 50