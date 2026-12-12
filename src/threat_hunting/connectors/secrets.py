"""Lecture des secrets désignés par nom dans la configuration d'une source.

La configuration vient de l'API : sans restriction, on pourrait désigner
n'importe quelle variable (GROQ_API_KEY...) et l'envoyer à une URL choisie.
"""

import os
import re

_ALLOWED = re.compile(r"^(SIEM|WAZUH|SPLUNK|THREATHUNT)_[A-Z0-9_]+$")


def source_secret(name: object) -> str:
    """Valeur de la variable si son nom est autorisé, sinon chaîne vide."""
    name = str(name or "")
    if name == "THREATHUNT_API_KEY" or not _ALLOWED.fullmatch(name):
        return ""
    return os.getenv(name, "")
