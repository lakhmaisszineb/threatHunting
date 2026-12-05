"""Gabarits d'hypothèses pour les règles du Detection Engine (beaconing, DNS, sorties)."""

EXTRA_HYPOTHESES = {
    "possible_host_scan": {
        "title": "L'hôte pourrait effectuer un balayage horizontal sur le réseau",
        "description": (
            "Une même adresse source a contacté un grand nombre d'hôtes distincts dans un court laps de temps. "
            "Cela peut indiquer une découverte réseau ou une propagation latérale, mais aussi un outil d'inventaire."
        ),
        "evidence_to_collect": [
            "La liste des hôtes et ports contactés",
            "Le taux de réussite ou d'échec des connexions",
            "Le rôle connu de la machine source (scanner, supervision, poste utilisateur)",
        ],
    },
    "possible_beaconing": {
        "title": "L'hôte pourrait communiquer périodiquement avec un serveur externe",
        "description": (
            "Des connexions à intervalle régulier vers une même destination ont été observées. "
            "Cela peut indiquer un canal de commande, mais aussi une mise à jour, une supervision ou un heartbeat légitime."
        ),
        "evidence_to_collect": [
            "Le processus ou l'application à l'origine des connexions",
            "La réputation et le rôle de la destination",
            "La régularité des intervalles et les volumes échangés",
        ],
    },
    "possible_dns_tunneling": {
        "title": "Des données pourraient transiter via des requêtes DNS",
        "description": (
            "De nombreux sous-domaines à forte entropie ont été interrogés sous un même domaine. "
            "Cela peut indiquer un tunnel DNS, mais certains CDN et services de télémétrie ont le même profil."
        ),
        "evidence_to_collect": [
            "Le domaine parent et son propriétaire",
            "Les types de requêtes (TXT, NULL) et la taille des réponses",
            "Le processus émettant les requêtes",
        ],
    },
    "suspicious_outbound_port": {
        "title": "L'hôte pourrait utiliser un canal sortant non standard",
        "description": (
            "Une connexion sortante vers un port peu courant a été observée. "
            "Ce signal est faible à lui seul et doit être corrélé à d'autres indices."
        ),
        "evidence_to_collect": ["Le service réellement utilisé sur ce port", "La destination et sa réputation"],
    },
    "possible_data_exfiltration": {
        "title": "Un volume inhabituel de données pourrait quitter le réseau",
        "description": (
            "Un hôte a envoyé beaucoup plus de données qu'il n'en a reçu vers une destination externe. "
            "Cela peut indiquer une exfiltration, mais aussi une sauvegarde ou un upload légitime."
        ),
        "evidence_to_collect": ["La nature des données transférées", "L'autorisation du transfert", "Le destinataire"],
    },
}