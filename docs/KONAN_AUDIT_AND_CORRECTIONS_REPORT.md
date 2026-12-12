# KONAN : rapport d'audit et de corrections

## 1. État initial du dépôt
- Source : `github.com/lakhmaisszineb/threatHunting`, arbre propre au clonage.
- `main` = `406a84a` ; `llm` = `d5cc55d` (12 commits d'avance sur `main`) ;
  `feature/konan-improvements` = `9f84597`.
- **`konan-ftp-fix` n'est pas sur GitHub** : elle n'a été ni comparée ni modifiée. Le commit FTP
  `e34b060` est présent dans `llm`.
- Les modifications non commitées présentes sur votre ordinateur n'étaient pas visibles.
- Point de retour : `d5cc55d` (`llm`, inchangée).
- Référence avant modification (Python 3.13) : 198 réussis, 1 échoué, 1 ignoré ; build et lint
  frontend réussis ; `npm audit` : 0 vulnérabilité.

## 2. Architecture analysée
Entrées (PCAP/Zeek, alertes, télémétrie stockée, surveillance) → `DetectionEngine` → graphe
LangGraph à cinq agents → adaptateurs LLM/RAG → SQLite → API FastAPI → frontend React.

Relus en détail : agents, graphe, LLM, RAG, preuves, superviseur, API, jobs, surveillance,
affichage LLM. **Couverts seulement par les tests existants, sans relecture approfondie** :
normalisation, ingestion, récepteur Syslog, connecteur Splunk, parsing PCAP, la plupart des pages
du frontend. TShark n'est utilisé nulle part dans le code.

## 3 à 7. Problèmes corrigés

| # | Gravité | Problème | Fichiers | Correction et justification |
|---|---|---|---|---|
| 1 | Critique | Rien n'appelait `rebuild_index` : la recherche E5 ne pouvait jamais servir dans l'application | `rag_hybrid.py`, `scripts/build_rag_index.py` | Script d'indexation explicite |
| 2 | Élevée | Prompt superviseur coupé à 18 000 caractères : conclusion, confiance et MITRE disparaissaient sur les gros rapports | `llm.py` | JSON compact, conclusions en premier |
| 3 | Élevée | Alerte sans aucun événement : « comportements soutenus par les événements », confiance moyenne | `supervisor.py` | Confiance `low`, absence de preuve explicitée |
| 4 | Élevée | Logs Zeek importés par l'API refusés (nom préfixé) | `api/app.py` | Un dossier par envoi |
| 5 | Élevée | Une source pouvait désigner n'importe quelle variable d'environnement et l'envoyer à une URL choisie | `connectors/`, `api/app.py` | Préfixes `SIEM_`, `WAZUH_`, `SPLUNK_`, `THREATHUNT_` seulement |
| 6 | Élevée | Import de fichier ou PCAP : Zeek bloquait toute l'API | `api/app.py` | Exécution dans un thread |
| 7 | Élevée | `reasoning_effort` envoyé à tous les modèles | `llm.py` | Réservé aux modèles de raisonnement (documentation Groq) |
| 8 | Moyenne | Sorties LLM non contrôlées (sources inventées, chaîne découpée en lettres) | `llm.py`, interface | Validation et signalement |
| 9 | Moyenne | Une erreur RAG pouvait faire échouer l'enquête | `llm_integration.py`, `rag_hybrid.py` | Erreurs isolées, repli BM25 |
| 10 | Moyenne | Appels LLM redondants ; aucun arrêt sur clé invalide | `supervisor.py`, `llm_integration.py`, `llm.py` | Un appel superviseur, coupe-circuit |
| 11 | Moyenne | Passages obsolètes ou révoqués jamais supprimés ; index d'un autre modèle réutilisable | `rag_hybrid.py` | Purge et contrôle du modèle |
| 12 | Moyenne | Doublons de passages, identifiants différents selon le mode | `rag_hybrid.py` | Déduplication, identifiants stables |
| 13 | Moyenne | « FTP uploads » ne retournait rien ; ponctuation collée aux termes | `rag_hybrid.py` | Fiche FTP, tokenisation corrigée |
| 14 | Moyenne | Interface inutilisable avec `THREATHUNT_API_KEY` | `vite.config.ts/.js` | Clé ajoutée par le proxy de développement |
| 15 | Moyenne | Deux cycles de surveillance pouvaient se chevaucher | `monitoring.py` | Verrou |
| 16 | Moyenne | Jeton webhook configuré mais absent : vérification ignorée | `api/app.py` | Refus (409) |
| 17 | Faible | Documentation contradictoire avec le code (hachage 384D, modèle Llama, « incrémental ») | `docs/` | Réécriture |
| 18 | Faible | `requirements.txt` dupliqué ; `RAG_AUTO_INDEX` jamais lu ; pytest 8.3.5 vulnérable | configuration | Nettoyage, pytest ≥ 9.0.3 |

**Changement de comportement (point 5)** : une source qui désigne une variable d’un autre préfixe ne la lit plus ; renommez-la dans `.env` et dans la source.

## 8. Tests
- Après corrections : **223 réussis, 0 échoué, 0 ignoré** avec le bundle MITRE présent (dans un
  clone sans ce bundle, un test est ignoré).
- Build et lint frontend réussis. `pip check` sans conflit.
- API réelle + interface : authentification, proxy, enquête sur alerte, PDF, JSON, routes de
  lecture, panne Groq.
- Test modifié : `test_rag_returns_vector_metadata_for_semantic_network_query` attendait le
  libellé `vector` et un champ `embedding_dimensions` qu'aucun code de la branche ne produit. Il
  est renommé et vérifie les libellés réels.

## 9. Identifié mais non corrigé
| Gravité | Problème | Raison / action conseillée |
|---|---|---|
| Élevée | API sans authentification si `THREATHUNT_API_KEY` est vide | Choix de démonstration ; définir la clé, écouter sur `127.0.0.1` |
| Moyenne | Qui accède à l'API peut envoyer les identifiants SIEM/Splunk à l'URL d'une source | Protéger l'API ; une liste d'URL autorisées serait l'étape suivante |
| Moyenne | `data/chroma/` (dont un fichier pickle), `data/investigations/` et le flux IOC sont versionnés | Non retirés pour ne pas supprimer vos données. Après sauvegarde : `git rm -r --cached data/chroma data/investigations` |
| Moyenne | Vulnérabilités signalées sur `chromadb` 1.5.9 et `orjson` 3.13.0, sans version corrigée indiquée par `pip-audit` | ChromaDB est utilisé embarqué : ne pas exposer de serveur Chroma ; surveiller les mises à jour |
| Moyenne | FTP : tout nom contenant `.txt`, `.doc`, `.html`... est « potentiellement sensible » (faux positifs) | Travail FTP préservé ; à décider avec `konan-ftp-fix` |
| Faible | Confiance `medium` possible avec des verdicts non concluants | Comportement voulu et testé ; seule la formulation a été corrigée |
| Faible | `confirmed_findings` est un nom fort pour un signal corroboré | Contrat d'API conservé |

## 10. Limites restantes
- E5 réel et appel Groq réussi **non testés**.
- Zeek, Wazuh, Splunk et VirusTotal réels non testés.
- Pertinence du RAG non évaluée (voir le rapport LLM/RAG).
- En production (sans proxy Vite), la clé API doit être ajoutée par un reverse proxy.

## 11. État final
Le mode déterministe fonctionne sans LLM ni index. Les règles de détection, la corrélation des
preuves et le choix des techniques MITRE sont inchangés.

### Corrigé et testé
2, 3, 4, 5, 7, 8, 9, 10, 11, 12, 13, 18 (tests automatisés) ; 14 (essai réel du proxy).
Le point 1 est testé avec des embeddings factices seulement.

### Corrigé mais non testé
6 (l'import fonctionne, le non-blocage n'a pas été mesuré), 15, 16, bandeau d'avertissement de
l'interface pour les mentions non vérifiées, chargement réel du modèle E5.

### Identifié mais non corrigé
Voir la section 9.

## 12. Git Bundle
- Fichier : `konan-llm-audit-corrections.bundle` (historique complet de la branche).
- Branche : `audit/llm-rag-corrections`. Départ : `d5cc55d`.
- Commits ajoutés : `git log --oneline d5cc55d..audit/llm-rag-corrections`.

```bash
git bundle verify /chemin/konan-llm-audit-corrections.bundle
git fetch /chemin/konan-llm-audit-corrections.bundle audit/llm-rag-corrections:audit/llm-rag-corrections
git diff llm...audit/llm-rag-corrections        # relire
git switch audit/llm-rag-corrections
pip install -r requirements-dev.txt && python -m pytest -q
cd frontend && npm ci && npm run build && cd ..
# appliquer à llm, après validation
git switch llm && git merge --no-ff audit/llm-rag-corrections
```

### À vérifier chez vous (E5 et Groq)
```bash
python scripts/build_rag_index.py     # doit afficher 'status': 'ok'
```
Puis, avec `LLM_ENABLED=true` et votre clé, lancer une enquête : les statuts doivent être
`generated` et les documents marqués `hybrid_rrf`.
