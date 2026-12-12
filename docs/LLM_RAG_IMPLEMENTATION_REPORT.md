# Rapport technique : couche LLM et RAG de KONAN

## 1. Architecture

Workflow LangGraph : Hypothèses → Réseau → IOC/CTI → MITRE → Superviseur, avec au plus une
seconde passe (Réseau → MITRE → Superviseur) quand un verdict n'est pas concluant et que des
événements restent à examiner.

Chaque agent est déterministe. `agents/llm_integration.py` l'enveloppe : après le calcul, il
récupère des passages (RAG) puis demande une interprétation au LLM. L'interprétation est
enregistrée dans `llm_explanations` ; elle ne modifie ni preuves, ni verdicts, ni confiance,
ni mappings MITRE. Un échec LLM ou RAG produit un statut et n'interrompt pas l'enquête.

| Statut | Signification |
|---|---|
| `generated` | texte produit |
| `failed` | appel, format ou récupération en échec |
| `unavailable` | LLM désactivé, ou rien à interpréter (aucun IOC, aucun mapping) |

## 2. Fonctionnalités implémentées

### Corpus
- 19 fiches SOC intégrées (`KNOWLEDGE` dans `core/rag_hybrid.py`).
- Bundle STIX MITRE, s'il est téléchargé : techniques, tactiques, groupes, malwares, outils,
  campagnes, composants de données, stratégies de détection, analytiques. Les objets révoqués ou
  dépréciés sont exclus. Les relations STIX ne sont pas indexées.
- **Ni les alertes, ni les PCAP, ni les résultats CTI, ni les enquêtes passées ne sont indexés.**

Mesuré avec ATT&CK 20.1 : 4 402 documents, 6 580 passages.

### Recherche
- BM25 (`rank-bm25`), toujours disponible. Sans index : fiches SOC et techniques du cache MITRE
  (description limitée à 600 caractères).
- Vectorielle (E5 `multilingual-e5-small`, 384 dimensions, préfixes `passage:` / `query:`,
  vecteurs normalisés, ChromaDB en mode embarqué, distance cosinus), **seulement après
  construction de l'index**.
- Fusion RRF : somme de `1/(k + rang)`, `k = RAG_RRF_K` (60). Si une seule recherche répond, ses
  résultats sont utilisés seuls.
- Un résultat par document ; une technique citée par son identifiant (ex. T1048.003) passe en tête.
- Champ `retrieval` : `hybrid_rrf`, `vector_only` ou `bm25_fallback`.
- `relevance` sert au classement. Ce n'est **pas une probabilité**, et son échelle change selon
  le mode de recherche.

### Construction de l'index
```bash
python scripts/download_mitre.py     # optionnel
python scripts/build_rag_index.py    # télécharge E5 au premier lancement
```
Redémarrer l'API ensuite. L'indexation ré-encode tout le corpus (elle n'est pas incrémentale) et
supprime les passages obsolètes. À relancer après une mise à jour MITRE. Pendant une enquête, le
modèle n'est lu que dans le cache local.

### LLM (optionnel)
- Groq via `langchain-groq`. `LLM_ENABLED=true` et `GROQ_API_KEY` (ou `LLM_API_KEY`).
- Défauts : `openai/gpt-oss-120b`, température 0.4, 1000 tokens par agent, 2000 pour le
  superviseur, timeout 30 s, 2 retries. `reasoning_effort` n'est envoyé qu'aux modèles GPT-OSS et
  Qwen.
- Après une erreur 400/401/403/404 ou réseau, les appels sont suspendus 60 s.
- Données envoyées en JSON compact (6 000 caractères par agent, 9 000 pour le superviseur) : au
  delà, des éléments sont omis et signalés dans le JSON.
- Sorties : JSON validé pour les quatre agents ; `knowledge_used` limité aux documents récupérés ;
  `unverified_mentions` liste les IPv4 et techniques citées mais absentes des données. Le rapport
  du superviseur est du texte libre.
- **Les données d'enquête (IP, domaines, noms de fichiers) sont envoyées à Groq** quand le LLM
  est activé.

## 3. Ce qui a été testé

| Élément | Vérification |
|---|---|
| Suite Python | tests automatisés sans réseau ni modèle |
| BM25 | corpus SOC et vrai bundle ATT&CK 20.1 |
| ChromaDB, RRF | vrai ChromaDB avec **embeddings factices** (mécanique seulement) |
| Panne fournisseur | Groq injoignable, API et interface |
| **E5 réel** | **non testé** (HuggingFace inaccessible) |
| **Appel Groq réussi** | **non testé** |

## 4. Limites connues
- La pertinence hybride n'est pas évaluée.
- En BM25 seul, les requêtes anglaises et les fiches françaises se correspondent mal : « data
  exfiltration » ne place pas la fiche SOC dans les 4 premiers ; « network beaconing » ne retrouve
  pas T1071.
- Le contrôle `unverified_mentions` ne couvre ni les domaines, ni les IPv6, ni le sens des phrases.
- Les instructions « données non fiables » réduisent le risque d'injection de prompt sans
  l'éliminer.
- Les quotas Groq (de l'ordre de 8 000 tokens par minute) peuvent faire échouer une partie des
  interprétations.
- Les exports PDF ne contiennent pas les textes LLM.

## 5. Améliorations futures
- Jeu d'évaluation (requête → documents attendus) pour mesurer la pertinence.
- Fiches SOC bilingues.
