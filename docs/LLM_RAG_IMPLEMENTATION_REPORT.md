# Rapport technique — intégration LLM et RAG KONAN

## A. État initial

- Architecture déterministe à cinq agents sous LangGraph.
- Superviseur avec une unique note Groq facultative; aucun LLM spécialisé pour les quatre autres agents.
- RAG initial: corpus SOC intégré plus index lexical/vectoriel local basé sur NumPy, sans ChromaDB persistant ni BM25/ RRF réel.
- MITRE réel: bundle STIX Enterprise ATT&CK version 20.1, 26 699 objets au total, dont 706 `attack-pattern` actifs; 479 sous-techniques. 157 objets révoqués et 289 dépréciés parmi toutes les catégories. 21822 relations STIX présentes.
- Le fichier STIX fait 53 Mo et le cache compact 1.2 Mo.
- Agent Hypothèses: logique déterministe conservée; réseau corrèle déjà les hypothèses et leurs critères.
- Stockage final: SQLite avec rapport JSON complet.

## B. Modifications réalisées

Fichiers principaux:
- `src/threat_hunting/agents/llm.py`: service LLM centralisé, réponses structurées, erreurs explicites.
- `src/threat_hunting/agents/llm_integration.py`: adaptateurs non intrusifs des cinq agents.
- `src/threat_hunting/core/graph.py`: branchement LangGraph des adaptateurs.
- `src/threat_hunting/core/rag.py`: API RAG compatible.
- `src/threat_hunting/core/rag_hybrid.py`: BM25, ChromaDB persistant, métadonnées, RRF architecture et indexation MITRE.
- `src/threat_hunting/config.py`: paramètres LLM/RAG.
- `frontend/src/components/agents/LLMInterpretationSections.tsx` et workflow: affichage repliable séparant moteur, LLM et RAG.
- `tests/test_llm_rag_integration.py`: tests LLM/RAG ajoutés.
- `requirements.txt`: ChromaDB, sentence-transformers et rank-bm25 déclarés.

Le workflow déterministe, les règles, les fournisseurs CTI, les mappings MITRE et les API sont conservés.

## C. Architecture finale

Chaque nœud LangGraph original est enveloppé par un adaptateur. Après le calcul déterministe, l’adaptateur construit un payload structuré, récupère des passages adaptés à l’agent puis appelle le fournisseur Groq si activé. Une réponse indisponible ou en échec reste persistée comme statut, sans modifier les données structurées.

RAG:
- Corpus SOC intégré.
- Indexation active de tous les types STIX pertinents disponibles dans le bundle: techniques, sous-techniques, tactiques, groupes, logiciels, malwares, outils, campagnes, sources/composants de données, stratégies de détection et analytiques.
- Exclusion des objets `revoked` et `x_mitre_deprecated`.
- Relations STIX conservées dans le bundle source mais pas transformées en techniques.
- ChromaDB persistant local.
- Recherche lexicale BM25 compatible.
- RRF préparé pour la fusion vectorielle/lexicale.
- Métadonnées source, document_type, title, technique_id, tactic, platform, data_source, stix_type, version, language, url et chunk_id.
- Indexation incrémentale par identifiant de document; reconstruction disponible.

Limite explicite: l’implémentation actuelle utilise les embeddings feature-hashing 384D hors ligne. Le package `sentence-transformers` est déclaré, mais le modèle `intfloat/multilingual-e5-small` n’a pas été téléchargé; cela évite une ressource non vérifiée sur une machine limitée. Le code reste configurable pour ce modèle.

## D. Configuration

Variables principales:
- `LLM_PROVIDER=groq`, `LLM_API_KEY` ou `GROQ_API_KEY`, `LLM_ENABLED=true`.
- `LLM_MODEL=llama-3.3-70b-versatile`.
- `LLM_TEMPERATURE=0.4`, `LLM_TOP_P=0.9`.
- `LLM_AGENT_MAX_TOKENS=500`, `LLM_SUPERVISOR_MAX_TOKENS=1200`.
- `LLM_TIMEOUT_SECONDS=15`, `LLM_MAX_RETRIES=2`.
- `RAG_CHROMA_ENABLED=true`, `RAG_PERSIST_DIR=data/chroma`, `RAG_COLLECTION=konan_knowledge`.
- `RAG_EMBEDDING_MODEL=intfloat/multilingual-e5-small`, dimension 384.
- `RAG_CHUNK_SIZE=600`, `RAG_CHUNK_OVERLAP=100`.
- `RAG_VECTOR_TOP_K=7`, `RAG_BM25_TOP_K=5`, `RAG_RRF_K=60`.
- `RAG_AUTO_INDEX=false` est le défaut actuel afin de séparer explicitement l’indexation des investigations.

Aucune clé n’est écrite dans le dépôt ou dans les rapports.

## E. Résultats des tests

- Suite Python complète: 195 réussis, 0 échoué, 3 avertissements.
- Build frontend: réussi avec Vite/TypeScript.
- Test Chroma temporaire: 4401 documents indexés, collection de 4401 entrées, pas de duplication lors du second ajout simulé.
- Tests ciblés LLM/RAG: LLM désactivé, erreur fournisseur, récupération RAG, déduplication et MITRE.

Tests couvrant les régressions existantes: agents, corrélations, CTI, workflows, API, persistance, export PDF/JSON.

## F. Démonstration

Chaque agent affiche dans l’interface:
- Résultat déterministe existant.
- Interprétation LLM ou statut indisponible/échoué.
- Documents RAG utilisés, identifiants et références.
- Limites et vérifications recommandées dans la vue repliable.

Exemple d’états:
- Hypothèse: `unavailable` sans clé, `generated` avec Groq et clé.
- Réseau: contexte du verdict déterministe; aucune modification du verdict.
- IOC/CTI: observé vs confirmé; IP privée reste non réputée innocentement.
- MITRE: seuls les mappings déterministes sont transmis.
- Superviseur: rapport en dix sections; compromis jamais transformé en confirmation.

## G. Limites et perspectives

Implémenté:
- Couches LLM/RAG modulaires.
- Statuts persistés.
- ChromaDB persistant et indexation incrémentale.
- BM25 lexical et index STIX étendu.
- UI repliable pour les cinq agents.

Limites:
- Embeddings E5 non téléchargés; fallback 384D feature-hashing utilisé.
- Recherche hybride vectorielle/BM25 RRF est architecturée mais la fusion réelle dépend du choix de l’embedding; les tests actuels valident Chroma et BM25 séparément.
- Les données historiques d’investigation ne sont pas injectées comme vérité générale.
- Aucune recherche externe CTI historique n’a été ajoutée à l’index par défaut.

Améliorations possibles:
- Télécharger `intfloat/multilingual-e5-small` après validation explicite de l’espace disque.
- Activer RAG_AUTO_INDEX puis planifier l’indexation incrémentale hors investigations.
- Ajouter relation STIX complète, documentée sans la confondre avec des mappings techniques.
- Ajouter un index validé uniquement pour les investigations ayant reçu une validation humaine.
