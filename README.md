# Argos, copilote SOC (soc-copilot)

Argos aide un analyste SOC à investiguer une alerte. Il importe des journaux Windows et Sysmon, les passe au crible de règles Sigma, retient les événements les plus parlants et demande à un LLM un rapport d'incident structuré : verdict, techniques ATT&CK, preuves, chronologie, actions de réponse. Chaque preuve citée est vérifiée contre les journaux.

Le projet compare deux modes sur les mêmes cas : **A, le LLM seul**, et **B, le LLM augmenté par un RAG** sur une base documentaire cyber (MITRE ATT&CK, règles Sigma, playbooks CISA). La question de recherche est de savoir si le RAG améliore le rapport, et de combien.

## Architecture

```mermaid
flowchart LR
    subgraph Entrée
        F["Journaux EVTX, JSON, CSV, zip"]
    end
    subgraph Backend["Backend FastAPI"]
        P["Parsers et normalisation ECS<br/>anonymisation"] --> S["Moteur Sigma<br/>(règles compilées en SQL)"]
        S --> SEL["Sélection déterministe<br/>(2 200 tokens au plus)"]
        SEL --> AZ["Analyzer<br/>mode A ou B"]
        R["Retriever<br/>(k extraits)"] -->|mode B| AZ
        AZ --> V["Vérificateur de preuves<br/>graphe d'attaque"]
        V --> API["API REST et flux SSE"]
        EV["Évaluation<br/>métriques, stats, juge"]
    end
    subgraph Stockage
        PG[("PostgreSQL<br/>cas, rapports, cache llm_calls")]
        CH[("ChromaDB<br/>extraits ATT&CK, Sigma, CISA")]
    end
    subgraph LLM["API externes"]
        G["Groq<br/>gpt-oss-120b / 20b"]
        GE["Gemini<br/>embeddings, juge"]
    end
    F --> P
    AZ <--> G
    R <--> CH
    R <--> GE
    AZ --> PG
    EV --> PG
    EV <--> GE
    API --> UI["Argos (React)<br/>investigation, comparaison A/B,<br/>graphe, évaluation"]
```

- **Un seul chemin d'analyse** pour les deux modes (`Analyzer.run`) : même system prompt, même sélection d'événements, mêmes paramètres ; seul le bloc `[CONTEXTE RAG]` diffère.
- **Ce que le LLM ne voit jamais** : noms de fichiers, métadonnées des datasets, tags ATT&CK et titres des règles Sigma. L'analyste voit les alertes Sigma dans l'interface, le LLM non. Un test vérifie qu'aucune de ces informations ne fuit.
- **Cache strict** : chaque appel payant est enregistré dans `llm_calls` ; une requête identique est rejouée sans réseau ni quota (démo comprise).
- **Évaluation reprenable** sur trois corpus (Mordor, EVTX-ATTACK-SAMPLES, cas bénins), avec un juge Gemini à l'aveugle et une calibration humaine.

Services Docker (`docker-compose.yml`, limites mémoire pour une machine de 7,5 Go) : `postgres`, `chromadb`, `backend`, `frontend` (nginx), et en option `pgadmin` et `chromadb-admin` (`make tools`).

## Démarrage rapide

Prérequis : Docker avec Compose v2. Pour développer sur la machine, il faut aussi [uv](https://docs.astral.sh/uv/) (Python 3.12) et Node 22.

1. Copier la configuration : `cp .env.example .env`, puis remplacer les mots de passe et renseigner `GROQ_API_KEY` et `GEMINI_API_KEY` (offres gratuites). Sans clés, l'import et la détection fonctionnent, pas l'analyse.
2. Démarrer le socle : `make up`. PostgreSQL, ChromaDB, le backend et le frontend démarrent, et les migrations sont appliquées automatiquement.
3. Ouvrir [http://localhost:8080](http://localhost:8080). La page d'état doit indiquer « Socle opérationnel ».

| Adresse                                                         | Contenu                                                                                                                               |
| --------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| [http://localhost:8080](http://localhost:8080)                   | Argos, l'interface (frontend servi par nginx) ; l'état du socle est sur `/etat`                                                    |
| [http://localhost:8000/api/docs](http://localhost:8000/api/docs) | documentation interactive de l'API                                                                                                    |
| [http://localhost:5050](http://localhost:5050)                   | pgAdmin (`make tools`) : serveur « soc-copilot » déjà enregistré ; mot de passe = `POSTGRES_PASSWORD` de `.env`            |
| [http://localhost:3001](http://localhost:3001)                   | chromadb-admin (`make tools`) : chaîne de connexion `http://chromadb:8000`, tenant `default_tenant`, base `default_database` |

## Commandes

| Commande                    | Effet                                                                                                                                               |
| --------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| `make up` / `make down` | démarre ou arrête le socle ; les données restent dans les volumes Docker                                                                         |
| `make tools`              | démarre pgAdmin et chromadb-admin (la première construction de chromadb-admin prend quelques minutes)                                             |
| `make logs`               | suit les logs du backend                                                                                                                            |
| `make venv`               | crée l'environnement Python local dans `backend/.venv`                                                                                           |
| `make check`              | lint (ruff, black, ESLint, Prettier, TypeScript) et tests unitaires                                                                                 |
| `make test-integration`   | tests sur une vraie base PostgreSQL (socle démarré)                                                                                               |
| `make format`             | reformate le code Python et TypeScript (attention : `ruff --fix` peut toucher des fichiers sans rapport avec la modification ; vérifier le diff) |

## Qualité et tests

- `make check` : ruff, black, ESLint, Prettier, TypeScript, tests unitaires du backend (pytest) et du frontend (Vitest, Testing Library, MSW).
- `make test-integration` : tests sur une vraie base PostgreSQL (`TEST_DATABASE_URL`).
- Les tests ne font aucun appel payant : les clients Groq et Gemini sont testés avec des transports simulés, et les réponses réelles de l'API servent de fixtures au frontend (`frontend/src/test/data/`).

## Sources et versions figées

| Source                          | Version            | Usage                                                               |
| ------------------------------- | ------------------ | ------------------------------------------------------------------- |
| MITRE ATT&CK Enterprise         | 20.1 (STIX)        | base de connaissances, validité des identifiants, vérité terrain |
| SigmaHQ                         | r2026-07-01        | règles compilées en SQL (détection) et indexées (RAG)           |
| Playbooks CISA                  | 2021               | base de connaissances (réponse à incident)                        |
| OTRF Security-Datasets (Mordor) | commit `d9d40ef` | corpus C1 (96 cas) et démo                                         |
| EVTX-ATTACK-SAMPLES             | commit `4ceed2f` | corpus C2                                                           |

Les empreintes SHA-256 de chaque fichier téléchargé sont dans `data/raw/sources.lock.json`.

## Développer sans reconstruire les images

- **Backend :** arrêter le conteneur (`docker compose stop backend`), puis `set -a && source .env && set +a && cd backend && .venv/bin/uvicorn --factory main:create_app --reload`. La configuration par défaut vise PostgreSQL et ChromaDB publiés sur la machine (ports 5432 et 8001).
- **Frontend :** `cd frontend && npm run dev`, puis ouvrir [http://localhost:5173](http://localhost:5173). Les appels à `/api` sont relayés vers le backend du port 8000.
