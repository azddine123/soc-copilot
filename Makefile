# Raccourcis du projet soc-copilot. `make help` liste les cibles.
SHELL := /bin/bash
VENV := backend/.venv
COMPOSE := docker compose

# Charge .env, s'il existe, pour les commandes lancées sur la machine
# (par exemple TEST_DATABASE_URL pour les tests d'intégration).
ifneq (,$(wildcard .env))
include .env
export
endif

.PHONY: help up down tools logs venv test test-integration lint format check \
	sources ruleset datasets import index index-timer index-timer-stop analyze eval-dev eval recall report figures demo-warm demo-reset

help: ## Liste les cibles disponibles
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*## "}; {printf "  %-18s %s\n", $$1, $$2}'

up: ## Construit et démarre le socle (postgres, chromadb, backend, frontend)
	$(COMPOSE) up -d --build

down: ## Arrête tous les services ; les données restent dans les volumes Docker
	$(COMPOSE) --profile tools down

tools: ## Démarre pgAdmin et chromadb-admin (profil tools)
	$(COMPOSE) --profile tools up -d pgadmin chromadb-admin

logs: ## Suit les logs du backend
	$(COMPOSE) logs -f backend

venv: ## Crée l'environnement Python local (uv, Python 3.12)
	uv venv $(VENV) --python 3.12
	uv pip install --python $(VENV) -r backend/requirements-dev.txt -e backend

test: ## Tests unitaires du backend (sans base de données) et du frontend (Vitest)
	cd backend && .venv/bin/pytest -m "not integration"
	cd frontend && npm run test

test-integration: ## Tests d'intégration (PostgreSQL démarré, TEST_DATABASE_URL dans .env)
	cd backend && .venv/bin/pytest -m integration

lint: ## Style et types : ruff, black, eslint, prettier, TypeScript
	cd backend && .venv/bin/ruff check --config pyproject.toml . ../scripts \
		&& .venv/bin/black --config pyproject.toml --check . ../scripts
	cd frontend && npm run lint && npm run format:check && npm run typecheck

format: ## Reformate le code (ruff --fix, black, prettier)
	cd backend && .venv/bin/ruff check --config pyproject.toml --fix . ../scripts \
		&& .venv/bin/black --config pyproject.toml . ../scripts
	cd frontend && npm run format

check: lint test ## Ce qui doit passer avant un commit

# --- Données (Phase 2) ---

sources: ## Télécharge les sources figées dans data/raw (ATT&CK, Sigma, CISA, Mordor, EVTX)
	$(VENV)/bin/python scripts/fetch_sources.py

ruleset: ## Convertit les règles Sigma Windows en SQL (data/processed/sigma_ruleset.json)
	$(VENV)/bin/python scripts/build_sigma_ruleset.py

datasets: ## Vérité terrain et fichiers à valider (data/processed), chargés en base
	$(VENV)/bin/python scripts/prepare_datasets.py --load-db

import: ## Importe un cas : make import FILE=chemin [ARGS="--persist selected --no-db"]
	$(VENV)/bin/python scripts/import_case.py $(FILE) $(ARGS)

# --- Base de connaissances (Phase 3) ---

index: ## Indexe la base dans ChromaDB (reprenable) : make index [ARGS="--projection --rebuild"]
	$(VENV)/bin/python scripts/build_index.py $(ARGS)

SYSTEMD_USER := $(HOME)/.config/systemd/user

index-timer: ## Installe et active l'indexation quotidienne (timer systemd utilisateur, 09:00 UTC)
	mkdir -p $(SYSTEMD_USER)
	sed "s|@ROOT@|$(CURDIR)|" scripts/systemd/soc-copilot-index.service > $(SYSTEMD_USER)/soc-copilot-index.service
	cp scripts/systemd/soc-copilot-index.timer $(SYSTEMD_USER)/
	systemctl --user daemon-reload
	systemctl --user enable --now soc-copilot-index.timer
	systemctl --user list-timers soc-copilot-index.timer --no-pager

index-timer-stop: ## Désactive l'indexation quotidienne
	systemctl --user disable --now soc-copilot-index.timer

# --- Analyse (Phase 4) ---

analyze: ## Analyse un cas : make analyze FILE=chemin [ARGS="--mode both --dev"]
	$(VENV)/bin/python scripts/analyze_case.py $(FILE) $(ARGS)

eval-dev: ## Campagne de développement (index partiel, gpt-oss-20b) : make eval-dev ARGS="--limit 2"
	$(VENV)/bin/python scripts/run_evaluation.py --dev $(ARGS)

eval: ## Campagne officielle (index complet et Recall@5 définitif) : make eval ARGS="--run NOM"
	$(VENV)/bin/python scripts/run_evaluation.py $(ARGS)

report: ## Résultats d'une campagne (tableaux, CSV, juge) : make report RUN=NOM
	$(VENV)/bin/python scripts/evaluation_report.py --run $(RUN)

figures: ## Graphiques PNG d'une campagne pour le rapport : make figures RUN=NOM
	$(VENV)/bin/python scripts/export_figures.py --run $(RUN)

demo-warm: ## Préchauffe le cache de la démo (à relancer jusqu'à « 0 appel payé ») : make demo-warm [ARGS="--expect-cached"]
	$(VENV)/bin/python scripts/demo.py warm $(ARGS)

demo-reset: ## Recrée le cas de démo de la soutenance (historique des questions vide)
	$(VENV)/bin/python scripts/demo.py reset $(ARGS)

recall: ## Recall@5 et MRR sur Mordor (provisoire si l'index est partiel ; code 3 si ATT&CK incomplet)
	$(VENV)/bin/python scripts/measure_retrieval.py $(ARGS)
