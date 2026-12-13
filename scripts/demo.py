"""Scénario de démo de la soutenance : cas neuf, cache préchauffé, rejeu vérifié (D34).

Usage :
    backend/.venv/bin/python scripts/demo.py warm [--dev] [--api http://localhost:8080]
    backend/.venv/bin/python scripts/demo.py reset [--api http://localhost:8080]

- ``warm`` crée un cas de préchauffage, lance la comparaison A/B puis les questions du
  scénario à travers l'API (comme l'interface), compte les appels payés et rejoués, puis
  supprime ce cas. Lancé deux fois de suite, le second passage doit afficher 0 appel payé :
  c'est la preuve que la démo se rejouera sans réseau ni quota.
- ``reset`` supprime les cas de démo existants et en crée un neuf, prêt pour la soutenance :
  l'historique des questions y est vide, donc chaque réponse sort du cache.

Le cache dépend du contexte RAG : relancer ``warm`` après tout changement de l'index (et une
fois l'index complet). Prérequis : ``make up`` (API sur le port 8080), ``.env`` chargé.
Codes de sortie : 0 succès, 1 erreur (quota du jour compris), 4 appels payés avec --expect-cached.
"""

import argparse
import logging
import sys
import uuid

import httpx
from sqlalchemy import func, select

from src.core.config import get_settings
from src.core.logging import configure_logging
from src.detection.sigma_engine import CompiledRuleset
from src.ingestion.parsers import parse_file
from src.pipeline.case_import import prepare_case
from src.pipeline.demo import DemoScenario, load_scenario, parse_sse
from src.storage.database import get_session_factory
from src.storage.models import CaseOrigin, Conversation, LLMCall
from src.storage.repository import save_case

logger = logging.getLogger("demo")
EXIT_PAID = 4
TIMEOUT = httpx.Timeout(10.0, read=900.0)


def _calls() -> int:
    with get_session_factory()() as session:
        return session.scalar(select(func.count()).select_from(LLMCall)) or 0


def _create_case(scenario: DemoScenario, title: str) -> uuid.UUID:
    settings = get_settings()
    ruleset_path = settings.paths.data_dir / "processed" / "sigma_ruleset.json"
    ruleset = CompiledRuleset.load(ruleset_path) if ruleset_path.exists() else None
    sources = [
        source
        for path in scenario.paths
        for source in parse_file(path.name, path.read_bytes(), settings.ingestion)
    ]
    prepared = prepare_case(sources, ruleset, settings)
    with get_session_factory()() as session:
        case_id = save_case(session, prepared, title=title, origin=CaseOrigin.DEMO)
        session.commit()
    logger.info(
        "Cas %s : %d événements, %d envoyés au LLM",
        case_id,
        len(prepared.events),
        len(prepared.selection.selected),
    )
    return case_id


def _stream(client: httpx.Client, url: str, body: dict) -> list[tuple[str, dict]]:
    with client.stream("POST", url, json=body) as response:
        if response.status_code != 200:
            response.read()
            raise RuntimeError(f"{url} : HTTP {response.status_code} {response.text}")
        events = list(parse_sse(response.iter_lines()))
    for name, data in events:
        if name == "stage":
            logger.info("  étape %s : %s", data.get("id"), data.get("status"))
        elif name == "report":
            logger.info("  rapport %s : %s", data.get("mode"), data.get("status"))
        elif name in {"error", "rate_limit"}:
            logger.warning("  %s : %s", name, data)
    return events


def warm(api: str, *, dev: bool, expect_cached: bool) -> int:
    """Préchauffe le cache de la démo sur un cas jetable, puis le supprime."""
    scenario = load_scenario(get_settings())
    before = _calls()
    case_id = _create_case(scenario, f"{scenario.title} (préchauffage)")
    errors = 0
    with httpx.Client(base_url=api, timeout=TIMEOUT) as client:
        try:
            model = "dev" if dev else "analysis"
            logger.info("Comparaison A/B (modèle %s)", model)
            events = _stream(
                client, f"/api/cases/{case_id}/analyze", {"mode": "compare", "model": model}
            )
            errors += sum(1 for name, _ in events if name == "error")
            for q in scenario.questions:
                logger.info("Question (mode %s) : %s", q.mode, q.question)
                events = _stream(
                    client,
                    f"/api/cases/{case_id}/messages",
                    {"question": q.question, "mode": q.mode},
                )
                errors += sum(1 for name, _ in events if name == "error")
        finally:
            client.delete(f"/api/cases/{case_id}")
    paid = _calls() - before
    sys.stdout.write(f"Appels payés pendant ce passage : {paid} ; erreurs : {errors}\n")
    if errors:
        return 1
    if expect_cached and paid:
        sys.stdout.write("La démo n'était pas entièrement en cache (elle l'est maintenant).\n")
        return EXIT_PAID
    return 0


def reset(api: str) -> int:
    """Supprime les cas de démo et en crée un neuf pour la soutenance."""
    scenario = load_scenario(get_settings())
    with get_session_factory()() as session:
        old = session.scalars(
            select(Conversation.id).where(Conversation.origin == CaseOrigin.DEMO)
        ).all()
    with httpx.Client(base_url=api, timeout=TIMEOUT) as client:
        for case_id in old:
            client.delete(f"/api/cases/{case_id}").raise_for_status()
    case_id = _create_case(scenario, scenario.title)
    sys.stdout.write(f"{len(old)} cas de démo supprimé(s). Cas prêt : {api}/cas/{case_id}\n")
    return 0


def main() -> int:
    """Point d'entrée de la commande."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("action", choices=["warm", "reset"])
    parser.add_argument("--api", default="http://localhost:8080")
    parser.add_argument("--dev", action="store_true", help="modèle de développement")
    parser.add_argument(
        "--expect-cached", action="store_true", help="code 4 si un appel a été payé"
    )
    args = parser.parse_args()
    configure_logging(get_settings().app.log_level)
    try:
        if args.action == "warm":
            return warm(args.api, dev=args.dev, expect_cached=args.expect_cached)
        return reset(args.api)
    except (httpx.HTTPError, RuntimeError) as exc:
        logger.error("%s", exc)
        return 1


if __name__ == "__main__":
    sys.exit(main())
