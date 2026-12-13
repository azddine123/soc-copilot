"""Point d'entrée de l'API FastAPI du copilote SOC.

Lancement : ``uvicorn --factory main:create_app``. La fabrique évite de lire la
configuration à l'import du module, ce qui garde les tests indépendants de l'environnement.
"""

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from api.routes import analysis, cases, evaluation, health, live, messages, reports
from src import __version__
from src.core.config import get_settings
from src.core.logging import configure_logging

logger = logging.getLogger("soc_copilot")


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Au démarrage, journalise l'environnement et le budget de tokens validé (cadrage § 3.4)."""
    settings = get_settings()
    logger.info(
        "soc-copilot %s démarré (environnement : %s)", __version__, settings.app.environment
    )
    logger.info(
        "Budget d'une requête d'analyse : %s / %s tokens (%s)",
        settings.analysis_request_budget,
        settings.analysis_tpm_limit or "limite inconnue",
        settings.llm.analysis_model,
    )
    yield


def create_app() -> FastAPI:
    """Construit l'application : logging, CORS et routes.

    Returns:
        L'application FastAPI. Sa documentation interactive est servie sur ``/api/docs``.
    """
    settings = get_settings()
    configure_logging(settings.app.log_level)
    app = FastAPI(
        title="soc-copilot",
        version=__version__,
        lifespan=lifespan,
        docs_url="/api/docs",
        openapi_url="/api/openapi.json",
        redoc_url=None,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.app.cors_origins,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.include_router(live.router)
    app.include_router(health.router)
    app.include_router(cases.router)
    app.include_router(analysis.router)
    app.include_router(reports.router)
    app.include_router(messages.router)
    app.include_router(evaluation.router)
    return app
