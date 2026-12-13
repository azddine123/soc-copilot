"""Route de santé : état du socle (base, ChromaDB, configuration), sans aucun secret."""

from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy import Engine

from src.core.config import Settings, get_settings
from src.core.health import HealthResponse, run_health_checks
from src.storage.database import get_engine

router = APIRouter(prefix="/api", tags=["santé"])


@router.get("/health", summary="État du socle")
def get_health(
    settings: Annotated[Settings, Depends(get_settings)],
    engine: Annotated[Engine, Depends(get_engine)],
) -> HealthResponse:
    """Répond 200 tant que le processus vit ; l'état des dépendances est dans ``status``."""
    return run_health_checks(settings, engine)
