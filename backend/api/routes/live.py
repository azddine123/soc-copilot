"""Route de vivacité : répond tant que le processus vit, sans toucher la base ni ChromaDB."""

from fastapi import APIRouter

router = APIRouter(prefix="/api", tags=["santé"])


@router.get("/live", summary="Vivacité du processus")
def get_live() -> dict[str, str]:
    """Sert au healthcheck Docker : une base arrêtée ne doit pas faire redémarrer le backend."""
    return {"status": "ok"}
