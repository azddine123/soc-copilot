"""Vérifications de santé du socle : PostgreSQL, ChromaDB et configuration.

Aucune vérification ne lève d'exception : une panne devient un résultat ``error`` avec un
message court. Aucun secret (mot de passe, clé d'API) n'apparaît dans la réponse.
"""

import time
from typing import Literal

import httpx
from pydantic import BaseModel, SecretStr
from sqlalchemy import Engine, text

from src import __version__
from src.core.config import Settings

_MAX_DETAIL_LENGTH = 300


class CheckResult(BaseModel):
    """Résultat de la vérification d'une dépendance."""

    status: Literal["ok", "error"]
    latency_ms: int | None = None
    detail: str | None = None


class HealthResponse(BaseModel):
    """Réponse de ``GET /api/health``."""

    status: Literal["ok", "degraded"]
    version: str
    environment: str
    checks: dict[str, CheckResult]
    models: dict[str, str]
    api_keys: dict[str, bool]
    request_budget: dict[str, int | None]


def _elapsed_ms(start: float) -> int:
    return round((time.perf_counter() - start) * 1000)


def _describe(exc: Exception, *, hide: str | None = None) -> str:
    """Type et première ligne du message d'erreur ; masque ``hide`` s'il y figure."""
    message = str(exc).strip()
    first_line = message.splitlines()[0] if message else ""
    detail = f"{type(exc).__name__}: {first_line}"
    if hide:
        detail = detail.replace(hide, "***")
    return detail[:_MAX_DETAIL_LENGTH]


def check_database(engine: Engine) -> CheckResult:
    """Vérifie PostgreSQL avec ``SELECT 1``.

    Args:
        engine: moteur SQLAlchemy de l'application.

    Returns:
        ``ok`` avec la latence, ou ``error`` avec un message sans mot de passe.
    """
    start = time.perf_counter()
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
    except Exception as exc:  # toute panne doit devenir un état « error »
        return CheckResult(status="error", detail=_describe(exc, hide=engine.url.password))
    return CheckResult(status="ok", latency_ms=_elapsed_ms(start))


def check_chroma(host: str, port: int, timeout_s: float = 2.0) -> CheckResult:
    """Vérifie ChromaDB avec son point de contrôle ``/api/v2/heartbeat``.

    Args:
        host: hôte du serveur ChromaDB.
        port: port HTTP du serveur.
        timeout_s: délai maximal de la requête, en secondes.

    Returns:
        ``ok`` avec la latence, ou ``error`` avec le message de l'erreur HTTP.
    """
    start = time.perf_counter()
    try:
        response = httpx.get(f"http://{host}:{port}/api/v2/heartbeat", timeout=timeout_s)
        response.raise_for_status()
    except httpx.HTTPError as exc:
        return CheckResult(status="error", detail=_describe(exc))
    return CheckResult(status="ok", latency_ms=_elapsed_ms(start))


def _is_configured(secret: SecretStr | None) -> bool:
    """Une clé vide (« GROQ_API_KEY= ») compte comme absente."""
    return secret is not None and bool(secret.get_secret_value().strip())


def run_health_checks(settings: Settings, engine: Engine) -> HealthResponse:
    """Assemble l'état du socle : dépendances, modèles configurés, clés et budget de tokens."""
    checks = {
        "database": check_database(engine),
        "chromadb": check_chroma(settings.chroma.host, settings.chroma.port),
    }
    all_ok = all(check.status == "ok" for check in checks.values())
    return HealthResponse(
        status="ok" if all_ok else "degraded",
        version=__version__,
        environment=settings.app.environment,
        checks=checks,
        models={
            "analysis": settings.llm.analysis_model,
            "dev": settings.llm.dev_model,
            "embeddings": settings.embeddings.model,
            "judge": settings.judge.model,
        },
        api_keys={
            "groq": _is_configured(settings.groq_api_key),
            "gemini": _is_configured(settings.gemini_api_key),
        },
        request_budget={
            "tokens": settings.analysis_request_budget,
            "tpm_limit": settings.analysis_tpm_limit,
        },
    )
