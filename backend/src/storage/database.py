"""Accès à PostgreSQL : moteur SQLAlchemy et sessions."""

from collections.abc import Iterator
from functools import lru_cache

from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import Session, sessionmaker

from src.core.config import get_settings

CONNECT_TIMEOUT_S = 5


def create_db_engine(database_url: str, *, pool_size: int = 5, echo: bool = False) -> Engine:
    """Crée un moteur SQLAlchemy.

    ``pool_pre_ping`` teste chaque connexion avant de la réutiliser. Après un redémarrage de
    PostgreSQL, les connexions mortes sont donc remplacées au lieu de produire une erreur.
    ``connect_timeout`` borne l'attente d'un serveur injoignable, pour que ``/api/health``
    réponde toujours vite.

    Args:
        database_url: URL SQLAlchemy (``postgresql+psycopg://…``).
        pool_size: nombre de connexions gardées ouvertes.
        echo: journalise chaque requête SQL (débogage).

    Returns:
        Le moteur. Aucune connexion n'est ouverte avant la première requête.
    """
    return create_engine(
        database_url,
        pool_size=pool_size,
        pool_pre_ping=True,
        echo=echo,
        connect_args={"connect_timeout": CONNECT_TIMEOUT_S},
    )


@lru_cache(maxsize=1)
def get_engine() -> Engine:
    """Moteur de l'application, créé une seule fois à partir de la configuration."""
    settings = get_settings()
    return create_db_engine(
        settings.database_url,
        pool_size=settings.database.pool_size,
        echo=settings.database.echo_sql,
    )


@lru_cache(maxsize=1)
def get_session_factory() -> sessionmaker[Session]:
    """Fabrique de sessions liée au moteur de l'application."""
    return sessionmaker(bind=get_engine(), expire_on_commit=False)


def get_session() -> Iterator[Session]:
    """Dépendance FastAPI : une session par requête, toujours refermée."""
    with get_session_factory()() as session:
        yield session
