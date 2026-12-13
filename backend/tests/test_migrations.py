"""Migrations Alembic et contraintes du schéma, sur une vraie base PostgreSQL.

Ces tests suppriment puis recréent la base de TEST_DATABASE_URL. Son nom doit donc finir
par « _test », pour ne jamais toucher la base de l'application.
"""

import os
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from sqlalchemy import Engine, create_engine, inspect, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from src.storage.models import (
    AnalysisMode,
    AnnotationSource,
    Base,
    Conversation,
    EvalCase,
    EvalCorpus,
    Evaluation,
    EvaluationRun,
    Event,
    LLMCall,
    LLMCallPurpose,
    LLMCallStatus,
    SourceFile,
    SourceFormat,
)
from tests.test_models import EXPECTED_TABLES

BACKEND_DIR = Path(__file__).resolve().parents[1]


def ensure_test_database_url(url: str) -> str:
    """Refuse toute base dont le nom ne finit pas par « _test »."""
    database = make_url(url).database or ""
    if not database.endswith("_test"):
        msg = f"La base des tests d'intégration doit finir par _test (reçu : {database!r})."
        raise RuntimeError(msg)
    return url


def alembic_config(url: str) -> Config:
    cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    cfg.set_main_option("sqlalchemy.url", url.replace("%", "%%"))
    return cfg


@pytest.fixture
def fresh_url() -> Iterator[str]:
    """Base de test vide, recréée pour chaque test."""
    raw = os.environ.get("TEST_DATABASE_URL")
    if not raw:
        pytest.skip("TEST_DATABASE_URL non défini (voir .env.example)")
    url = ensure_test_database_url(raw)
    name = make_url(url).database
    admin = create_engine(make_url(url).set(database="postgres"), isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        # Nom validé ci-dessus (suffixe _test) : pas d'injection possible.
        conn.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
        conn.execute(text(f'CREATE DATABASE "{name}"'))
    admin.dispose()
    yield url


@pytest.fixture
def migrated_url(fresh_url: str) -> str:
    command.upgrade(alembic_config(fresh_url), "head")
    return fresh_url


@pytest.fixture
def engine_for() -> Iterator[Callable[[str], Engine]]:
    """Crée des moteurs SQLAlchemy et les ferme tous à la fin du test."""
    engines: list[Engine] = []

    def make(url: str) -> Engine:
        engines.append(create_engine(url))
        return engines[-1]

    yield make
    for engine in engines:
        engine.dispose()


def test_refuses_non_test_database():
    with pytest.raises(RuntimeError, match="_test"):
        ensure_test_database_url("postgresql+psycopg://u:p@localhost:5432/soc_copilot")


@pytest.mark.integration
def test_upgrade_head_creates_all_tables(migrated_url, engine_for):
    tables = set(inspect(engine_for(migrated_url)).get_table_names())
    assert tables == EXPECTED_TABLES | {"alembic_version"}


@pytest.mark.integration
def test_upgrade_is_idempotent(migrated_url, engine_for):
    command.upgrade(alembic_config(migrated_url), "head")  # déjà à jour : rien à faire
    with engine_for(migrated_url).connect() as conn:
        assert conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one() == "0004"


@pytest.mark.integration
def test_models_match_migrations(migrated_url, engine_for):
    with engine_for(migrated_url).connect() as conn:
        context = MigrationContext.configure(
            conn, opts={"compare_type": True, "compare_server_default": True}
        )
        assert compare_metadata(context, Base.metadata) == []


@pytest.mark.integration
def test_llm_cache_accepts_many_errors_but_one_success_per_key(migrated_url, engine_for):
    def call(status: LLMCallStatus) -> LLMCall:
        return LLMCall(
            cache_key="a" * 64,
            purpose=LLMCallPurpose.ANALYSIS,
            provider="groq",
            model="openai/gpt-oss-120b",
            status=status,
            request={},
        )

    with Session(engine_for(migrated_url)) as session:
        session.add_all([call(LLMCallStatus.ERROR), call(LLMCallStatus.ERROR)])
        session.add(call(LLMCallStatus.OK))
        session.commit()  # deux échecs et un succès sur la même clé : accepté
        session.add(call(LLMCallStatus.OK))
        with pytest.raises(IntegrityError, match="uq_llm_calls_cache_key_ok"):
            session.commit()


@pytest.mark.integration
def test_event_ref_is_unique_within_a_case_only(migrated_url, engine_for):
    with Session(engine_for(migrated_url)) as session:
        cases = [Conversation(), Conversation()]
        session.add_all(cases)
        session.flush()  # les UUID sont attribués à l'insertion
        files = [
            SourceFile(
                conversation_id=case.id,
                filename="x.json",
                file_format=SourceFormat.JSON,
                sha256="0" * 64,
                size_bytes=1,
            )
            for case in cases
        ]
        session.add_all(files)
        session.flush()

        def event(case: Conversation, file: SourceFile) -> Event:
            return Event(
                conversation_id=case.id, source_file_id=file.id, seq=1, event_ref="E001", raw="{}"
            )

        session.add_all([event(cases[0], files[0]), event(cases[1], files[1])])
        session.commit()  # le même E001 dans deux cas différents : accepté
        duplicate = event(cases[0], files[0])
        duplicate.seq = 2
        session.add(duplicate)
        with pytest.raises(IntegrityError, match="uq_events_conversation_id_event_ref"):
            session.commit()


@pytest.mark.integration
def test_evaluation_item_is_unique_per_run_case_mode_k_and_repetition(migrated_url, engine_for):
    with Session(engine_for(migrated_url)) as session:
        run = EvaluationRun(name="run-test", config={})
        case = EvalCase(
            corpus=EvalCorpus.MORDOR,
            source_ref="SDWIN-TEST",
            annotation_source=AnnotationSource.DATASET,
        )
        session.add_all([run, case])
        session.flush()

        def item(repetition: int) -> Evaluation:
            return Evaluation(
                run_id=run.id,
                case_id=case.id,
                mode=AnalysisMode.RAG,
                rag_k=5,
                repetition=repetition,
            )

        session.add_all([item(0), item(1)])
        session.commit()  # deux répétitions du même élément : accepté
        session.add(item(0))
        with pytest.raises(
            IntegrityError, match="uq_evaluations_run_id_case_id_mode_rag_k_repetition"
        ):
            session.commit()


@pytest.mark.integration
def test_downgrade_base_drops_all_tables(fresh_url, engine_for):
    cfg = alembic_config(fresh_url)
    command.upgrade(cfg, "head")
    command.downgrade(cfg, "base")
    assert set(inspect(engine_for(fresh_url)).get_table_names()) == {"alembic_version"}
