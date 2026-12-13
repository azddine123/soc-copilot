"""Contrat du schéma : les 12 tables du cadrage (§ 5.14) et le stockage des énumérations.

Les contraintes d'unicité et l'index partiel du cache sont vérifiés sur une vraie base
PostgreSQL, dans test_migrations.py.
"""

from sqlalchemy.dialects import postgresql
from sqlalchemy.schema import CreateTable

from src.storage.models import Base, Conversation, Message

EXPECTED_TABLES = {
    "conversations",
    "messages",
    "source_files",
    "events",
    "alerts",
    "llm_calls",
    "reports",
    "retrievals",
    "analyst_feedback",
    "eval_cases",
    "evaluation_runs",
    "evaluations",
    "judgments",  # Phase 6 : juge par paires et calibration humaine
}


def _ddl(table) -> str:
    return str(CreateTable(table).compile(dialect=postgresql.dialect()))


def test_schema_declares_the_tables_of_the_spec():
    assert set(Base.metadata.tables) == EXPECTED_TABLES


def test_enums_are_stored_by_value_with_a_check_constraint():
    # Avec les noms des membres, on lirait 'USER', 'ASSISTANT', 'SYSTEM'.
    assert "role IN ('user', 'assistant', 'system')" in _ddl(Message.__table__)


def test_mixed_case_enum_values_are_kept_as_written():
    assert "'Critical', 'High', 'Medium', 'Low'" in _ddl(Conversation.__table__)
