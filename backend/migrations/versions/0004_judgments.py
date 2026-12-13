"""Migration 0004 : jugements par paires (juge et calibration humaine, Phase 6).

Révision : 0004
Précédente : 0003
Créée le : 2026-12-06
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0004"
down_revision: str | None = "0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _enum(name: str, *values: str) -> sa.Enum:
    return sa.Enum(*values, name=name, native_enum=False, create_constraint=True, length=32)


def upgrade() -> None:
    op.create_table(
        "judgments",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "run_id",
            sa.Uuid(),
            sa.ForeignKey("evaluation_runs.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "case_id", sa.Uuid(), sa.ForeignKey("eval_cases.id", ondelete="CASCADE"), nullable=False
        ),
        sa.Column("source", _enum("judge_source", "llm", "human"), nullable=False),
        sa.Column("reversed", sa.Boolean(), nullable=False),
        sa.Column("x_mode", _enum("analysis_mode", "llm", "rag"), nullable=False),
        sa.Column(
            "status", _enum("judge_status", "pending", "done", "failed", "skipped"), nullable=False
        ),
        sa.Column("scores", postgresql.JSONB(), nullable=True),
        sa.Column("preference", sa.String(8), nullable=True),
        sa.Column("justification", sa.Text(), nullable=True),
        sa.Column(
            "llm_call_id",
            sa.Uuid(),
            sa.ForeignKey("llm_calls.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.UniqueConstraint("run_id", "case_id", "source", "reversed"),
    )


def downgrade() -> None:
    op.drop_table("judgments")
