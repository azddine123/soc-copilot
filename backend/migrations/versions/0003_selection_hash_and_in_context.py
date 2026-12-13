"""Migration 0003 : empreinte de la sélection d'un cas, extraits présents dans le prompt.

Révision : 0003
Précédente : 0002
Créée le : 2026-11-26
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# Identifiants utilisés par Alembic.
revision: str = "0003"
down_revision: str | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("conversations", sa.Column("selection_hash", sa.String(64), nullable=True))
    op.add_column(
        "retrievals",
        sa.Column("in_context", sa.Boolean(), server_default=sa.text("true"), nullable=False),
    )


def downgrade() -> None:
    op.drop_column("retrievals", "in_context")
    op.drop_column("conversations", "selection_hash")
