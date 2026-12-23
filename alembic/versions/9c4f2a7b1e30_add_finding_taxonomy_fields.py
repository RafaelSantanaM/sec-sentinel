"""add_finding_taxonomy_fields

Revision ID: 9c4f2a7b1e30
Revises: 6d8a16076670
Create Date: 2026-12-23 00:35:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "9c4f2a7b1e30"
down_revision: str | None = "6d8a16076670"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("findings", sa.Column("cwe_id", sa.String(length=32), nullable=True))
    op.add_column("findings", sa.Column("owasp_category", sa.String(length=64), nullable=True))


def downgrade() -> None:
    op.drop_column("findings", "owasp_category")
    op.drop_column("findings", "cwe_id")
