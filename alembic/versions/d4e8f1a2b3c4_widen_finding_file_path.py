"""widen_finding_file_path

Revision ID: d4e8f1a2b3c4
Revises: 9c4f2a7b1e30
Create Date: 2026-12-23 02:30:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "d4e8f1a2b3c4"
down_revision: str | None = "9c4f2a7b1e30"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.alter_column(
        "findings",
        "file_path",
        existing_type=sa.String(length=1024),
        type_=sa.String(length=2048),
        existing_nullable=True,
    )


def downgrade() -> None:
    op.alter_column(
        "findings",
        "file_path",
        existing_type=sa.String(length=2048),
        type_=sa.String(length=1024),
        existing_nullable=True,
    )
