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
    dialect = op.get_context().dialect.name
    if dialect == "sqlite":
        with op.batch_alter_table("findings", recreate="always") as batch_op:
            batch_op.alter_column(
                "file_path",
                existing_type=sa.String(length=1024),
                type_=sa.String(length=2048),
                existing_nullable=True,
            )
        return

    op.alter_column(
        "findings",
        "file_path",
        existing_type=sa.String(length=1024),
        type_=sa.String(length=2048),
        existing_nullable=True,
    )


def downgrade() -> None:
    dialect = op.get_context().dialect.name
    if not op.get_context().as_sql:
        count = (
            op.get_bind()
            .execute(sa.text("SELECT COUNT(*) FROM findings WHERE LENGTH(file_path) > 1024"))
            .scalar_one()
        )
        if int(count) > 0:
            raise RuntimeError(
                f"Cannot downgrade: {count} rows have file_path longer than 1024 characters"
            )
    elif dialect == "postgresql":
        op.execute(
            "DO $$\n"
            "BEGIN\n"
            "    IF EXISTS (SELECT 1 FROM findings WHERE char_length(file_path) > 1024) THEN\n"
            "        RAISE EXCEPTION "
            "'Cannot downgrade: findings rows exist with file_path longer than 1024 characters';\n"
            "    END IF;\n"
            "END $$"
        )

    if dialect == "sqlite":
        with op.batch_alter_table("findings", recreate="always") as batch_op:
            batch_op.alter_column(
                "file_path",
                existing_type=sa.String(length=2048),
                type_=sa.String(length=1024),
                existing_nullable=True,
            )
        return

    op.alter_column(
        "findings",
        "file_path",
        existing_type=sa.String(length=2048),
        type_=sa.String(length=1024),
        existing_nullable=True,
    )
