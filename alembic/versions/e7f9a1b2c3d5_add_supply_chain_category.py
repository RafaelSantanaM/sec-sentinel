"""add_supply_chain_category

Revision ID: e7f9a1b2c3d5
Revises: d4e8f1a2b3c4
Create Date: 2026-12-24 00:10:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "e7f9a1b2c3d5"
down_revision: str | None = "d4e8f1a2b3c4"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_OLD_CATEGORIES: tuple[str, ...] = ("SECRETS", "SAST", "DAST")
_NEW_CATEGORIES: tuple[str, ...] = ("SECRETS", "SAST", "DAST", "SUPPLY_CHAIN")
_CONSTRAINT_NAME = "scanner_category_enum"
_OLD_CHECK_SQL = "category IN ('SECRETS', 'SAST', 'DAST')"
_NEW_CHECK_SQL = "category IN ('SECRETS', 'SAST', 'DAST', 'SUPPLY_CHAIN')"


def _find_category_check_constraints() -> list[str]:
    if op.get_context().as_sql:
        return [_CONSTRAINT_NAME]
    inspector = sa.inspect(op.get_bind())
    names: list[str] = []
    for cc in inspector.get_check_constraints("findings"):
        name = cc.get("name")
        sqltext = str(cc.get("sqltext") or "")
        if name and (name == _CONSTRAINT_NAME or "category" in sqltext.lower()):
            names.append(name)
    return names


def upgrade() -> None:
    dialect = op.get_context().dialect.name
    existing_constraints = _find_category_check_constraints()

    if dialect == "sqlite":
        with op.batch_alter_table("findings", recreate="always") as batch_op:
            for cname in existing_constraints:
                batch_op.drop_constraint(cname, type_="check")
            batch_op.alter_column(
                "category",
                existing_type=sa.Enum(*_OLD_CATEGORIES, name=_CONSTRAINT_NAME, native_enum=False),
                type_=sa.String(length=12),
                existing_nullable=False,
            )
            batch_op.create_check_constraint(_CONSTRAINT_NAME, _NEW_CHECK_SQL)
        return

    for cname in existing_constraints:
        op.drop_constraint(cname, "findings", type_="check")
    op.alter_column(
        "findings",
        "category",
        existing_type=sa.Enum(*_OLD_CATEGORIES, name=_CONSTRAINT_NAME, native_enum=False),
        type_=sa.String(length=12),
        existing_nullable=False,
    )
    op.create_check_constraint(_CONSTRAINT_NAME, "findings", _NEW_CHECK_SQL)


def downgrade() -> None:
    if not op.get_context().as_sql:
        count = (
            op.get_bind()
            .execute(sa.text("SELECT COUNT(*) FROM findings WHERE category = 'SUPPLY_CHAIN'"))
            .scalar_one()
        )
        if int(count) > 0:
            raise RuntimeError(f"Cannot downgrade: {count} rows have category SUPPLY_CHAIN")

    dialect = op.get_context().dialect.name
    existing_constraints = _find_category_check_constraints()

    if dialect == "sqlite":
        with op.batch_alter_table("findings", recreate="always") as batch_op:
            for cname in existing_constraints:
                batch_op.drop_constraint(cname, type_="check")
            batch_op.alter_column(
                "category",
                existing_type=sa.String(length=12),
                type_=sa.Enum(*_OLD_CATEGORIES, name=_CONSTRAINT_NAME, native_enum=False),
                existing_nullable=False,
            )
            batch_op.create_check_constraint(_CONSTRAINT_NAME, _OLD_CHECK_SQL)
        return

    for cname in existing_constraints:
        op.drop_constraint(cname, "findings", type_="check")
    op.alter_column(
        "findings",
        "category",
        existing_type=sa.String(length=12),
        type_=sa.Enum(*_OLD_CATEGORIES, name=_CONSTRAINT_NAME, native_enum=False),
        existing_nullable=False,
    )
    op.create_check_constraint(_CONSTRAINT_NAME, "findings", _OLD_CHECK_SQL)
