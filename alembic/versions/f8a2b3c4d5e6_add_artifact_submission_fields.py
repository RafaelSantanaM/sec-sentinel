"""add_artifact_submission_fields

Revision ID: f8a2b3c4d5e6
Revises: e7f9a1b2c3d5
Create Date: 2026-12-25 15:00:00.000000

"""

from collections.abc import Iterator, Sequence
from contextlib import contextmanager

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "f8a2b3c4d5e6"
down_revision: str | None = "e7f9a1b2c3d5"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_OLD_SCAN_TYPES: tuple[str, ...] = ("PR_AUDIT", "API_AUDIT", "FULL_AUDIT")
_CONSTRAINT_NAME = "scan_type_enum"
_INDEX_NAME = "ix_scans_artifact_sha256"
_DEDUP_INDEX_NAME = "ix_scans_dedup_key"
_OLD_CHECK_SQL = "scan_type IN ('PR_AUDIT', 'API_AUDIT', 'FULL_AUDIT')"
_NEW_CHECK_SQL = "scan_type IN ('PR_AUDIT', 'API_AUDIT', 'FULL_AUDIT', 'ARTIFACT_AUDIT')"


def _find_scan_type_check_constraints() -> list[str]:
    if op.get_context().as_sql:
        return [_CONSTRAINT_NAME]
    inspector = sa.inspect(op.get_bind())
    names: list[str] = []
    for cc in inspector.get_check_constraints("scans"):
        name = cc.get("name")
        sqltext = str(cc.get("sqltext") or "")
        if name and (name == _CONSTRAINT_NAME or "scan_type" in sqltext.lower()):
            names.append(name)
    return names


@contextmanager
def _sqlite_fk_guard() -> Iterator[None]:
    """Desabilita temporariamente FKs no SQLite fora de transação explícita e verifica após."""
    if op.get_context().as_sql or op.get_context().dialect.name != "sqlite":
        yield
        return

    bind = op.get_bind()
    was_enabled = int(bind.execute(sa.text("PRAGMA foreign_keys")).scalar_one()) == 1
    if was_enabled:
        bind.execute(sa.text("PRAGMA foreign_keys=OFF"))
        still_enabled = int(bind.execute(sa.text("PRAGMA foreign_keys")).scalar_one()) == 1
        if still_enabled:
            raise RuntimeError(
                "SQLite batch migration requires PRAGMA foreign_keys=OFF "
                "outside an explicit transaction."
            )
    try:
        yield
        violations = bind.execute(sa.text("PRAGMA foreign_key_check")).fetchall()
        if violations:
            raise RuntimeError(
                f"SQLite foreign_key_check failed after batch migration: {len(violations)} row(s)"
            )
    finally:
        if was_enabled:
            bind.execute(sa.text("PRAGMA foreign_keys=ON"))


def upgrade() -> None:
    dialect = op.get_context().dialect.name
    existing_constraints = _find_scan_type_check_constraints()

    if dialect == "sqlite":
        with _sqlite_fk_guard():
            with op.batch_alter_table("scans", recreate="always") as batch_op:
                for cname in existing_constraints:
                    batch_op.drop_constraint(cname, type_="check")
                batch_op.alter_column(
                    "scan_type",
                    existing_type=sa.Enum(
                        *_OLD_SCAN_TYPES, name=_CONSTRAINT_NAME, native_enum=False
                    ),
                    type_=sa.String(length=14),
                    existing_nullable=False,
                )
                batch_op.create_check_constraint(_CONSTRAINT_NAME, _NEW_CHECK_SQL)
                batch_op.add_column(
                    sa.Column("artifact_sha256", sa.String(length=64), nullable=True)
                )
                batch_op.add_column(sa.Column("artifact_kind", sa.String(length=32), nullable=True))
                batch_op.add_column(
                    sa.Column("ruleset_version", sa.String(length=64), nullable=True)
                )
                batch_op.add_column(sa.Column("dedup_key", sa.String(length=64), nullable=True))
                batch_op.add_column(sa.Column("intel_sha256", sa.String(length=64), nullable=True))
                batch_op.add_column(sa.Column("files_scanned", sa.Integer(), nullable=True))
                batch_op.add_column(sa.Column("files_skipped", sa.Integer(), nullable=True))
                batch_op.add_column(sa.Column("size_bytes", sa.Integer(), nullable=True))
        op.create_index(op.f(_INDEX_NAME), "scans", ["artifact_sha256"], unique=False)
        op.create_index(op.f(_DEDUP_INDEX_NAME), "scans", ["dedup_key"], unique=False)
    else:
        for cname in existing_constraints:
            op.drop_constraint(cname, "scans", type_="check")
        op.alter_column(
            "scans",
            "scan_type",
            existing_type=sa.Enum(*_OLD_SCAN_TYPES, name=_CONSTRAINT_NAME, native_enum=False),
            type_=sa.String(length=14),
            existing_nullable=False,
        )
        op.create_check_constraint(_CONSTRAINT_NAME, "scans", _NEW_CHECK_SQL)
        op.add_column("scans", sa.Column("artifact_sha256", sa.String(length=64), nullable=True))
        op.add_column("scans", sa.Column("artifact_kind", sa.String(length=32), nullable=True))
        op.add_column("scans", sa.Column("ruleset_version", sa.String(length=64), nullable=True))
        op.add_column("scans", sa.Column("dedup_key", sa.String(length=64), nullable=True))
        op.add_column("scans", sa.Column("intel_sha256", sa.String(length=64), nullable=True))
        op.add_column("scans", sa.Column("files_scanned", sa.Integer(), nullable=True))
        op.add_column("scans", sa.Column("files_skipped", sa.Integer(), nullable=True))
        op.add_column("scans", sa.Column("size_bytes", sa.Integer(), nullable=True))
        op.create_index(op.f(_INDEX_NAME), "scans", ["artifact_sha256"], unique=False)
        op.create_index(op.f(_DEDUP_INDEX_NAME), "scans", ["dedup_key"], unique=False)

    op.add_column(
        "findings",
        sa.Column("in_cisa_kev", sa.Boolean(), server_default=sa.false(), nullable=False),
    )
    op.add_column("findings", sa.Column("epss_score", sa.Float(), nullable=True))
    op.add_column("findings", sa.Column("cve_ids", sa.Text(), nullable=True))
    op.add_column("findings", sa.Column("cvss_vector", sa.String(length=512), nullable=True))


def downgrade() -> None:
    dialect = op.get_context().dialect.name
    if not op.get_context().as_sql:
        count = (
            op.get_bind()
            .execute(sa.text("SELECT COUNT(*) FROM scans WHERE scan_type = 'ARTIFACT_AUDIT'"))
            .scalar_one()
        )
        if int(count) > 0:
            raise RuntimeError(f"Cannot downgrade: {count} rows have scan_type ARTIFACT_AUDIT")
    elif dialect == "postgresql":
        op.execute(
            "DO $$\n"
            "BEGIN\n"
            "    IF EXISTS (SELECT 1 FROM scans WHERE scan_type = 'ARTIFACT_AUDIT') THEN\n"
            "        RAISE EXCEPTION "
            "'Cannot downgrade: scans rows exist with scan_type ARTIFACT_AUDIT';\n"
            "    END IF;\n"
            "END $$"
        )

    op.drop_column("findings", "cvss_vector")
    op.drop_column("findings", "cve_ids")
    op.drop_column("findings", "epss_score")
    op.drop_column("findings", "in_cisa_kev")

    existing_constraints = _find_scan_type_check_constraints()
    op.drop_index(op.f(_DEDUP_INDEX_NAME), table_name="scans")
    op.drop_index(op.f(_INDEX_NAME), table_name="scans")

    if dialect == "sqlite":
        with _sqlite_fk_guard():
            with op.batch_alter_table("scans", recreate="always") as batch_op:
                batch_op.drop_column("size_bytes")
                batch_op.drop_column("files_skipped")
                batch_op.drop_column("files_scanned")
                batch_op.drop_column("intel_sha256")
                batch_op.drop_column("dedup_key")
                batch_op.drop_column("ruleset_version")
                batch_op.drop_column("artifact_kind")
                batch_op.drop_column("artifact_sha256")
                for cname in existing_constraints:
                    batch_op.drop_constraint(cname, type_="check")
                batch_op.alter_column(
                    "scan_type",
                    existing_type=sa.String(length=14),
                    type_=sa.Enum(*_OLD_SCAN_TYPES, name=_CONSTRAINT_NAME, native_enum=False),
                    existing_nullable=False,
                )
                batch_op.create_check_constraint(_CONSTRAINT_NAME, _OLD_CHECK_SQL)
        return

    op.drop_column("scans", "size_bytes")
    op.drop_column("scans", "files_skipped")
    op.drop_column("scans", "files_scanned")
    op.drop_column("scans", "intel_sha256")
    op.drop_column("scans", "dedup_key")
    op.drop_column("scans", "ruleset_version")
    op.drop_column("scans", "artifact_kind")
    op.drop_column("scans", "artifact_sha256")
    for cname in existing_constraints:
        op.drop_constraint(cname, "scans", type_="check")
    op.alter_column(
        "scans",
        "scan_type",
        existing_type=sa.String(length=14),
        type_=sa.Enum(*_OLD_SCAN_TYPES, name=_CONSTRAINT_NAME, native_enum=False),
        existing_nullable=False,
    )
    op.create_check_constraint(_CONSTRAINT_NAME, "scans", _OLD_CHECK_SQL)
