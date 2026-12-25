from enum import StrEnum
from typing import TYPE_CHECKING
from uuid import UUID

import sqlalchemy as sa
from sqlalchemy import Boolean, Enum, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from secsentinel.db.base import Base, UUIDAuditMixin

if TYPE_CHECKING:
    from secsentinel.models.scan import Scan


class ScannerCategory(StrEnum):
    """Qual motor de segurança detectou a vulnerabilidade."""

    SECRETS = "secrets"
    SAST = "sast"
    DAST = "dast"
    SUPPLY_CHAIN = "supply_chain"


class SeverityLevel(StrEnum):
    """Classificação padronizada de severidade (alinhada ao CVSS v3.1)."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Finding(UUIDAuditMixin, Base):
    """Vulnerabilidade ou achado de segurança vinculado a um Scan."""

    __tablename__ = "findings"

    scan_id: Mapped[UUID] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    category: Mapped[ScannerCategory] = mapped_column(
        Enum(ScannerCategory, name="scanner_category_enum", native_enum=False),
        nullable=False,
    )
    severity: Mapped[SeverityLevel] = mapped_column(
        Enum(SeverityLevel, name="severity_level_enum", native_enum=False),
        index=True,
        nullable=False,
    )
    cvss_score: Mapped[float] = mapped_column(
        Float,
        default=0.0,
        nullable=False,
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    file_path: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    line_number: Mapped[int | None] = mapped_column(Integer, nullable=True)
    cwe_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    owasp_category: Mapped[str | None] = mapped_column(String(64), nullable=True)
    remediation: Mapped[str] = mapped_column(Text, nullable=False)
    in_cisa_kev: Mapped[bool] = mapped_column(
        Boolean,
        default=False,
        server_default=sa.false(),
        nullable=False,
    )
    epss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cve_ids: Mapped[str | None] = mapped_column(Text, nullable=True)
    cvss_vector: Mapped[str | None] = mapped_column(String(512), nullable=True)

    scan: Mapped["Scan"] = relationship("Scan", back_populates="findings")
