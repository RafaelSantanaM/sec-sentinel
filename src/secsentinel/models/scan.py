from enum import StrEnum
from typing import TYPE_CHECKING
from uuid import UUID

from sqlalchemy import Enum, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from secsentinel.db.base import Base, UUIDAuditMixin

if TYPE_CHECKING:
    from secsentinel.models.finding import Finding


class ScanType(StrEnum):
    """Tipos de auditoria suportados pelo SecSentinel."""

    PR_AUDIT = "pr_audit"  # Executa Secret Scanner + SAST no código/PR
    API_AUDIT = "api_audit"  # Executa API Prober (Mini-DAST) no endpoint
    FULL_AUDIT = "full_audit"  # Executa todos os motores aplicáveis
    ARTIFACT_AUDIT = "artifact_audit"  # Executa análise em memória de arquivo/ZIP/TAR


class ScanStatus(StrEnum):
    """Ciclo de vida do job assíncrono na fila."""

    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class Scan(UUIDAuditMixin, Base):
    """Registro de uma execução de auditoria de segurança (Job assíncrono)."""

    __tablename__ = "scans"

    target: Mapped[str] = mapped_column(String(2048), nullable=False)
    scan_type: Mapped[ScanType] = mapped_column(
        Enum(ScanType, name="scan_type_enum", native_enum=False),
        nullable=False,
    )
    status: Mapped[ScanStatus] = mapped_column(
        Enum(ScanStatus, name="scan_status_enum", native_enum=False),
        default=ScanStatus.PENDING,
        index=True,
        nullable=False,
    )
    triggered_by_id: Mapped[UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    celery_task_id: Mapped[str | None] = mapped_column(
        String(255),
        nullable=True,
    )
    risk_score: Mapped[float] = mapped_column(
        Float,
        default=0.0,
        nullable=False,
    )
    error_message: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )
    artifact_sha256: Mapped[str | None] = mapped_column(
        String(64),
        index=True,
        nullable=True,
    )
    artifact_kind: Mapped[str | None] = mapped_column(
        String(32),
        nullable=True,
    )
    ruleset_version: Mapped[str | None] = mapped_column(
        String(64),
        nullable=True,
    )
    dedup_key: Mapped[str | None] = mapped_column(
        String(64),
        index=True,
        nullable=True,
    )
    intel_sha256: Mapped[str | None] = mapped_column(
        String(64),
        nullable=True,
    )
    files_scanned: Mapped[int | None] = mapped_column(
        Integer,
        nullable=True,
    )
    files_skipped: Mapped[int | None] = mapped_column(
        Integer,
        nullable=True,
    )
    size_bytes: Mapped[int | None] = mapped_column(
        Integer,
        nullable=True,
    )

    findings: Mapped[list["Finding"]] = relationship(
        "Finding",
        back_populates="scan",
        cascade="all, delete-orphan",
        lazy="selectin",
    )
