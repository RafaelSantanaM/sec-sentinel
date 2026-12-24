import re
from collections.abc import Sequence
from typing import overload
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from secsentinel.models.finding import Finding
from secsentinel.models.scan import Scan, ScanStatus, ScanType
from secsentinel.scanners.base import RawFinding

_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")


@overload
def _clean_db_text(value: str, max_len: int | None = None) -> str: ...


@overload
def _clean_db_text(value: None, max_len: int | None = None) -> None: ...


def _clean_db_text(value: str | None, max_len: int | None = None) -> str | None:
    """Remove bytes NUL (\\x00), substitui surrogates UTF-16 e trunca se houver limite (RT-15)."""
    if value is None:
        return None
    cleaned = _SURROGATE_RE.sub("\ufffd", value.replace("\x00", ""))
    return cleaned[:max_len] if max_len is not None else cleaned


class ScanRepository:
    """Repositório assíncrono para persistência e consulta de Scans."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create(
        self,
        target: str,
        scan_type: ScanType,
        triggered_by_id: UUID,
    ) -> Scan:
        scan = Scan(
            target=_clean_db_text(target, 2048),
            scan_type=scan_type,
            status=ScanStatus.PENDING,
            triggered_by_id=triggered_by_id,
            risk_score=0.0,
        )
        self._session.add(scan)
        await self._session.commit()
        await self._session.refresh(scan)
        return scan

    async def update_task_id(self, scan: Scan, celery_task_id: str) -> Scan:
        scan.celery_task_id = _clean_db_text(celery_task_id, 255)
        await self._session.commit()
        await self._session.refresh(scan)
        return scan

    async def get_by_id(self, scan_id: UUID) -> Scan | None:
        stmt = (
            select(Scan)
            .options(selectinload(Scan.findings))
            .where(Scan.id == scan_id)
        )
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def mark_running(self, scan: Scan) -> Scan:
        """Marca o Scan como RUNNING ao iniciar o processamento no worker."""
        scan.status = ScanStatus.RUNNING
        if hasattr(self, "_session") and self._session is not None:
            await self._session.commit()
            await self._session.refresh(scan)
        return scan

    async def complete_scan_with_findings(
        self,
        scan: Scan,
        raw_findings: Sequence[RawFinding],
        risk_score: float,
    ) -> Scan:
        """Persiste todos os achados dos scanners, atualiza o risk_score e marca COMPLETED."""
        scan.status = ScanStatus.COMPLETED
        scan.risk_score = risk_score
        for raw in raw_findings:
            finding_model = Finding(
                scan_id=scan.id,
                category=raw.category,
                severity=raw.severity,
                cvss_score=raw.cvss_score,
                title=_clean_db_text(raw.title, 255),
                description=_clean_db_text(raw.description),
                file_path=_clean_db_text(raw.file_path, 2048),
                line_number=raw.line_number,
                cwe_id=_clean_db_text(raw.cwe_id, 32),
                owasp_category=_clean_db_text(raw.owasp_category, 64),
                remediation=_clean_db_text(raw.remediation),
            )
            self._session.add(finding_model)
        await self._session.commit()
        loaded = await self.get_by_id(scan.id)
        return loaded if loaded is not None else scan

    async def mark_failed(self, scan: Scan, error_message: str) -> Scan:
        """Marca o Scan como FAILED caso ocorra erro ou bloqueio SSRF na execução."""
        scan.status = ScanStatus.FAILED
        scan.error_message = _clean_db_text(error_message, 1000)
        if hasattr(self, "_session") and self._session is not None:
            await self._session.commit()
            await self._session.refresh(scan)
        return scan
