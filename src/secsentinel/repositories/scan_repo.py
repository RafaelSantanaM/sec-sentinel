import json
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
from secsentinel.scanners.sanitize import safe_json_loads
from secsentinel.services.risk_engine import _sanitize_epss_score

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


def _serialize_cve_ids(cve_ids: Sequence[str]) -> str | None:
    cleaned = sorted({_clean_db_text(c, 64).strip() for c in cve_ids if isinstance(c, str) and c})
    non_empty = [c for c in cleaned if c]
    if not non_empty:
        return None
    return json.dumps(non_empty, ensure_ascii=True)


def parse_cve_ids(raw: str | None) -> tuple[str, ...]:
    """Desserializa com segurança a coluna JSON `cve_ids` da tabela `findings`."""
    if not raw:
        return ()
    parsed = safe_json_loads(raw)
    if not isinstance(parsed, list):
        return ()
    return tuple(item for item in parsed if isinstance(item, str) and item)


class ScanRepository:
    """Repositório assíncrono para persistência e consulta de Scans."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def release_connection(self) -> None:
        """Libera conexão do pool antes de I/O de streaming, CPU pesada ou chamadas externas."""
        if hasattr(self, "_session") and self._session is not None:
            await self._session.rollback()
            await self._session.close()

    async def create(
        self,
        target: str,
        scan_type: ScanType,
        triggered_by_id: UUID,
        *,
        artifact_sha256: str | None = None,
        artifact_kind: str | None = None,
        ruleset_version: str | None = None,
        dedup_key: str | None = None,
    ) -> Scan:
        normalized_sha = artifact_sha256.lower() if artifact_sha256 is not None else None
        normalized_dedup = dedup_key.lower() if dedup_key is not None else None
        scan = Scan(
            target=_clean_db_text(target, 2048),
            scan_type=scan_type,
            status=ScanStatus.PENDING,
            triggered_by_id=triggered_by_id,
            risk_score=0.0,
            artifact_sha256=_clean_db_text(normalized_sha, 64),
            artifact_kind=_clean_db_text(artifact_kind, 32),
            ruleset_version=_clean_db_text(ruleset_version, 64),
            dedup_key=_clean_db_text(normalized_dedup, 64),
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

    async def get_latest_completed_by_sha256(
        self,
        sha256: str,
        *,
        triggered_by_id: UUID | None = None,
        ruleset_version: str | None = None,
        scan_type: ScanType | None = None,
        artifact_kind: str | None = None,
        dedup_key: str | None = None,
    ) -> Scan | None:
        """Retorna o scan COMPLETED mais recente para um SHA-256 com escopo BOLA/ruleset/dedup."""
        conditions = [
            Scan.artifact_sha256 == sha256.lower(),
            Scan.status == ScanStatus.COMPLETED,
        ]
        if triggered_by_id is not None:
            conditions.append(Scan.triggered_by_id == triggered_by_id)
        if ruleset_version is not None:
            conditions.append(Scan.ruleset_version == ruleset_version)
        if scan_type is not None:
            conditions.append(Scan.scan_type == scan_type)
        if artifact_kind is not None:
            conditions.append(Scan.artifact_kind == artifact_kind)
        if dedup_key is not None:
            conditions.append(Scan.dedup_key == dedup_key.lower())
        stmt = (
            select(Scan)
            .options(selectinload(Scan.findings))
            .where(*conditions)
            .order_by(Scan.created_at.desc())
            .limit(1)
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
        *,
        intel_sha256: str | None = None,
        files_scanned: int | None = None,
        files_skipped: int | None = None,
        size_bytes: int | None = None,
    ) -> Scan:
        """Persiste todos os achados (incluindo KEV/EPSS/CVEs) e marca COMPLETED."""
        scan.status = ScanStatus.COMPLETED
        scan.risk_score = risk_score
        if intel_sha256 is not None:
            scan.intel_sha256 = _clean_db_text(intel_sha256.lower(), 64)
        if files_scanned is not None:
            scan.files_scanned = files_scanned
        if files_skipped is not None:
            scan.files_skipped = files_skipped
        if size_bytes is not None:
            scan.size_bytes = size_bytes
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
                in_cisa_kev=raw.in_cisa_kev is True,
                epss_score=_sanitize_epss_score(raw.epss_score),
                cve_ids=_serialize_cve_ids(raw.cve_ids),
                cvss_vector=_clean_db_text(raw.cvss_vector, 512),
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
