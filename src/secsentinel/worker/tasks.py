import asyncio
import logging
from pathlib import Path
from typing import Any
from uuid import UUID

import redis
from redis.exceptions import RedisError

from secsentinel.core.config import settings
from secsentinel.db.session import AsyncSessionLocal, engine
from secsentinel.intel.feeds import (
    ThreatIntelSyncError,
    ThreatIntelSyncLockedError,
    sync_threat_intel,
)
from secsentinel.intel.store import ThreatIntelStoreError
from secsentinel.repositories.scan_repo import ScanRepository, parse_cve_ids
from secsentinel.scanners.base import RawFinding
from secsentinel.scanners.sanitize import sanitize_terminal_text
from secsentinel.services.risk_engine import calculate_risk_assessment
from secsentinel.services.scan_service import ScanService
from secsentinel.worker.celery_app import celery_app

logger = logging.getLogger(__name__)

_INTEL_SYNC_LOCK_KEY = "secsentinel:intel:sync:lock"
_RELEASE_LOCK_LUA = (
    "if redis.call('get', KEYS[1]) == ARGV[1] then "
    "return redis.call('del', KEYS[1]) else return 0 end"
)


def _configured_intel_dir() -> Path | None:
    raw = settings.SECSENTINEL_INTEL_DIR.strip()
    return Path(raw) if raw else None


def _release_redis_sync_lock(lock_token: str) -> None:
    client = redis.Redis.from_url(
        settings.REDIS_URL,
        socket_connect_timeout=2.0,
        socket_timeout=2.0,
    )
    try:
        client.eval(_RELEASE_LOCK_LUA, 1, _INTEL_SYNC_LOCK_KEY, lock_token)
    except (RedisError, OSError) as exc:
        safe_msg = sanitize_terminal_text(type(exc).__name__, max_len=64, single_line=True)
        logger.warning("Falha ao liberar lock Redis de threat intel: %s", safe_msg)
    finally:
        client.close()


async def _run_scan_pipeline_async(
    scan_id: UUID,
    code_snippet: str | None = None,
) -> dict[str, Any]:
    """Abre uma AsyncSession dedicada do worker e delega ao ScanService.execute_scan_pipeline."""
    try:
        async with AsyncSessionLocal() as session:
            scan_repo = ScanRepository(session)
            scan_service = ScanService(
                scan_repo=scan_repo,
                intel_dir=_configured_intel_dir(),
            )
            scan = await scan_service.execute_scan_pipeline(
                scan_id=scan_id,
                code_snippet=code_snippet,
            )
    finally:
        await engine.dispose()

    raw_findings = [
        RawFinding(
            category=f.category,
            severity=f.severity,
            cvss_score=f.cvss_score,
            title=f.title,
            description=f.description,
            remediation=f.remediation,
            file_path=f.file_path,
            line_number=f.line_number,
            cwe_id=f.cwe_id,
            owasp_category=f.owasp_category,
            in_cisa_kev=f.in_cisa_kev is True,
            epss_score=f.epss_score,
            cve_ids=parse_cve_ids(f.cve_ids),
            cvss_vector=f.cvss_vector,
        )
        for f in scan.findings
    ]
    assessment = calculate_risk_assessment(raw_findings)
    return {
        "scan_id": str(scan.id),
        "status": scan.status.value,
        "scan_type": scan.scan_type.value,
        "risk_score": scan.risk_score,
        "verdict": assessment.verdict.value,
        "total_findings": assessment.total_findings,
    }


@celery_app.task(name="secsentinel.execute_security_scan", bind=True, max_retries=2)  # type: ignore[untyped-decorator]
def execute_security_scan_task(
    self: Any,
    scan_id: str,
    target_url: str,
    scan_type: str,
    code_snippet: str | None = None,
) -> dict[str, Any]:
    """
    Task assíncrona executada pelo Celery Worker:
    Abre uma AsyncSession própria e delega para ScanService.execute_scan_pipeline,
    persistindo transições de status (RUNNING -> COMPLETED / FAILED) e Findings no banco.
    """
    logger.info(
        "Iniciando processamento assíncrono do Scan ID=%s (type=%s, target=%s)",
        scan_id,
        scan_type,
        target_url,
    )
    return asyncio.run(
        _run_scan_pipeline_async(
            scan_id=UUID(scan_id),
            code_snippet=code_snippet,
        )
    )


@celery_app.task(  # type: ignore[untyped-decorator]
    name="secsentinel.sync_threat_intel",
    bind=True,
    ignore_result=True,
    soft_time_limit=120,
    time_limit=150,
)
def sync_threat_intel_task(
    self: Any,
    include_epss: bool = True,
    lock_token: str | None = None,
) -> dict[str, Any]:
    """
    Task periódica/manual executada pelo Celery Worker:
    Sincroniza feeds oficiais CISA KEV e FIRST EPSS sem expor caminhos internos (CWE-209).
    """
    logger.info("Iniciando sincronização de threat intelligence (include_epss=%s)", include_epss)
    try:
        report = asyncio.run(
            sync_threat_intel(
                intel_dir=_configured_intel_dir(),
                include_epss=include_epss,
            )
        )
    except ThreatIntelSyncLockedError:
        logger.info("Sincronização ignorada: outra execução já detém o lock.")
        return {"status": "skipped", "reason": "sync_already_running"}
    except (ThreatIntelSyncError, ThreatIntelStoreError, OSError) as exc:
        safe_err = sanitize_terminal_text(str(exc), max_len=240, single_line=True)
        logger.error("Falha na sincronização de threat intelligence: %s", safe_err)
        raise RuntimeError("Falha ao sincronizar feeds de threat intelligence.") from None
    finally:
        if lock_token:
            _release_redis_sync_lock(lock_token)

    return {
        "updated_at": report.updated_at,
        "cisa_kev_count": report.cisa_kev_count,
        "epss_count": report.epss_count,
        "sha256": report.sha256,
        "warnings": list(report.warnings),
    }
