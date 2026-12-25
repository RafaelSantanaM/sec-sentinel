"""Endpoints de submissão direta (arquivo streaming, URL Anti-SSRF e lookup por SHA-256)."""

from __future__ import annotations

import asyncio
import hashlib
import logging
import re
import threading
from pathlib import Path
from typing import Annotated

import httpx
from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.concurrency import run_in_threadpool

from secsentinel.api.deps import get_current_user
from secsentinel.api.v1.endpoints.intel import get_intel_dir
from secsentinel.core.rate_limit import limiter
from secsentinel.db.session import get_db_session
from secsentinel.models.scan import Scan, ScanType
from secsentinel.models.user import User, UserRole
from secsentinel.repositories.scan_repo import ScanRepository, parse_cve_ids
from secsentinel.scanners.base import RawFinding
from secsentinel.scanners.dast.engine import APIProber, SSRFResolutionError
from secsentinel.scanners.network import sanitize_url_for_output
from secsentinel.scanners.sanitize import sanitize_terminal_text
from secsentinel.schemas.scan import FindingRead
from secsentinel.schemas.submission import SubmissionReportResponse, UrlSubmissionCreate
from secsentinel.services.risk_engine import _sanitize_cvss_score, calculate_risk_assessment
from secsentinel.submissions.archive import (
    MAX_UPLOAD_BYTES,
    ArtifactKind,
    ArtifactValidationError,
    compute_file_dedup_key,
    compute_url_dedup_key,
    compute_url_sha256,
    detect_artifact_kind,
    sanitize_artifact_name,
)
from secsentinel.submissions.engine import (
    RULESET_VERSION,
    ArtifactScanResult,
    scan_artifact_bytes,
    scan_url_submission,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/submissions", tags=["Artifact Submissions"])

_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_ARTIFACT_PREFIX = "artifact:"
_UPLOAD_STREAM_TIMEOUT_SECONDS = 30.0
_FILE_SCAN_TIMEOUT_SECONDS = 15.0
_URL_SCAN_TIMEOUT_SECONDS = 20.0
_FILE_SCAN_SEMAPHORE = threading.BoundedSemaphore(2)
_GENERIC_SSRF_DETAIL = "SSRF BLOCKED: O destino resolve para um endereço não permitido."
_COVERAGE_WARNING_TEXT = "Nenhum arquivo elegível foi analisado (todos os membros foram ignorados)."


def get_scan_repo(
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> ScanRepository:
    return ScanRepository(session)


def get_dast_prober() -> APIProber | None:
    return None


def _is_privileged(user: User) -> bool:
    return user.role in (UserRole.ADMIN, UserRole.AUDITOR)


def _display_artifact_name(scan: Scan) -> str:
    if scan.target.startswith(_ARTIFACT_PREFIX):
        return sanitize_artifact_name(scan.target[len(_ARTIFACT_PREFIX) :])
    return sanitize_url_for_output(scan.target)


def _build_submission_response(
    scan: Scan,
    *,
    cache_hit: bool,
) -> SubmissionReportResponse:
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
    sorted_findings = sorted(
        scan.findings,
        key=lambda f: _sanitize_cvss_score(f.cvss_score),
        reverse=True,
    )
    coverage_warning = (
        _COVERAGE_WARNING_TEXT
        if scan.files_scanned == 0 and (scan.files_skipped or 0) > 0
        else None
    )
    return SubmissionReportResponse(
        scan_id=scan.id,
        sha256=scan.artifact_sha256 or "",
        artifact_name=_display_artifact_name(scan),
        artifact_kind=scan.artifact_kind or ArtifactKind.FILE.value,
        ruleset_version=scan.ruleset_version,
        size_bytes=scan.size_bytes,
        files_scanned=scan.files_scanned,
        files_skipped=scan.files_skipped,
        intel_sha256=scan.intel_sha256,
        coverage_warning=coverage_warning,
        cache_hit=cache_hit,
        status=scan.status,
        risk_score=assessment.risk_score,
        verdict=assessment.verdict,
        priority_tier=assessment.priority_tier,
        kev_findings_count=assessment.kev_findings_count,
        max_epss_score=assessment.max_epss_score,
        total_findings=assessment.total_findings,
        severity_breakdown=assessment.severity_breakdown,
        category_breakdown=assessment.category_breakdown,
        created_at=scan.created_at,
        findings=[FindingRead.model_validate(f) for f in sorted_findings],
    )


def _validate_content_length_header(request: Request) -> None:
    cl_values = request.headers.getlist("content-length")
    if len(cl_values) > 1:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cabeçalho Content-Length duplicado inválido.",
        )
    if len(cl_values) == 1:
        raw_val = cl_values[0].strip()
        if not raw_val or not raw_val.isascii() or not raw_val.isdigit():
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Cabeçalho Content-Length inválido.",
            )
        if int(raw_val) > MAX_UPLOAD_BYTES:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail=f"Arquivo excede o limite máximo de {MAX_UPLOAD_BYTES} bytes.",
            )


@router.post(
    "/file",
    response_model=SubmissionReportResponse,
    status_code=status.HTTP_201_CREATED,
)
@limiter.limit("10/minute")
async def submit_file_artifact(
    request: Request,
    response: Response,
    current_user: Annotated[User, Depends(get_current_user)],
    scan_repo: Annotated[ScanRepository, Depends(get_scan_repo)],
    intel_dir: Annotated[Path | None, Depends(get_intel_dir)],
    force_rescan: bool = False,
    x_filename: Annotated[str | None, Header(alias="X-Filename")] = None,
) -> SubmissionReportResponse:
    """
    Recebe stream binário (`application/octet-stream` + header opcional `X-Filename`),
    calcula SHA-256 em trânsito, deduplica estritamente por usuário/tipo/ruleset e analisa
    em memória sem gravar o artefato não confiável em disco (sem `python-multipart`).
    """
    user_id = current_user.id

    content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if content_type.startswith("multipart/"):
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail="Use Content-Type application/octet-stream e o header opcional X-Filename.",
        )

    _validate_content_length_header(request)
    await scan_repo.release_connection()

    buf = bytearray()
    hasher = hashlib.sha256()
    try:
        async with asyncio.timeout(_UPLOAD_STREAM_TIMEOUT_SECONDS):
            async for chunk in request.stream():
                if not chunk:
                    continue
                if len(buf) + len(chunk) > MAX_UPLOAD_BYTES:
                    raise HTTPException(
                        status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                        detail=f"Arquivo excede o limite máximo de {MAX_UPLOAD_BYTES} bytes.",
                    )
                buf.extend(chunk)
                hasher.update(chunk)
    except TimeoutError as exc:
        raise HTTPException(
            status_code=status.HTTP_408_REQUEST_TIMEOUT,
            detail="Tempo limite excedido ao receber o upload do artefato.",
        ) from exc

    if not buf:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Corpo da requisição vazio.",
        )

    raw_bytes = bytes(buf)
    buf.clear()
    del buf

    sha256 = hasher.hexdigest()
    safe_name = sanitize_artifact_name(x_filename)
    kind = detect_artifact_kind(raw_bytes, safe_name)
    dedup_key = compute_file_dedup_key(sha256, kind, safe_name, RULESET_VERSION)

    if not force_rescan:
        cached = await scan_repo.get_latest_completed_by_sha256(
            sha256,
            triggered_by_id=user_id,
            ruleset_version=RULESET_VERSION,
            scan_type=ScanType.ARTIFACT_AUDIT,
            artifact_kind=kind.value,
            dedup_key=dedup_key,
        )
        if cached is not None:
            response.status_code = status.HTTP_200_OK
            return _build_submission_response(cached, cache_hit=True)

    await scan_repo.release_connection()

    if not _FILE_SCAN_SEMAPHORE.acquire(blocking=False):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Capacidade de análise de artefatos momentaneamente esgotada.",
        )

    def _scan_with_slot() -> ArtifactScanResult:
        try:
            return scan_artifact_bytes(
                raw_bytes,
                safe_name,
                intel_dir=intel_dir,
                use_intel=True,
                check_osv=False,
                precomputed_sha256=sha256,
            )
        finally:
            _FILE_SCAN_SEMAPHORE.release()

    try:
        async with asyncio.timeout(_FILE_SCAN_TIMEOUT_SECONDS):
            result = await run_in_threadpool(_scan_with_slot)
    except TimeoutError as exc:
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="Tempo limite excedido ao analisar o artefato.",
        ) from exc
    except ArtifactValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=sanitize_terminal_text(str(exc), max_len=240, single_line=True),
        ) from exc

    scan = await scan_repo.create(
        target=f"{_ARTIFACT_PREFIX}{safe_name}",
        scan_type=ScanType.ARTIFACT_AUDIT,
        triggered_by_id=user_id,
        artifact_sha256=result.sha256,
        artifact_kind=result.artifact_kind.value,
        ruleset_version=result.ruleset_version,
        dedup_key=dedup_key,
    )
    completed = await scan_repo.complete_scan_with_findings(
        scan=scan,
        raw_findings=result.findings,
        risk_score=result.assessment.risk_score,
        intel_sha256=result.intel_sha256,
        files_scanned=result.files_scanned,
        files_skipped=result.files_skipped,
        size_bytes=result.size_bytes,
    )
    response.status_code = status.HTTP_201_CREATED
    return _build_submission_response(completed, cache_hit=False)


@router.post(
    "/url",
    response_model=SubmissionReportResponse,
    status_code=status.HTTP_201_CREATED,
)
@limiter.limit("10/minute")
async def submit_url_target(
    request: Request,
    response: Response,
    payload: UrlSubmissionCreate,
    current_user: Annotated[User, Depends(get_current_user)],
    scan_repo: Annotated[ScanRepository, Depends(get_scan_repo)],
    intel_dir: Annotated[Path | None, Depends(get_intel_dir)],
    dast_prober: Annotated[APIProber | None, Depends(get_dast_prober)],
) -> SubmissionReportResponse:
    """
    Executa auditoria síncrona Mini-DAST com validação Anti-SSRF, deduplicação por
    SHA-256 canônico da URL e isolamento estrito por usuário/ruleset/opções.
    """
    user_id = current_user.id

    try:
        url_sha256 = compute_url_sha256(payload.target_url)
    except ValueError as exc:
        detail = _GENERIC_SSRF_DETAIL if "SSRF" in str(exc).upper() else "URL alvo inválida."
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=detail,
        ) from exc

    dedup_key = compute_url_dedup_key(
        url_sha256,
        probe_discovery=payload.probe_discovery,
        ruleset_version=RULESET_VERSION,
    )

    if not payload.force_rescan:
        cached = await scan_repo.get_latest_completed_by_sha256(
            url_sha256,
            triggered_by_id=user_id,
            ruleset_version=RULESET_VERSION,
            scan_type=ScanType.API_AUDIT,
            artifact_kind=ArtifactKind.URL.value,
            dedup_key=dedup_key,
        )
        if cached is not None:
            response.status_code = status.HTTP_200_OK
            return _build_submission_response(cached, cache_hit=True)

    await scan_repo.release_connection()

    try:
        async with asyncio.timeout(_URL_SCAN_TIMEOUT_SECONDS):
            result = await scan_url_submission(
                payload.target_url,
                probe_discovery=payload.probe_discovery,
                intel_dir=intel_dir,
                use_intel=True,
                dast_prober=dast_prober,
            )
    except TimeoutError as exc:
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="Tempo limite excedido ao sondar o endpoint alvo.",
        ) from exc
    except SSRFResolutionError as exc:
        logger.warning(
            "SSRF bloqueado em submissão de URL: %s",
            sanitize_terminal_text(str(exc), max_len=200, single_line=True),
        )
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=_GENERIC_SSRF_DETAIL,
        ) from exc
    except ValueError as exc:
        detail = (
            _GENERIC_SSRF_DETAIL
            if "SSRF" in str(exc).upper()
            else "URL alvo inválida para análise."
        )
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=detail,
        ) from exc
    except (httpx.HTTPError, httpx.InvalidURL, OSError) as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Falha ao conectar ao endpoint alvo (erro de rede, TLS ou timeout).",
        ) from exc

    scan = await scan_repo.create(
        target=sanitize_url_for_output(payload.target_url),
        scan_type=ScanType.API_AUDIT,
        triggered_by_id=user_id,
        artifact_sha256=result.sha256,
        artifact_kind=ArtifactKind.URL.value,
        ruleset_version=result.ruleset_version,
        dedup_key=dedup_key,
    )
    completed = await scan_repo.complete_scan_with_findings(
        scan=scan,
        raw_findings=result.findings,
        risk_score=result.assessment.risk_score,
        intel_sha256=result.intel_sha256,
        files_scanned=result.files_scanned,
        files_skipped=result.files_skipped,
        size_bytes=result.size_bytes,
    )
    response.status_code = status.HTTP_201_CREATED
    return _build_submission_response(completed, cache_hit=False)


@router.get("/hash/{sha256}", response_model=SubmissionReportResponse)
@limiter.limit("30/minute")
async def get_submission_by_sha256(
    request: Request,
    sha256: str,
    current_user: Annotated[User, Depends(get_current_user)],
    scan_repo: Annotated[ScanRepository, Depends(get_scan_repo)],
) -> SubmissionReportResponse:
    """
    Consulta o último resultado concluído para um SHA-256 (64 hex).
    Isolamento BOLA: DEVELOPER consulta apenas suas próprias submissões.
    """
    if _SHA256_HEX_RE.fullmatch(sha256) is None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Hash SHA-256 inválido (esperados exatamente 64 caracteres hexadecimais).",
        )

    owner_scope = None if _is_privileged(current_user) else current_user.id
    scan = await scan_repo.get_latest_completed_by_sha256(
        sha256.lower(),
        triggered_by_id=owner_scope,
    )
    if scan is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Nenhuma submissão concluída encontrada para o hash informado.",
        )

    return _build_submission_response(scan, cache_hit=True)
