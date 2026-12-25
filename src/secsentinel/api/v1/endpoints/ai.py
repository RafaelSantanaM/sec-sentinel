"""Endpoint stateless e opt-in do Copiloto de IA plugável (advisory-only)."""

from __future__ import annotations

import asyncio
import weakref
from collections.abc import Sequence
from typing import Annotated, Protocol
from uuid import UUID

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from secsentinel.ai.models import (
    AI_MAX_API_KEY_CHARS,
    DEFAULT_MODELS,
    AIAnalysisResult,
    AIConfig,
    AIConfigurationError,
    AIPolicyError,
    AIProviderError,
    AIProviderKind,
    AIResponseValidationError,
)
from secsentinel.ai.providers import analyze_findings_with_ai
from secsentinel.api.deps import get_current_user
from secsentinel.core.config import settings
from secsentinel.core.rate_limit import limiter
from secsentinel.db.session import get_db_session
from secsentinel.models.user import User
from secsentinel.repositories.scan_repo import ScanRepository, parse_cve_ids
from secsentinel.scanners.base import RawFinding
from secsentinel.scanners.sanitize import sanitize_terminal_text
from secsentinel.schemas.ai import (
    AIAnalysisResponse,
    AIAnalyzeRequest,
    AIAssistedHypothesisRead,
    AIFindingTriageRead,
)
from secsentinel.services.risk_engine import (
    RiskAssessment,
    _sanitize_cvss_score,
    calculate_risk_assessment,
)
from secsentinel.services.scan_service import (
    ScanAccessDeniedError,
    ScanNotFoundError,
    ScanService,
)

router = APIRouter(prefix="/ai", tags=["AI Copilot"])

_AI_MAX_CONCURRENT_CALLS = 4
_AI_SEMAPHORES: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Semaphore] = (
    weakref.WeakKeyDictionary()
)


def _get_ai_semaphore() -> asyncio.Semaphore:
    loop = asyncio.get_running_loop()
    sem = _AI_SEMAPHORES.get(loop)
    if sem is None:
        sem = asyncio.Semaphore(_AI_MAX_CONCURRENT_CALLS)
        _AI_SEMAPHORES[loop] = sem
    return sem


class AIAnalyzerFn(Protocol):
    """Assinatura injetável do analisador de IA para desacoplamento e testes offline."""

    async def __call__(
        self,
        findings: Sequence[RawFinding],
        *,
        config: AIConfig,
        target: str,
        code_snippet: str | None = None,
        assessment: RiskAssessment | None = None,
    ) -> AIAnalysisResult: ...


def get_scan_repo(
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> ScanRepository:
    return ScanRepository(session)


def get_ai_analyzer() -> AIAnalyzerFn:
    return analyze_findings_with_ai


def _parse_allowed_hosts(raw: str) -> frozenset[str]:
    hosts = {part.strip().rstrip(".").lower() for part in raw.split(",") if part.strip()}
    return frozenset(hosts)


@router.post(
    "/analyze/{scan_id}",
    response_model=AIAnalysisResponse,
    status_code=status.HTTP_200_OK,
)
@limiter.limit("10/minute")
async def analyze_scan_with_ai(
    request: Request,
    scan_id: UUID,
    payload: AIAnalyzeRequest,
    current_user: Annotated[User, Depends(get_current_user)],
    scan_repo: Annotated[ScanRepository, Depends(get_scan_repo)],
    analyzer: Annotated[AIAnalyzerFn, Depends(get_ai_analyzer)],
    x_ai_api_key: Annotated[str | None, Header(alias="X-AI-Api-Key")] = None,
) -> AIAnalysisResponse:
    """
    Executa triagem consultiva (stateless, advisory-only) sobre um Scan existente.
    - Chaves BYOK (`X-AI-Api-Key`) e respostas LLM jamais são persistidas ou logadas.
    - Achados, `risk_score`, `verdict` e `priority_tier` determinísticos permanecem inalterados.
    """
    if not settings.SECSENTINEL_AI_ENABLED:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="O copiloto de IA está desabilitado neste ambiente.",
        )

    effective_provider = (
        payload.provider
        if payload.provider is not None
        else AIProviderKind(settings.SECSENTINEL_AI_DEFAULT_PROVIDER)
    )
    if payload.model is not None and payload.model.strip():
        effective_model = payload.model.strip()
    elif settings.SECSENTINEL_AI_DEFAULT_MODEL.strip():
        effective_model = settings.SECSENTINEL_AI_DEFAULT_MODEL.strip()
    else:
        effective_model = DEFAULT_MODELS[effective_provider]

    allowed_hosts = _parse_allowed_hosts(settings.SECSENTINEL_AI_ALLOWED_HOSTS)

    effective_base_url: str | None
    if payload.base_url is not None:
        if effective_provider != AIProviderKind.OPENAI_COMPATIBLE:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="base_url customizado só é permitido para openai_compatible.",
            )
        effective_base_url = payload.base_url.strip()
    elif effective_provider == AIProviderKind.OLLAMA:
        effective_base_url = settings.SECSENTINEL_OLLAMA_BASE_URL.strip() or None
    else:
        effective_base_url = None

    if effective_provider == AIProviderKind.OPENAI_COMPATIBLE and not allowed_hosts:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="SECSENTINEL_AI_ALLOWED_HOSTS deve estar configurado para openai_compatible.",
        )

    if x_ai_api_key is not None and len(x_ai_api_key) > AI_MAX_API_KEY_CHARS:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Cabeçalho X-AI-Api-Key excede o tamanho máximo permitido.",
        )

    default_provider = AIProviderKind(settings.SECSENTINEL_AI_DEFAULT_PROVIDER)
    # BYOK via header explícito não faz fallback; chave do servidor exige escopo exato.
    if x_ai_api_key is not None:
        effective_api_key: str | None = x_ai_api_key.strip() or None
    elif (
        settings.SECSENTINEL_AI_API_KEY is not None
        and payload.base_url is None
        and effective_provider == default_provider
        and effective_provider != AIProviderKind.OLLAMA
    ):
        effective_api_key = settings.SECSENTINEL_AI_API_KEY.get_secret_value()
    else:
        effective_api_key = None

    scan_service = ScanService(scan_repo)
    try:
        scan = await scan_service.get_scan_for_user(scan_id, current_user)
    except ScanNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except ScanAccessDeniedError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        ) from exc

    sorted_models = sorted(
        scan.findings,
        key=lambda f: _sanitize_cvss_score(f.cvss_score),
        reverse=True,
    )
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
        for f in sorted_models
    ]
    assessment = calculate_risk_assessment(raw_findings)
    scan_uuid = scan.id
    scan_target = scan.target

    # Libera a conexão PostgreSQL antes de construir prompt e aguardar chamada HTTP externa.
    await scan_repo.release_connection()

    try:
        config = AIConfig(
            provider=effective_provider,
            model=effective_model,
            api_key=effective_api_key,
            base_url=effective_base_url,
            timeout_seconds=settings.SECSENTINEL_AI_TIMEOUT_SECONDS,
            allow_custom_base_url=(effective_provider == AIProviderKind.OPENAI_COMPATIBLE),
            allowed_hosts=allowed_hosts,
        )
    except (AIPolicyError, AIConfigurationError) as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=sanitize_terminal_text(str(exc), max_len=240, single_line=True),
        ) from exc

    sem = _get_ai_semaphore()
    if sem.locked():
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Capacidade simultânea do copiloto de IA atingida. Tente novamente.",
        )

    async with sem:
        try:
            ai_result = await analyzer(
                raw_findings,
                config=config,
                target=scan_target,
                code_snippet=payload.code_snippet,
                assessment=assessment,
            )
        except (AIPolicyError, AIConfigurationError) as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=sanitize_terminal_text(str(exc), max_len=240, single_line=True),
            ) from exc
        except (AIResponseValidationError, AIProviderError) as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=sanitize_terminal_text(str(exc), max_len=240, single_line=True),
            ) from exc

    return AIAnalysisResponse(
        scan_id=scan_uuid,
        deterministic_risk_score=assessment.risk_score,
        deterministic_verdict=assessment.verdict,
        deterministic_priority_tier=assessment.priority_tier,
        advisory_only=True,
        provider=ai_result.provider,
        model=ai_result.model,
        executive_summary=ai_result.executive_summary,
        finding_triages=[
            AIFindingTriageRead(
                finding_index=t.finding_index,
                explanation=t.explanation,
                remediation_patch=t.remediation_patch,
                false_positive_suspect=t.false_positive_suspect,
                false_positive_reason=t.false_positive_reason,
                confidence=t.confidence,
            )
            for t in ai_result.finding_triages
        ],
        ai_assisted_hypotheses=[
            AIAssistedHypothesisRead(
                title=h.title,
                severity=h.severity,
                cwe_id=h.cwe_id,
                description=h.description,
                recommendation=h.recommendation,
                source="ai_assisted",
            )
            for h in ai_result.ai_assisted_hypotheses
        ],
        redacted_secrets_count=ai_result.redacted_secrets_count,
        injection_signals_detected=ai_result.injection_signals_detected,
    )
