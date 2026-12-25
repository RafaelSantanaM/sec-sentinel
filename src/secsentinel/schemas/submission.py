"""Contratos Pydantic para submissão e consulta por hash de artefatos e URLs."""

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, Field, field_validator

from secsentinel.models.scan import ScanStatus
from secsentinel.scanners.network import (
    is_forbidden_hostname,
    is_forbidden_ip,
    parse_http_target,
    parse_ip_literal,
)
from secsentinel.schemas.scan import FindingRead
from secsentinel.services.risk_engine import PriorityTier, SecurityVerdict


class UrlSubmissionCreate(BaseModel):
    """Contrato de entrada para submissão síncrona de URL com proteção Anti-SSRF."""

    target_url: str = Field(
        min_length=8,
        max_length=2048,
        description="URL HTTP/HTTPS pública para auditoria ativa (Mini-DAST).",
    )
    force_rescan: bool = False
    probe_discovery: bool = True

    @field_validator("target_url")
    @classmethod
    def prevent_ssrf_on_target_url(cls, value: str) -> str:
        """Reutiliza validações canônicas de rede contra SSRF (OWASP API7:2023)."""
        _scheme, hostname, _port = parse_http_target(value)
        if is_forbidden_hostname(hostname):
            raise ValueError("SSRF BLOCKED: Hostnames locais ou internos não são permitidos.")

        ip = parse_ip_literal(hostname)
        if ip is not None and is_forbidden_ip(ip):
            raise ValueError("SSRF BLOCKED: O destino resolve para um endereço não permitido.")
        return value.strip()


class SubmissionReportResponse(BaseModel):
    """Relatório consolidado de análise de artefato/URL (fresh ou cache hit por SHA-256)."""

    scan_id: UUID
    sha256: str
    artifact_name: str
    artifact_kind: str
    ruleset_version: str | None = None
    size_bytes: int | None = None
    files_scanned: int | None = None
    files_skipped: int | None = None
    intel_sha256: str | None = None
    coverage_warning: str | None = None
    cache_hit: bool
    status: ScanStatus
    risk_score: float
    verdict: SecurityVerdict
    priority_tier: PriorityTier
    kev_findings_count: int = 0
    max_epss_score: float | None = None
    total_findings: int
    severity_breakdown: dict[str, int]
    category_breakdown: dict[str, int]
    created_at: datetime
    findings: list[FindingRead] = []
