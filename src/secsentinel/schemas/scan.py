from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from secsentinel.models.finding import ScannerCategory, SeverityLevel
from secsentinel.models.scan import ScanStatus, ScanType
from secsentinel.scanners.network import (
    BLOCKED_HOSTNAMES,
    is_forbidden_hostname,
    is_forbidden_ip,
    parse_http_target,
    parse_ip_literal,
)
from secsentinel.scanners.sanitize import safe_json_loads
from secsentinel.services.risk_engine import PriorityTier, SecurityVerdict

__all__ = [
    "BLOCKED_HOSTNAMES",
    "FindingRead",
    "ScanCreate",
    "ScanEnqueueResponse",
    "ScanExecutiveReport",
    "ScanRead",
]


class FindingRead(BaseModel):
    """DTO de saída para uma vulnerabilidade detectada."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    category: ScannerCategory
    severity: SeverityLevel
    cvss_score: float
    title: str
    description: str
    file_path: str | None = None
    line_number: int | None = None
    cwe_id: str | None = None
    owasp_category: str | None = None
    remediation: str
    in_cisa_kev: bool = False
    epss_score: float | None = None
    cve_ids: list[str] = Field(default_factory=list)
    cvss_vector: str | None = None

    @field_validator("cve_ids", mode="before")
    @classmethod
    def coerce_cve_ids(cls, value: object) -> list[str]:
        if value is None:
            return []
        if isinstance(value, str):
            parsed = safe_json_loads(value)
            if not isinstance(parsed, list):
                return []
            return [item for item in parsed if isinstance(item, str) and item]
        if isinstance(value, (list, tuple)):
            return [item for item in value if isinstance(item, str) and item]
        return []


class ScanCreate(BaseModel):
    """
    Contrato de entrada para disparo de auditoria assíncrona.
    Inclui proteção rigorosa contra Server-Side Request Forgery (SSRF) e DoS por payload gigante.
    """

    target_url: str = Field(
        min_length=8,
        max_length=2048,
        description="URL HTTPS pública do repositório/PR ou da API alvo.",
    )
    scan_type: ScanType = ScanType.FULL_AUDIT
    code_snippet: str | None = Field(
        default=None,
        max_length=200_000,  # Limita a ~200KB para prevenir DoS de memória no Redis/Worker
        description="Diff ou código-fonte opcional do PR para análise estática e de segredos.",
    )

    @field_validator("target_url")
    @classmethod
    def prevent_ssrf_on_target_url(cls, v: str) -> str:
        """
        DEFESA CONTRA SSRF (OWASP API7:2023):
        1. Aceita apenas esquemas http:// ou https:// (bloqueia file://, gopher://, dict://).
        2. Bloqueia localhost e hostnames internos de cloud metadata.
        3. Se o host for um IP literal, bloqueia loopback (127.0.0.1, ::1), redes privadas
           (10.x, 172.16-31.x, 192.168.x) e Link-Local/AWS IMDS (169.254.169.254).
        """
        _scheme, hostname, _port = parse_http_target(v)

        if is_forbidden_hostname(hostname):
            raise ValueError("SSRF BLOCKED: Hostnames locais ou internos não são permitidos.")

        # Verifica se o hostname é um endereço IP literal (IPv4 ou IPv6, inclusive embutidos)
        ip = parse_ip_literal(hostname)
        if ip is None:
            return v.strip()

        if is_forbidden_ip(ip):
            raise ValueError(
                f"SSRF BLOCKED: O endereço IP '{ip.compressed}' pertence a uma faixa privada, "
                "loopback ou reservada (ex: Cloud Metadata 169.254.169.254)."
            )

        return v.strip()


class ScanEnqueueResponse(BaseModel):
    """Resposta imediata (HTTP 202 Accepted) ao enfileirar um job de scan."""

    scan_id: UUID
    status: ScanStatus
    celery_task_id: str
    message: str = "Scan enfileirado com sucesso para processamento em segundo plano."


class ScanRead(BaseModel):
    """Representação completa de um Scan e suas vulnerabilidades."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    target: str
    scan_type: ScanType
    status: ScanStatus
    triggered_by_id: UUID
    celery_task_id: str | None = None
    risk_score: float
    error_message: str | None = None
    created_at: datetime
    updated_at: datetime
    findings: list[FindingRead] = []


class ScanExecutiveReport(BaseModel):
    """
    Relatório Executivo e de CI/CD Gate consolidado de um Scan:
    Inclui o veredito (PASS/WARN/BLOCK), pontuação de risco (0-10),
    contagem por severidade/categoria e vulnerabilidades ordenadas por criticidade.
    """

    scan_id: UUID
    target: str
    scan_type: ScanType
    status: ScanStatus
    risk_score: float
    verdict: SecurityVerdict
    total_findings: int
    severity_breakdown: dict[str, int]
    category_breakdown: dict[str, int]
    kev_findings_count: int = 0
    max_epss_score: float | None = None
    priority_tier: PriorityTier = PriorityTier.SCHEDULE
    created_at: datetime
    findings: list[FindingRead] = []
