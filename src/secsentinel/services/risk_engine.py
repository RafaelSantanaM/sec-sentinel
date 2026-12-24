import math
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum

from secsentinel.models.finding import ScannerCategory, SeverityLevel
from secsentinel.scanners.base import RawFinding


class SecurityVerdict(StrEnum):
    """
    Veredito de Quality Gate para esteiras de CI/CD (GitHub Actions / GitLab CI):
    - PASS: Sem achados de médio/alto risco (PR liberado para merge).
    - WARN: Achados de risco moderado (requer revisão manual do time).
    - BLOCK: Achados HIGH ou CRITICAL (bloqueia o merge do Pull Request!).
    """

    PASS = "PASS"  # noqa: S105
    WARN = "WARN"
    BLOCK = "BLOCK"


class PriorityTier(StrEnum):
    """
    Faixa de priorização threat-aware (CVSS + EPSS + CISA KEV) do RiskEngine v2:
    - IMMEDIATE_KEV: Exploração ativa confirmada (CISA KEV); ação imediata.
    - FIX_FIRST: EPSS >= 0.50 com `final_score >= 7.0` (pós-boost) ou achado HIGH/CRITICAL.
    - FIX_NEXT: EPSS >= 0.50 com `final_score < 7.0` e sem achado HIGH/CRITICAL.
    - MONITOR: Todos os achados HIGH/CRITICAL ou CVSS >= 7.0 possuem EPSS < 0.10.
    - SCHEDULE: Padrão quando não há gatilho de escalonamento KEV/EPSS.
    """

    IMMEDIATE_KEV = "immediate_kev"
    FIX_FIRST = "fix_first"
    FIX_NEXT = "fix_next"
    MONITOR = "monitor"
    SCHEDULE = "schedule"


SEVERITY_PENALTY_WEIGHTS: dict[SeverityLevel, float] = {
    SeverityLevel.CRITICAL: 0.50,
    SeverityLevel.HIGH: 0.30,
    SeverityLevel.MEDIUM: 0.15,
    SeverityLevel.LOW: 0.05,
    SeverityLevel.INFO: 0.01,
}

EPSS_HIGH_THRESHOLD = 0.5
EPSS_LOW_THRESHOLD = 0.1
EPSS_BOOST = 0.50
KEV_MIN_RISK_SCORE = 9.0


@dataclass(frozen=True, slots=True)
class RiskAssessment:
    """Resultado consolidado do cálculo de risco e métricas de um Scan."""

    risk_score: float
    verdict: SecurityVerdict
    total_findings: int
    severity_breakdown: dict[str, int]
    category_breakdown: dict[str, int]
    kev_findings_count: int = 0
    max_epss_score: float | None = None
    priority_tier: PriorityTier = PriorityTier.SCHEDULE


def _sanitize_cvss_score(value: object) -> float:
    """Aceita apenas números finitos (excluindo bool) e limita ao intervalo [0.0, 10.0]."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0.0
    candidate = float(value)
    if not math.isfinite(candidate):
        return 0.0
    return max(0.0, min(10.0, candidate))


def _sanitize_epss_score(value: object) -> float | None:
    """Aceita apenas números finitos (excluindo bool) no intervalo fechado [0.0, 1.0]."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    candidate = float(value)
    if not math.isfinite(candidate) or candidate < 0.0 or candidate > 1.0:
        return None
    return candidate


def calculate_risk_assessment(findings: Sequence[RawFinding]) -> RiskAssessment:
    """
    Calcula o Risk Score consolidado (0.0 a 10.0) usando o Princípio do Elo Mais Fraco
    (Worst-Case Base + Penalidade Cumulativa Ponderada) enriquecido com sinais
    threat-aware (CISA KEV e EPSS). Quando nenhum achado possui `in_cisa_kev=True` ou
    `epss_score` válido, o `risk_score` e o `verdict` permanecem 100% idênticos à v1.
    """
    severity_counts: dict[str, int] = {level.value: 0 for level in SeverityLevel}
    category_counts: dict[str, int] = {cat.value: 0 for cat in ScannerCategory}

    if not findings:
        return RiskAssessment(
            risk_score=0.0,
            verdict=SecurityVerdict.PASS,
            total_findings=0,
            severity_breakdown=severity_counts,
            category_breakdown=category_counts,
            kev_findings_count=0,
            max_epss_score=None,
            priority_tier=PriorityTier.SCHEDULE,
        )

    kev_findings_count = 0
    max_epss_score: float | None = None
    high_or_crit_count = 0
    high_or_crit_all_low_epss = True
    for finding in findings:
        severity_counts[finding.severity.value] += 1
        category_counts[finding.category.value] += 1
        cvss = _sanitize_cvss_score(finding.cvss_score)
        if finding.in_cisa_kev is True:
            kev_findings_count += 1
        epss = _sanitize_epss_score(finding.epss_score)
        if epss is not None and (max_epss_score is None or epss > max_epss_score):
            max_epss_score = epss
        if finding.severity in (SeverityLevel.HIGH, SeverityLevel.CRITICAL) or cvss >= 7.0:
            high_or_crit_count += 1
            if epss is None or epss >= EPSS_LOW_THRESHOLD:
                high_or_crit_all_low_epss = False

    # Ordena do maior CVSS sanitizado para o menor para identificar o elo mais fraco
    sorted_findings = sorted(
        findings,
        key=lambda f: _sanitize_cvss_score(f.cvss_score),
        reverse=True,
    )
    worst_cvss = _sanitize_cvss_score(sorted_findings[0].cvss_score)

    # Soma penalidades adicionais das demais vulnerabilidades encontradas
    additional_penalty = sum(
        SEVERITY_PENALTY_WEIGHTS.get(f.severity, 0.0) for f in sorted_findings[1:]
    )

    final_score = round(min(10.0, worst_cvss + additional_penalty), 2)

    has_high_or_critical = (
        severity_counts[SeverityLevel.CRITICAL.value] > 0
        or severity_counts[SeverityLevel.HIGH.value] > 0
    )

    # Determina o veredito base de CI/CD Gate (compatível 100% com v1)
    if has_high_or_critical or final_score >= 7.0:
        verdict = SecurityVerdict.BLOCK
    elif severity_counts[SeverityLevel.MEDIUM.value] > 0 or final_score >= 4.0:
        verdict = SecurityVerdict.WARN
    else:
        verdict = SecurityVerdict.PASS

    priority_tier = PriorityTier.SCHEDULE

    # Ajustes threat-aware (v2): CISA KEV e EPSS
    if kev_findings_count > 0:
        verdict = SecurityVerdict.BLOCK
        final_score = round(max(final_score, KEV_MIN_RISK_SCORE), 2)
        priority_tier = PriorityTier.IMMEDIATE_KEV
    elif max_epss_score is not None and max_epss_score >= EPSS_HIGH_THRESHOLD:
        final_score = round(min(10.0, final_score + EPSS_BOOST), 2)
        if final_score >= 7.0 or has_high_or_critical:
            priority_tier = PriorityTier.FIX_FIRST
            verdict = SecurityVerdict.BLOCK
        else:
            priority_tier = PriorityTier.FIX_NEXT
            if verdict == SecurityVerdict.PASS:
                verdict = SecurityVerdict.WARN
    elif high_or_crit_count > 0 and high_or_crit_all_low_epss:
        priority_tier = PriorityTier.MONITOR

    return RiskAssessment(
        risk_score=final_score,
        verdict=verdict,
        total_findings=len(findings),
        severity_breakdown=severity_counts,
        category_breakdown=category_counts,
        kev_findings_count=kev_findings_count,
        max_epss_score=max_epss_score,
        priority_tier=priority_tier,
    )
