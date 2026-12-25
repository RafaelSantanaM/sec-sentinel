"""Contratos Pydantic do Copiloto de IA consultivo (advisory-only)."""

from __future__ import annotations

from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from secsentinel.ai.models import AIProviderKind
from secsentinel.services.risk_engine import PriorityTier, SecurityVerdict


class AIAnalyzeRequest(BaseModel):
    """Solicitação sob demanda de análise consultiva (BYOK via header X-AI-Api-Key)."""

    model_config = ConfigDict(extra="forbid")

    provider: AIProviderKind | None = None
    model: str | None = Field(default=None, max_length=128)
    base_url: str | None = Field(default=None, max_length=512)
    code_snippet: str | None = Field(default=None, max_length=16_000)


class AIFindingTriageRead(BaseModel):
    """Triagem consultiva vinculada ao índice de um achado determinístico."""

    finding_index: int
    explanation: str
    remediation_patch: str
    false_positive_suspect: bool = False
    false_positive_reason: str | None = None
    confidence: Literal["low", "medium", "high"] = "medium"


class AIAssistedHypothesisRead(BaseModel):
    """Hipótese adicional gerada por IA (severidade limitada a 'high')."""

    title: str
    severity: Literal["info", "low", "medium", "high"]
    cwe_id: str | None = None
    description: str
    recommendation: str
    source: Literal["ai_assisted"] = "ai_assisted"


class AIAnalysisResponse(BaseModel):
    """Resposta consultiva preservando intacto o resultado determinístico do scan."""

    scan_id: UUID
    deterministic_risk_score: float
    deterministic_verdict: SecurityVerdict
    deterministic_priority_tier: PriorityTier
    advisory_only: Literal[True] = True
    provider: str
    model: str
    executive_summary: str
    finding_triages: list[AIFindingTriageRead]
    ai_assisted_hypotheses: list[AIAssistedHypothesisRead]
    redacted_secrets_count: int
    injection_signals_detected: bool
