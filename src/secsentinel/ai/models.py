"""Modelos imutáveis, constantes e exceções da camada de IA plugável (puro stdlib)."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Literal


class AIProviderKind(StrEnum):
    """Provedores de IA suportados (local e BYOK via HTTP direto)."""

    OLLAMA = "ollama"
    GEMINI = "gemini"
    OPENAI = "openai"
    OPENAI_COMPATIBLE = "openai_compatible"


class AIProviderError(Exception):
    """Erro operacional sanitizado durante comunicação com o provedor de IA."""


class AIConfigurationError(ValueError):
    """Erro de configuração inválida do provedor ou parâmetros de IA."""


class AIPolicyError(AIConfigurationError):
    """Violação de política de segurança (ex: SSRF, URL customizada ou host fora da allowlist)."""


class AIResponseValidationError(AIProviderError):
    """Resposta do modelo de IA inválida, truncada ou fora do esquema estrito."""


MODEL_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")

DEFAULT_MODELS: dict[AIProviderKind, str] = {
    AIProviderKind.OLLAMA: "llama3.2",
    AIProviderKind.GEMINI: "gemini-2.5-flash",
    AIProviderKind.OPENAI: "gpt-4o-mini",
    AIProviderKind.OPENAI_COMPATIBLE: "gpt-4o-mini",
}

AI_MAX_RESPONSE_BYTES = 256 * 1024
AI_MAX_API_KEY_CHARS = 512
AI_MAX_FINDINGS = 25
AI_MAX_SNIPPET_CHARS = 8_000
AI_MAX_TOTAL_PROMPT_CHARS = 24_000
AI_MAX_HYPOTHESES = 10
AI_DEFAULT_TIMEOUT_SECONDS = 25.0
AI_MAX_TIMEOUT_SECONDS = 60.0


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F for ch in value)


@dataclass(frozen=True, slots=True)
class AIConfig:
    """Configuração validada e imutável de um provedor de IA (chave nunca exposta em repr)."""

    provider: AIProviderKind
    model: str
    api_key: str | None = field(default=None, repr=False)
    base_url: str | None = None
    timeout_seconds: float = AI_DEFAULT_TIMEOUT_SECONDS
    allow_custom_base_url: bool = False
    allowed_hosts: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        if not isinstance(self.provider, AIProviderKind):
            raise AIConfigurationError("Provedor de IA inválido.")

        if (
            not isinstance(self.model, str)
            or ".." in self.model
            or MODEL_NAME_RE.fullmatch(self.model) is None
        ):
            raise AIConfigurationError("Nome de modelo de IA inválido.")

        if (
            isinstance(self.timeout_seconds, bool)
            or not isinstance(self.timeout_seconds, (int, float))
            or not math.isfinite(float(self.timeout_seconds))
            or not (1.0 <= float(self.timeout_seconds) <= AI_MAX_TIMEOUT_SECONDS)
        ):
            raise AIConfigurationError(
                f"Timeout de IA inválido (deve estar entre 1.0 e {AI_MAX_TIMEOUT_SECONDS:.1f}s)."
            )
        object.__setattr__(self, "timeout_seconds", float(self.timeout_seconds))

        if self.api_key is not None:
            if (
                not isinstance(self.api_key, str)
                or not self.api_key.isascii()
                or _has_control_chars(self.api_key)
            ):
                raise AIConfigurationError("Chave de API de IA contém caracteres inválidos.")
            stripped_key = self.api_key.strip()
            if len(stripped_key) > AI_MAX_API_KEY_CHARS:
                raise AIConfigurationError(
                    "Chave de API de IA excede o tamanho máximo permitido."
                )
            object.__setattr__(self, "api_key", stripped_key or None)

        if self.provider != AIProviderKind.OLLAMA and not self.api_key:
            raise AIConfigurationError(
                "Chave de API obrigatória para o provedor de IA selecionado."
            )

        if self.base_url is not None and not isinstance(self.base_url, str):
            raise AIConfigurationError("Base URL de IA inválida.")


@dataclass(frozen=True, slots=True)
class AIFindingTriage:
    """Triagem consultiva vinculada a um índice de achado determinístico."""

    finding_index: int
    explanation: str
    remediation_patch: str
    false_positive_suspect: bool = False
    false_positive_reason: str | None = None
    confidence: Literal["low", "medium", "high"] = "medium"


@dataclass(frozen=True, slots=True)
class AIAssistedHypothesis:
    """Hipótese adicional gerada por IA (severidade limitada a 'high', nunca substitui scan)."""

    title: str
    severity: Literal["info", "low", "medium", "high"]
    cwe_id: str | None
    description: str
    recommendation: str
    source: Literal["ai_assisted"] = "ai_assisted"


@dataclass(frozen=True, slots=True)
class AIAnalysisResult:
    """Saída consultiva (advisory-only) validada do copiloto de IA."""

    provider: str
    model: str
    executive_summary: str
    finding_triages: tuple[AIFindingTriage, ...]
    ai_assisted_hypotheses: tuple[AIAssistedHypothesis, ...]
    redacted_secrets_count: int
    injection_signals_detected: bool
    advisory_only: bool = True
