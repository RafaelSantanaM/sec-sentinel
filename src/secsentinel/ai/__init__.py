"""Pacote de domínio puro para o Copiloto de IA plugável (advisory-only)."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from secsentinel.ai.models import (
    AIAnalysisResult,
    AIAssistedHypothesis,
    AIConfig,
    AIConfigurationError,
    AIFindingTriage,
    AIPolicyError,
    AIProviderError,
    AIProviderKind,
    AIResponseValidationError,
)
from secsentinel.ai.prompt import (
    build_security_analysis_prompts,
    format_ai_analysis_json,
    format_ai_analysis_text,
    parse_ai_analysis_response,
)
from secsentinel.ai.redactor import (
    RedactionResult,
    detect_prompt_injection_markers,
    redact_for_ai,
)

if TYPE_CHECKING:
    from secsentinel.ai.providers import (
        AIProvider,
        GeminiProvider,
        OllamaProvider,
        OpenAICompatibleProvider,
        analyze_findings_with_ai,
        create_ai_provider,
        validate_provider_base_url,
    )

__all__ = [
    "AIAnalysisResult",
    "AIAssistedHypothesis",
    "AIConfig",
    "AIConfigurationError",
    "AIFindingTriage",
    "AIPolicyError",
    "AIProvider",
    "AIProviderError",
    "AIProviderKind",
    "AIResponseValidationError",
    "GeminiProvider",
    "OllamaProvider",
    "OpenAICompatibleProvider",
    "RedactionResult",
    "analyze_findings_with_ai",
    "build_security_analysis_prompts",
    "create_ai_provider",
    "detect_prompt_injection_markers",
    "format_ai_analysis_json",
    "format_ai_analysis_text",
    "parse_ai_analysis_response",
    "redact_for_ai",
    "validate_provider_base_url",
]

_LAZY_PROVIDER_EXPORTS: frozenset[str] = frozenset(
    {
        "AIProvider",
        "GeminiProvider",
        "OllamaProvider",
        "OpenAICompatibleProvider",
        "analyze_findings_with_ai",
        "create_ai_provider",
        "validate_provider_base_url",
    }
)


def __getattr__(name: str) -> Any:
    """Importação lazy de `providers` para manter `models`, `redactor` e `prompt` puros stdlib."""
    if name in _LAZY_PROVIDER_EXPORTS:
        from secsentinel.ai import providers

        return getattr(providers, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
