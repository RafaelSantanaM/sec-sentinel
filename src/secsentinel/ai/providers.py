"""Adaptadores HTTP diretos (httpx) para Ollama local, Gemini e OpenAI-compatible BYOK."""

from __future__ import annotations

import asyncio
import json
import re
from collections.abc import Sequence
from ipaddress import IPv6Address
from typing import Any, Protocol
from urllib.parse import urlsplit

import httpx

from secsentinel.ai.models import (
    AI_MAX_FINDINGS,
    AI_MAX_RESPONSE_BYTES,
    AIAnalysisResult,
    AIConfig,
    AIPolicyError,
    AIProviderError,
    AIProviderKind,
    AIResponseValidationError,
)
from secsentinel.ai.prompt import build_security_analysis_prompts, parse_ai_analysis_response
from secsentinel.scanners.base import RawFinding
from secsentinel.scanners.dast.engine import (
    SSRFResolutionError,
    _PinnedHostTransport,
    resolve_and_validate_target_dns,
)
from secsentinel.scanners.network import (
    is_forbidden_hostname,
    is_forbidden_ip,
    parse_http_target,
    parse_ip_literal,
)
from secsentinel.services.risk_engine import RiskAssessment

GEMINI_BASE_URL = "https://generativelanguage.googleapis.com"
OPENAI_BASE_URL = "https://api.openai.com"
DEFAULT_OLLAMA_BASE_URL = "http://127.0.0.1:11434"
OLLAMA_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})
USER_AGENT = "SecSentinel-AICopilot/0.3"
_COMPAT_SAFE_PATH_RE = re.compile(r"^(?:/[A-Za-z0-9._-]{1,64}){0,4}$")


class AIProvider(Protocol):
    """Contrato assíncrono mínimo de um adaptador de provedor de IA."""

    @property
    def kind(self) -> AIProviderKind: ...

    @property
    def model(self) -> str: ...

    async def generate_json(self, system_prompt: str, user_prompt: str) -> str: ...


def _default_port_for_scheme(scheme: str) -> int:
    return 443 if scheme == "https" else 80


def _normalize_and_validate_base_url(
    raw_url: str,
    *,
    allow_http: bool,
) -> tuple[str, str, str, int, str]:
    cleaned = raw_url.strip()
    if not cleaned:
        raise AIPolicyError("Base URL do provedor de IA ausente.")
    try:
        scheme, canonical_host, port = parse_http_target(cleaned)
    except (ValueError, UnicodeError) as exc:
        raise AIPolicyError("Base URL do provedor de IA inválida ou proibida.") from exc

    if not allow_http and scheme != "https":
        raise AIPolicyError("Apenas HTTPS é permitido para este provedor de IA.")

    try:
        parsed = urlsplit(cleaned)
    except ValueError as exc:
        raise AIPolicyError("Base URL do provedor de IA malformada.") from exc

    if parsed.query or parsed.fragment:
        raise AIPolicyError("Base URL do provedor de IA não pode conter query ou fragment.")

    raw_path = parsed.path
    lower_path = raw_path.lower()
    if (
        ".." in raw_path.split("/")
        or "%2e" in lower_path
        or "%2f" in lower_path
        or "%5c" in lower_path
        or "//" in raw_path
    ):
        raise AIPolicyError("Base URL do provedor de IA contém caminho inválido.")

    normalized_path = raw_path.rstrip("/")
    ip_obj = parse_ip_literal(canonical_host)
    host_display = (
        f"[{ip_obj.compressed}]" if isinstance(ip_obj, IPv6Address) else canonical_host
    )
    port_display = "" if port == _default_port_for_scheme(scheme) else f":{port}"
    normalized_url = f"{scheme}://{host_display}{port_display}{normalized_path}"
    return normalized_url, scheme, canonical_host, port, normalized_path


def _normalize_allowed_host_ports(allowed_hosts: frozenset[str]) -> frozenset[tuple[str, int]]:
    normalized: set[tuple[str, int]] = set()
    for entry in allowed_hosts:
        candidate = entry.strip()
        if not candidate:
            continue
        if any(ch in candidate for ch in ("/", "?", "#", "@", "\\")) or any(
            ch.isspace() for ch in candidate
        ):
            continue
        ip_obj = parse_ip_literal(candidate)
        if isinstance(ip_obj, IPv6Address) and not candidate.startswith("["):
            candidate = f"[{ip_obj.compressed}]"
        try:
            _scheme, host, port = parse_http_target(f"https://{candidate}")
        except (ValueError, UnicodeError):
            continue
        normalized.add((host, port))
    return frozenset(normalized)


def validate_provider_base_url(config: AIConfig) -> tuple[str, bool]:
    """
    Valida a URL base do provedor contra SSRF/exfiltração e retorna
    `(normalized_base_url, requires_public_dns_pinning)`.
    """
    raw_custom = config.base_url.strip() if config.base_url is not None else ""

    if config.provider == AIProviderKind.GEMINI:
        if raw_custom:
            normalized, _scheme, _host, _port, _path = _normalize_and_validate_base_url(
                raw_custom, allow_http=False
            )
            if normalized != GEMINI_BASE_URL:
                raise AIPolicyError("Base URL customizada não é permitida para Gemini.")
        return GEMINI_BASE_URL, True

    if config.provider == AIProviderKind.OPENAI:
        if raw_custom:
            normalized, _scheme, _host, _port, _path = _normalize_and_validate_base_url(
                raw_custom, allow_http=False
            )
            if normalized != OPENAI_BASE_URL:
                raise AIPolicyError("Base URL customizada não é permitida para OpenAI.")
        return OPENAI_BASE_URL, True

    if config.provider == AIProviderKind.OLLAMA:
        effective = raw_custom or DEFAULT_OLLAMA_BASE_URL
        normalized, _scheme, canonical_host, _port, path = _normalize_and_validate_base_url(
            effective, allow_http=True
        )
        if canonical_host not in OLLAMA_LOOPBACK_HOSTS:
            raise AIPolicyError("Ollama é restrito a hosts de loopback (127.0.0.1/localhost/::1).")
        if path:
            raise AIPolicyError("Base URL do Ollama não deve conter subcaminho.")
        return normalized, False

    if config.provider == AIProviderKind.OPENAI_COMPATIBLE:
        if not config.allow_custom_base_url:
            raise AIPolicyError("Base URL customizada não habilitada para openai_compatible.")
        if not raw_custom:
            raise AIPolicyError("Base URL HTTPS explícita é obrigatória para openai_compatible.")
        normalized, _scheme, canonical_host, port, path = _normalize_and_validate_base_url(
            raw_custom, allow_http=False
        )
        if any(seg in (".", "..") for seg in path.split("/")) or (
            _COMPAT_SAFE_PATH_RE.fullmatch(path) is None
        ):
            raise AIPolicyError("Caminho da base URL openai_compatible inválido.")
        if is_forbidden_hostname(canonical_host):
            raise AIPolicyError("Host do provedor openai_compatible bloqueado por política SSRF.")
        ip_obj = parse_ip_literal(canonical_host)
        if ip_obj is not None and is_forbidden_ip(ip_obj):
            raise AIPolicyError("IP do provedor openai_compatible bloqueado por política SSRF.")
        if config.allowed_hosts:
            allowed_norm = _normalize_allowed_host_ports(config.allowed_hosts)
            if (canonical_host, port) not in allowed_norm:
                raise AIPolicyError(
                    "Host/porta do provedor openai_compatible não pertence à allowlist configurada."
                )
        return normalized, True

    raise AIPolicyError("Provedor de IA não suportado.")


def _parse_header_tokens(headers: httpx.Headers, header_name: str) -> list[str]:
    return [
        part.strip().lower()
        for raw_val in headers.get_list(header_name)
        for part in raw_val.split(",")
        if part.strip()
    ]


def _reject_json_constant(token: str) -> Any:
    raise AIResponseValidationError(
        f"Resposta JSON do provedor de IA contém constante inválida ({token})."
    )


async def _post_bounded_json(
    url: str,
    *,
    payload: dict[str, Any],
    auth_headers: dict[str, str],
    timeout_seconds: float,
    requires_public_dns_pinning: bool,
    transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    headers = {
        "User-Agent": USER_AGENT,
        "Content-Type": "application/json",
        "Accept-Encoding": "identity",
    }
    headers.update(auth_headers)

    effective_transport: httpx.AsyncBaseTransport | None
    if transport is not None:
        effective_transport = transport
    elif requires_public_dns_pinning:
        effective_transport = None
    else:
        effective_transport = httpx.AsyncHTTPTransport(verify=True, trust_env=False)

    try:
        async with asyncio.timeout(timeout_seconds):
            if effective_transport is None:
                try:
                    safe_ips = await asyncio.to_thread(resolve_and_validate_target_dns, url)
                    scheme, canonical_host, port = parse_http_target(url)
                    effective_transport = _PinnedHostTransport(
                        scheme, canonical_host, port, safe_ips[0]
                    )
                except (SSRFResolutionError, ValueError, UnicodeError):
                    raise AIPolicyError(
                        "Endereço do provedor de IA bloqueado pela política de rede."
                    ) from None

            async with httpx.AsyncClient(
                transport=effective_transport,
                follow_redirects=False,
                trust_env=False,
                timeout=timeout_seconds,
            ) as client:
                async with client.stream("POST", url, headers=headers, json=payload) as response:
                    status_code = response.status_code
                    if status_code in (401, 403):
                        raise AIProviderError("Falha de autenticação no provedor de IA.")
                    if status_code == 429:
                        raise AIProviderError("Limite de taxa atingido no provedor de IA.")
                    if status_code != 200:
                        raise AIProviderError(f"Provedor de IA retornou HTTP {status_code}.")

                    encodings = _parse_header_tokens(response.headers, "content-encoding")
                    if any(enc != "identity" for enc in encodings):
                        raise AIProviderError(
                            "Resposta do provedor de IA comprimida rejeitada (anti-bomb)."
                        )

                    if response.is_stream_consumed:
                        raw_bytes = response.content
                        if len(raw_bytes) > AI_MAX_RESPONSE_BYTES:
                            raise AIProviderError(
                                "Resposta do provedor de IA excedeu o limite máximo permitido."
                            )
                    else:
                        chunks: list[bytes] = []
                        total = 0
                        async for chunk in response.aiter_raw():
                            if not chunk:
                                continue
                            total += len(chunk)
                            if total > AI_MAX_RESPONSE_BYTES:
                                raise AIProviderError(
                                    "Resposta do provedor de IA excedeu o limite máximo permitido."
                                )
                            chunks.append(chunk)
                        raw_bytes = b"".join(chunks)
    except (AIProviderError, AIPolicyError):
        raise
    except (TimeoutError, httpx.TimeoutException):
        raise AIProviderError("Tempo limite excedido ao consultar o provedor de IA.") from None
    except (httpx.HTTPError, httpx.InvalidURL, OSError):
        raise AIProviderError("Falha de comunicação com o provedor de IA.") from None

    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raise AIResponseValidationError(
            "Resposta do provedor de IA contém codificação UTF-8 inválida."
        ) from None

    try:
        parsed = json.loads(text, parse_constant=_reject_json_constant)
    except AIResponseValidationError:
        raise
    except (json.JSONDecodeError, RecursionError, ValueError):
        raise AIResponseValidationError(
            "Resposta HTTP do provedor de IA não é JSON válido."
        ) from None

    if not isinstance(parsed, dict):
        raise AIResponseValidationError("Resposta HTTP do provedor de IA deve ser um objeto JSON.")
    return parsed


class OllamaProvider:
    """Adaptador HTTP para instância local do Ollama (restrito a loopback)."""

    def __init__(
        self,
        config: AIConfig,
        *,
        base_url: str,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._config = config
        self._base_url = base_url
        self._transport = transport

    @property
    def kind(self) -> AIProviderKind:
        return self._config.provider

    @property
    def model(self) -> str:
        return self._config.model

    async def generate_json(self, system_prompt: str, user_prompt: str) -> str:
        url = f"{self._base_url}/api/chat"
        payload: dict[str, Any] = {
            "model": self._config.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "stream": False,
            "format": "json",
            "options": {"temperature": 0.1},
        }
        data = await _post_bounded_json(
            url,
            payload=payload,
            auth_headers={},
            timeout_seconds=self._config.timeout_seconds,
            requires_public_dns_pinning=False,
            transport=self._transport,
        )
        message = data.get("message")
        content = message.get("content") if isinstance(message, dict) else None
        if not isinstance(content, str) or not content.strip():
            raise AIResponseValidationError("Resposta do Ollama não contém 'message.content'.")
        return content


class GeminiProvider:
    """Adaptador HTTP para Google Gemini usando header `x-goog-api-key` (nunca query param)."""

    def __init__(
        self,
        config: AIConfig,
        *,
        base_url: str,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        if "/" in config.model or ":" in config.model:
            raise AIPolicyError("Nome de modelo Gemini contém separador de caminho inválido.")
        self._config = config
        self._base_url = base_url
        self._transport = transport

    @property
    def kind(self) -> AIProviderKind:
        return self._config.provider

    @property
    def model(self) -> str:
        return self._config.model

    async def generate_json(self, system_prompt: str, user_prompt: str) -> str:
        api_key = self._config.api_key
        if not api_key:
            raise AIPolicyError("Chave de API Gemini ausente.")
        url = f"{self._base_url}/v1beta/models/{self._config.model}:generateContent"
        payload: dict[str, Any] = {
            "systemInstruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
            "generationConfig": {
                "responseMimeType": "application/json",
                "temperature": 0.1,
            },
        }
        data = await _post_bounded_json(
            url,
            payload=payload,
            auth_headers={"x-goog-api-key": api_key},
            timeout_seconds=self._config.timeout_seconds,
            requires_public_dns_pinning=True,
            transport=self._transport,
        )
        candidates = data.get("candidates")
        if (
            not isinstance(candidates, list)
            or not candidates
            or not isinstance(candidates[0], dict)
        ):
            raise AIResponseValidationError("Resposta do Gemini não contém 'candidates'.")
        content_obj = candidates[0].get("content")
        parts = content_obj.get("parts") if isinstance(content_obj, dict) else None
        if not isinstance(parts, list) or not parts or not isinstance(parts[0], dict):
            raise AIResponseValidationError("Resposta do Gemini não contém 'content.parts'.")
        text = parts[0].get("text")
        if not isinstance(text, str) or not text.strip():
            raise AIResponseValidationError("Resposta do Gemini não contém texto válido.")
        return text


class OpenAICompatibleProvider:
    """Adaptador HTTP para OpenAI oficial e endpoints OpenAI-compatible (HTTPS + Bearer)."""

    def __init__(
        self,
        config: AIConfig,
        *,
        base_url: str,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._config = config
        self._base_url = base_url
        self._transport = transport

    @property
    def kind(self) -> AIProviderKind:
        return self._config.provider

    @property
    def model(self) -> str:
        return self._config.model

    async def generate_json(self, system_prompt: str, user_prompt: str) -> str:
        api_key = self._config.api_key
        if not api_key:
            raise AIPolicyError("Chave de API OpenAI/compatível ausente.")
        if self._base_url.endswith("/v1"):
            url = f"{self._base_url}/chat/completions"
        else:
            url = f"{self._base_url}/v1/chat/completions"
        payload: dict[str, Any] = {
            "model": self._config.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "temperature": 0.1,
            "response_format": {"type": "json_object"},
        }
        data = await _post_bounded_json(
            url,
            payload=payload,
            auth_headers={"Authorization": f"Bearer {api_key}"},
            timeout_seconds=self._config.timeout_seconds,
            requires_public_dns_pinning=True,
            transport=self._transport,
        )
        choices = data.get("choices")
        if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
            raise AIResponseValidationError("Resposta do provedor OpenAI não contém 'choices'.")
        message = choices[0].get("message")
        content = message.get("content") if isinstance(message, dict) else None
        if not isinstance(content, str) or not content.strip():
            raise AIResponseValidationError(
                "Resposta do provedor OpenAI não contém 'message.content'."
            )
        return content


def create_ai_provider(
    config: AIConfig,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
) -> AIProvider:
    """Valida a política de URL e instancia o adaptador correspondente ao provedor."""
    base_url, _requires_pinning = validate_provider_base_url(config)
    if config.provider == AIProviderKind.OLLAMA:
        return OllamaProvider(config, base_url=base_url, transport=transport)
    if config.provider == AIProviderKind.GEMINI:
        return GeminiProvider(config, base_url=base_url, transport=transport)
    if config.provider in (AIProviderKind.OPENAI, AIProviderKind.OPENAI_COMPATIBLE):
        return OpenAICompatibleProvider(config, base_url=base_url, transport=transport)
    raise AIPolicyError("Provedor de IA não suportado.")


async def analyze_findings_with_ai(
    findings: Sequence[RawFinding],
    *,
    config: AIConfig,
    target: str,
    code_snippet: str | None = None,
    assessment: RiskAssessment | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> AIAnalysisResult:
    """
    Executa análise consultiva (advisory-only) sobre achados já redigidos sem jamais
    alterar os `RawFinding` determinísticos, `risk_score`, `verdict` ou `priority_tier`.
    """
    provider = create_ai_provider(config, transport=transport)
    system_prompt, user_prompt, redacted_count, injection_detected = (
        build_security_analysis_prompts(
            findings,
            target=target,
            code_snippet=code_snippet,
            assessment=assessment,
        )
    )
    raw_text = await provider.generate_json(system_prompt, user_prompt)
    return parse_ai_analysis_response(
        raw_text,
        max_finding_index=min(len(findings), AI_MAX_FINDINGS),
        provider=config.provider.value,
        model=config.model,
        redacted_secrets_count=redacted_count,
        injection_signals_detected=injection_detected,
    )
