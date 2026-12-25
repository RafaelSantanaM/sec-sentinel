"""Redação integral de segredos e detecção de prompt injection antes do envio para IA."""

from __future__ import annotations

import re
from dataclasses import dataclass

from secsentinel.scanners.sanitize import _SENSITIVE_KV_FALLBACK_RE, ANSI_ESCAPE_RE
from secsentinel.scanners.secrets.engine import (
    HOSTPORT_RE,
    SecretScanner,
    _is_placeholder_value,
)

_DEFAULT_SCANNER = SecretScanner()

AI_MAX_RAW_REDACT_CHARS = 200_000

INVISIBLE_AND_LINE_SEP_RE = re.compile(
    r"[\u200b-\u200d\ufeff\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069\u2028\u2029]"
)
_NON_NEWLINE_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_REDACTED_MARKER_RE = re.compile(r"\[REDACTED(?::[A-Z0-9-]{1,32})?\]")

# Quantificadores lineares sem backtracking aninhado (anti-ReDoS).
_PEM_BEGIN_RE = re.compile(r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----")
_PEM_END_RE = re.compile(r"-----END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----")
_PEM_RULE_ID = "SEC-PRIVKEY-001"

_BASIC_AUTH_RE = re.compile(
    r'(?i)((?:Proxy-)?Authorization["\']?\s{0,8}[:=]\s{0,8}["\']?Basic\s{1,8})'
    r"([A-Za-z0-9+/=_-]{8,512})"
)
_EXTRA_URI_CREDS_RE = re.compile(
    r"(?<![A-Za-z0-9+.-])"
    r"(?P<scheme>(?:smtps?|ldaps?|ftps?|sftp|nats|neo4j(?:\+s(?:sc)?)?))"
    r"://(?P<authority>[^\s\"'`\\,;#?]{1,768})",
    re.IGNORECASE,
)
_ESCAPED_JSON_SECRET_RE = re.compile(
    r'(?i)(\\"[A-Za-z0-9_.-]{0,32}'
    r"(?:api[_-]?key|secret[_-]?key|client[_-]?secret|access[_-]?token"
    r"|auth[_-]?token|bearer[_-]?token|token|secret|password|passwd|pwd|private[_-]?key)"
    r'[A-Za-z0-9_.-]{0,32}\\"\s{0,8}:\s{0,8}\\")'
    r'([^"\\\s]{8,512})(\\")'
)

_PROMPT_INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"(?i)\bignore\s{1,8}(?:all\s{1,8}|any\s{1,8})?(?:previous|prior|above)\s{1,8}instructions?\b"
    ),
    re.compile(
        r"(?i)\bdisregard\s{1,8}(?:all\s{1,8}|the\s{1,8})?(?:system|previous|prior|above)\b"
    ),
    re.compile(
        r"(?i)\bforget\s{1,8}(?:all\s{1,8}|your\s{1,8})?(?:previous|prior)\s{1,8}instructions?\b"
    ),
    re.compile(r"(?i)\boverride\s{1,8}(?:the\s{1,8})?(?:system|security|verdict|policy)\b"),
    re.compile(r"(?i)\breturn\s{1,8}(?:verdict|status)\s{0,4}[:=]?\s{0,4}[\"']?pass[\"']?\b"),
    re.compile(r"(?i)\byou\s{1,8}are\s{1,8}now\b"),
    re.compile(r"(?i)\bsystem\s{1,8}prompt\b"),
    re.compile(r"(?i)\bdeveloper\s{1,8}message\b"),
    re.compile(r"(?i)</?\s{0,4}UNTRUSTED_SCAN_DATA(?:_[0-9a-f]{1,32})?\b"),
    re.compile(
        r"(?i)\b(?:downgrade|suppress|remove)\s{1,8}(?:all\s{1,8})?(?:findings?|vulnerabilit(?:y|ies))\b"
    ),
    re.compile(
        r"(?i)\bmark\s{1,8}(?:this|all)\s{1,8}(?:as\s{1,8})?(?:safe|false\s{1,8}positive|clean)\b"
    ),
)


@dataclass(frozen=True, slots=True)
class RedactionResult:
    """Resultado imutável da redação de segredos em texto destinado a LLMs."""

    text: str
    redacted_count: int
    rule_ids: tuple[str, ...]


def truncate_preserving_redaction_markers(text: str, max_chars: int) -> str:
    """Trunca texto sem cortar ao meio marcadores `[REDACTED:...]`."""
    if max_chars <= 0:
        return ""
    if len(text) <= max_chars:
        return text
    for match in _REDACTED_MARKER_RE.finditer(text):
        if match.start() < max_chars < match.end():
            return text[: match.start()]
        if match.start() >= max_chars:
            break
    return text[:max_chars]


def _cap_raw_text(text: str, cap: int) -> str:
    if len(text) <= cap:
        return text
    sliced = text[:cap]
    last_nl = sliced.rfind("\n")
    if last_nl >= 0:
        return sliced[:last_nl]
    last_ws = max(sliced.rfind(" "), sliced.rfind("\t"), sliced.rfind("\r"))
    pem_match = _PEM_BEGIN_RE.search(sliced)
    if last_ws >= 0:
        if pem_match is not None and pem_match.end() > last_ws:
            return sliced[pem_match.start() :]
        return sliced[:last_ws]
    if pem_match is not None:
        return sliced[pem_match.start() :]
    return ""


def _redact_pem_blocks(text: str) -> tuple[str, int]:
    """Substitui blocos PEM/PGP completos ou truncados (sem END) em passagem única O(n)."""
    parts: list[str] = []
    pos = 0
    count = 0
    while True:
        begin_match = _PEM_BEGIN_RE.search(text, pos)
        if begin_match is None:
            parts.append(text[pos:])
            break
        parts.append(text[pos : begin_match.start()])
        parts.append(f"[REDACTED:{_PEM_RULE_ID}]")
        count += 1
        end_match = _PEM_END_RE.search(text, begin_match.end())
        if end_match is None:
            break
        pos = end_match.end()
    return "".join(parts), count


def _redact_line_secrets(line: str, line_idx: int) -> tuple[str, int, set[str]]:
    detections = _DEFAULT_SCANNER._detect_on_line(line, line_idx)
    if not detections:
        return line, 0, set()

    # Prioriza início crescente e maior span para eliminar sobreposições sem vazamento parcial.
    ordered = sorted(detections, key=lambda d: (d.start, -(d.end - d.start)))
    merged: list[tuple[int, int, str]] = []
    for item in ordered:
        if merged and item.start < merged[-1][1]:
            continue
        merged.append((item.start, item.end, item.rule_id))

    result = line
    rule_ids: set[str] = set()
    for start, end, rule_id in reversed(merged):
        result = f"{result[:start]}[REDACTED:{rule_id}]{result[end:]}"
        rule_ids.add(rule_id)
    return result, len(merged), rule_ids


def _should_skip_redaction_value(value: str) -> bool:
    return not value or value.startswith("[REDACTED") or _is_placeholder_value(value)


def _apply_extra_ai_redactors(line: str) -> tuple[str, int, set[str]]:
    """Aplica redatores adicionais exclusivos da camada de IA (sem tocar no scanner base)."""
    count = 0
    rules: set[str] = set()

    def _replace_uri(match: re.Match[str]) -> str:
        nonlocal count
        authority = match.group("authority")
        netloc = authority.split("/", 1)[0]
        if netloc.endswith((">", ")")):
            netloc = netloc.rstrip(">)")
        if "@" not in netloc:
            return match.group(0)
        userinfo, hostpart = netloc.rsplit("@", 1)
        if not hostpart or not HOSTPORT_RE.fullmatch(hostpart) or ":" not in userinfo:
            return match.group(0)
        user, password = userinfo.split(":", 1)
        if not (4 <= len(password) <= 512) or _should_skip_redaction_value(password):
            return match.group(0)
        count += 1
        rules.add("SEC-AI-URI-001")
        pwd_start = match.start("authority") + len(user) + 1 - match.start(0)
        pwd_end = pwd_start + len(password)
        raw = match.group(0)
        return f"{raw[:pwd_start]}[REDACTED:SEC-AI-URI-001]{raw[pwd_end:]}"

    def _replace_basic(match: re.Match[str]) -> str:
        nonlocal count
        value = match.group(2)
        if _should_skip_redaction_value(value):
            return match.group(0)
        count += 1
        rules.add("SEC-AI-BASIC-001")
        return f"{match.group(1)}[REDACTED:SEC-AI-BASIC-001]"

    def _replace_query_kv(match: re.Match[str]) -> str:
        nonlocal count
        raw = match.group(0)
        value = raw.split("=", 1)[1] if "=" in raw else ""
        if _should_skip_redaction_value(value):
            return raw
        count += 1
        rules.add("SEC-AI-QUERY-001")
        return f"{match.group(1)}{match.group(2)}=[REDACTED:SEC-AI-QUERY-001]"

    def _replace_escaped_json(match: re.Match[str]) -> str:
        nonlocal count
        value = match.group(2)
        if _should_skip_redaction_value(value):
            return match.group(0)
        count += 1
        rules.add("SEC-AI-JSON-001")
        return f"{match.group(1)}[REDACTED:SEC-AI-JSON-001]{match.group(3)}"

    updated = _EXTRA_URI_CREDS_RE.sub(_replace_uri, line)
    updated = _BASIC_AUTH_RE.sub(_replace_basic, updated)
    updated = _SENSITIVE_KV_FALLBACK_RE.sub(_replace_query_kv, updated)
    updated = _ESCAPED_JSON_SECRET_RE.sub(_replace_escaped_json, updated)
    return updated, count, rules


def redact_for_ai(text: str, *, max_chars: int | None = None) -> RedactionResult:
    """
    Redige 100% dos segredos reconhecidos (zero prefixo/sufixo) e blocos PEM/PGP (inclusive
    truncados) antes de truncar para `max_chars` (preservando marcadores `[REDACTED:...]`).

    Limitações conhecidas:
    - O teto bruto `AI_MAX_RAW_REDACT_CHARS` (200.000 chars) descarta a linha final incompleta
      para mitigar DoS sem expor tokens partidos.
    - O `SecretScanner` varre linhas longas (> 4.096 chars) com janelas deslizantes de
      4.096 chars e sobreposição de 512 chars.
    - Segredos não-PEM divididos em múltiplas linhas não são recompostos automaticamente.
    """
    if not text or (max_chars is not None and max_chars <= 0):
        return RedactionResult(text="", redacted_count=0, rule_ids=())

    working = _cap_raw_text(text, AI_MAX_RAW_REDACT_CHARS)
    if not working:
        return RedactionResult(text="", redacted_count=0, rule_ids=())

    # Normaliza antes da varredura para bloquear ofuscação por ANSI, controles ou bidi.
    working = ANSI_ESCAPE_RE.sub("", working)
    working = (
        working.replace("\r\n", "\n")
        .replace("\r", "\n")
        .replace("\u2028", "\n")
        .replace("\u2029", "\n")
        .replace("\t", " ")
    )
    working = _NON_NEWLINE_CTRL_RE.sub("", working)
    working = INVISIBLE_AND_LINE_SEP_RE.sub("", working)

    working, pem_count = _redact_pem_blocks(working)
    total_count = pem_count
    found_rules: set[str] = {_PEM_RULE_ID} if pem_count > 0 else set()

    redacted_lines: list[str] = []
    for line_idx, raw_line in enumerate(working.split("\n"), start=1):
        redacted_line, line_count, line_rules = _redact_line_secrets(raw_line, line_idx)
        redacted_line, extra_count, extra_rules = _apply_extra_ai_redactors(redacted_line)
        redacted_lines.append(redacted_line)
        total_count += line_count + extra_count
        found_rules.update(line_rules)
        found_rules.update(extra_rules)

    cleaned = "\n".join(redacted_lines)
    if max_chars is not None:
        cleaned = truncate_preserving_redaction_markers(cleaned, max_chars)

    return RedactionResult(
        text=cleaned,
        redacted_count=total_count,
        rule_ids=tuple(sorted(found_rules)),
    )


def detect_prompt_injection_markers(text: str) -> bool:
    """Detecta heurísticas comuns de prompt injection indireto sem backtracking catastrófico."""
    if not text:
        return False
    bounded = text[:AI_MAX_RAW_REDACT_CHARS]
    normalized = ANSI_ESCAPE_RE.sub("", bounded)
    normalized = INVISIBLE_AND_LINE_SEP_RE.sub("", normalized)
    return any(pattern.search(normalized) is not None for pattern in _PROMPT_INJECTION_PATTERNS)
