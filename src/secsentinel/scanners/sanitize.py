import json
import re
from typing import Any
from urllib.parse import parse_qsl, urlsplit, urlunsplit

ANSI_ESCAPE_RE = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]{0,512}(?:\x07|\x1b\\)|.)"
)
CONTROL_AND_BIDI_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]"
)
LINE_BREAK_RE = re.compile(r"[\r\n\u0085\u2028\u2029]")
_WHITESPACE_CTRL_RE = re.compile(r"[\r\n\t\u0085\u2028\u2029]")
_URL_CANDIDATE_RE = re.compile(
    r"(?:git\+https|git\+ssh|git\+git|https|http|ftp|git|ssh)://[^\s'\"<>`]+",
    re.IGNORECASE,
)
_FALLBACK_URL_CREDS_RE = re.compile(r"(://)[^/\s:@]+(?::[^/\s@]*)?@")
_SENSITIVE_PARAM_KEYS: frozenset[str] = frozenset(
    {
        "token",
        "access_token",
        "private_token",
        "auth",
        "key",
        "api_key",
        "apikey",
        "password",
        "passwd",
        "pwd",
        "secret",
        "sig",
        "signature",
        "x-amz-signature",
        "x-amz-security-token",
        "sas",
        "sv",
        "gitlab-ci-token",
    }
)
_SENSITIVE_KV_FALLBACK_RE = re.compile(
    r"([?&#])("
    + "|".join(sorted(_SENSITIVE_PARAM_KEYS, key=len, reverse=True))
    + r")=[^&#\s'\"<>`]*",
    re.IGNORECASE,
)


def sanitize_terminal_text(
    value: str,
    max_len: int | None = None,
    *,
    single_line: bool = False,
) -> str:
    """Remove sequências ANSI, caracteres de controle/bidi e trunca se necessário."""
    cleaned = ANSI_ESCAPE_RE.sub("", value)
    if single_line:
        cleaned = LINE_BREAK_RE.sub("", cleaned)
    cleaned = CONTROL_AND_BIDI_RE.sub("", cleaned)
    if max_len is not None and len(cleaned) > max_len:
        return f"{cleaned[:max_len]}...[truncated]"
    return cleaned


def _redact_kv_pairs(raw_pairs: str) -> str:
    parts: list[str] = []
    for key, val in parse_qsl(raw_pairs, keep_blank_values=True):
        if key.lower() in _SENSITIVE_PARAM_KEYS:
            parts.append(f"{key}=[REDACTED]")
        else:
            parts.append(f"{key}={val}")
    return "&".join(parts)


def _redact_url_match(match: re.Match[str]) -> str:
    raw_url = match.group(0)
    trailing = ""
    while raw_url and raw_url[-1] in "),.;":
        trailing = raw_url[-1] + trailing
        raw_url = raw_url[:-1]
    try:
        parsed = urlsplit(raw_url)
    except ValueError:
        return match.group(0)

    netloc = parsed.netloc
    if "@" in netloc:
        _userinfo, host_part = netloc.rsplit("@", 1)
        netloc = f"[REDACTED]@{host_part}"

    query = _redact_kv_pairs(parsed.query) if parsed.query else ""
    fragment = _redact_kv_pairs(parsed.fragment) if "=" in parsed.fragment else parsed.fragment
    rebuilt = urlunsplit((parsed.scheme, netloc, parsed.path, query, fragment))
    return f"{rebuilt}{trailing}"


def redact_and_sanitize(text: str) -> str:
    """
    Redige credenciais e parâmetros sensíveis em URLs (userinfo, query e fragment)
    e remove sequências ANSI, controles C0/C1 e overrides bidi para saída segura.
    """
    cleaned = _URL_CANDIDATE_RE.sub(_redact_url_match, text)
    cleaned = _FALLBACK_URL_CREDS_RE.sub(r"\1[REDACTED]@", cleaned)
    cleaned = _SENSITIVE_KV_FALLBACK_RE.sub(r"\1\2=[REDACTED]", cleaned)
    cleaned = ANSI_ESCAPE_RE.sub("", cleaned)
    cleaned = _WHITESPACE_CTRL_RE.sub(" ", cleaned)
    return CONTROL_AND_BIDI_RE.sub("", cleaned)


def safe_json_loads(text: str) -> Any:
    """Decodifica JSON capturando erros de sintaxe, valor e recursão excessiva."""
    try:
        return json.loads(text)
    except (json.JSONDecodeError, RecursionError, ValueError):
        return None
