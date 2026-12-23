import json
import re
from typing import Any

ANSI_ESCAPE_RE = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|.)"
)
CONTROL_AND_BIDI_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]"
)
LINE_BREAK_RE = re.compile(r"[\r\n\u0085\u2028\u2029]")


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


def safe_json_loads(text: str) -> Any:
    """Decodifica JSON capturando erros de sintaxe, valor e recursão excessiva."""
    try:
        return json.loads(text)
    except (json.JSONDecodeError, RecursionError, ValueError):
        return None
