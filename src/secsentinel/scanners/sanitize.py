import re

ANSI_ESCAPE_RE = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|.)"
)
CONTROL_AND_BIDI_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]")


def sanitize_terminal_text(value: str, max_len: int | None = None) -> str:
    """Remove sequências ANSI, caracteres de controle/bidi e trunca se necessário."""
    cleaned = ANSI_ESCAPE_RE.sub("", value)
    cleaned = CONTROL_AND_BIDI_RE.sub("", cleaned)
    if max_len is not None and len(cleaned) > max_len:
        return f"{cleaned[:max_len]}...[truncated]"
    return cleaned
