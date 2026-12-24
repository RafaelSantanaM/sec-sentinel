import logging
import re
import tomllib
from dataclasses import dataclass

from secsentinel.models.finding import ScannerCategory, SeverityLevel
from secsentinel.scanners.base import RawFinding
from secsentinel.scanners.sanitize import (
    redact_and_sanitize,
    safe_json_loads,
    sanitize_terminal_text,
)

logger = logging.getLogger(__name__)

MAX_LOGICAL_LINE_BYTES = 64 * 1024

_PEP503_SEP_RE = re.compile(r"[-_.]+")
_SHA1_HEX_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_DOCKER_DIGEST_RE = re.compile(
    r"^docker://[^\s@]+(?::[^\s@]+)?@sha256:[0-9a-fA-F]{64}$",
    re.IGNORECASE,
)
_GHA_WORKFLOW_PATH_RE = re.compile(r"(?:^|/)\.github/workflows/[^/]+\.ya?ml$", re.IGNORECASE)
_GHA_ACTION_PATH_RE = re.compile(
    r"(?:^|/)\.github/actions/[^/]+/action\.ya?ml$",
    re.IGNORECASE,
)
_YAML_KEY_LINE_RE = re.compile(r"^(\s*(?:-\s+)?)['\"]?([A-Za-z0-9_-]+)['\"]?\s*:\s*(.*)$")
_YAML_BLOCK_SCALAR_RE = re.compile(r"^[|>](?:[+-][1-9]?|[1-9][+-]?)?(?:\s|$)")
_YAML_ANCHOR_RE = re.compile(r"^&([A-Za-z0-9_-]+)(?:\s+(.*))?$")
_YAML_ALIAS_RE = re.compile(r"^\*([A-Za-z0-9_-]+)$")
_BRACKET_PROP_RE = re.compile(r"\[\s*['\"]([A-Za-z_][A-Za-z0-9_-]*)['\"]\s*\]")
_SINGLE_QUOTED_STR_RE = re.compile(r"'(?:[^']|'')*'")
_GHA_CRITICAL_CONTEXT_RE = re.compile(
    r"\b(?:"
    r"github\.event(?!\.inputs\b)(?:\.[A-Za-z0-9_*\[\]-]+)*"
    r"|github\.head_ref"
    r")\b",
    re.IGNORECASE,
)
_GHA_MEDIUM_CONTEXT_RE = re.compile(
    r"\b(?:"
    r"github\.event\.inputs\.[A-Za-z0-9_-]+"
    r"|inputs\.[A-Za-z0-9_-]+"
    r"|github\.ref_name"
    r")\b",
    re.IGNORECASE,
)
_GHA_WRITE_PERM_RE = re.compile(
    r"(?:^|[\s,{])(?:['\"]?write-all['\"]?|['\"]?contents['\"]?\s*:\s*['\"]?write['\"]?)(?=$|[\s,}])",
    re.IGNORECASE,
)

_PY_REQ_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*(.*)$")
_PY_DIRECT_URL_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*@\s*(\S.*)$")
_PY_HAS_OPERATOR_RE = re.compile(r"(?:===|==|~=|!=|>=|<=|>|<)")
_PY_EXACT_PIN_RE = re.compile(
    r"^===?\s*([vV]?\d+(?:\.\d+){0,3}"
    r"(?:[-._]?(?:a|b|c|rc|alpha|beta|pre|dev|post)[A-Za-z0-9._-]*)?"
    r"(?:\+[A-Za-z0-9._-]+)?)$",
    re.IGNORECASE,
)
_PIP_INDEX_FLAG_RE = re.compile(r"^(?:--index-url|--extra-index-url|-i)(?:=|\s+)(\S+)", re.I)
_PIP_TRUSTED_HOST_RE = re.compile(r"^--trusted-host(?:=|\s+)(\S+)", re.I)
_INSECURE_SCHEME_RE = re.compile(
    r"(?:^|[\s@+])(?:http|git|ftp)://",
    re.IGNORECASE,
)
_MUTABLE_VCS_REF_RE = re.compile(
    r"git\+(?:https|ssh)://[^\s@#]+@(?:main|master)(?:[#\s]|$)",
    re.IGNORECASE,
)
_SCP_GIT_RE = re.compile(r"^[A-Za-z0-9._-]+@[A-Za-z0-9.-]+:[^\s]+$")
_NPM_SHORTHAND_RE = re.compile(r"^(?:github|gitlab|bitbucket|gist):", re.IGNORECASE)
_SHA1_SUFFIX_RE = re.compile(r"[@#][0-9a-fA-F]{40}$")
_SAFE_NPM_PROTOCOLS: tuple[str, ...] = ("workspace:", "file:", "catalog:", "patch:")
_MUTABLE_NPM_TAGS: frozenset[str] = frozenset(
    {
        "latest",
        "next",
        "canary",
        "beta",
        "alpha",
        "rc",
        "nightly",
        "dev",
        "edge",
        "insiders",
        "experimental",
    }
)
_ALLOWED_PYPI_INDICES: frozenset[str] = frozenset(
    {
        "https://pypi.org/simple",
        "https://pypi.python.org/simple",
    }
)
_SPEC_CLAUSE_RE = re.compile(
    r"(===|==|~=|!=|>=|<=|>|<|\^|~|=)?\s*"
    r"([vV]?\d+(?:\.(?:\d+|[xX*]))?(?:\.(?:\d+|[xX*]))?(?:\.(?:\d+|[xX*]))?"
    r"(?:[-._]?(?:a|b|c|rc|alpha|beta|pre|dev|post|canary|nightly)[A-Za-z0-9._-]*)?"
    r"(?:\+[A-Za-z0-9._-]+)?)",
    re.IGNORECASE,
)
_VERSION_PARTS_RE = re.compile(
    r"^[vV]?(\d+)(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?"
    r"([-._]?(?:a|b|c|rc|alpha|beta|pre|dev|post|canary|nightly)[A-Za-z0-9._-]*)?"
    r"(?:\+[A-Za-z0-9._-]+)?$",
    re.IGNORECASE,
)
_NPM_EXACT_VER_RE = re.compile(
    r"^[vV=]?(\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?(?:\+[A-Za-z0-9.-]+)?)$"
)
_POETRY_EXACT_VER_RE = re.compile(r"^[vV]?(\d+(?:\.\d+){1,3}(?:[-._A-Za-z0-9+]+)?)$")
_NPM_HIGH_SCRIPT_RE = re.compile(
    r"(?:"
    r"\b(?:curl|wget|powershell(?:\.exe)?|pwsh(?:\.exe)?|iwr|invoke-webrequest"
    r"|iex|invoke-expression|ncat|socat)\b"
    r"|\b(?:sh|bash|dash|zsh)\s+-[a-z]*c\b"
    r"|\bnode\s+(?:--eval|-e|-p|--print)\b"
    r"|\bpython3?\s+-c\b"
    r"|\bperl\s+-e\b"
    r"|\bruby\s+-e\b"
    r"|\bphp\s+-r\b"
    r"|\beval\s*\("
    r"|\bbase64\s+(?:-d|--decode)\b"
    r"|/dev/tcp/"
    r"|\bnc\s"
    r")",
    re.IGNORECASE,
)
_NPM_CERTUTIL_RE = re.compile(r"\bcertutil(?:\.exe)?\b", re.IGNORECASE)
_NPM_CERTUTIL_FLAG_RE = re.compile(r"(?:-urlcache|-decode)", re.IGNORECASE)
_NPM_BITSADMIN_RE = re.compile(r"\bbitsadmin(?:\.exe)?\b", re.IGNORECASE)
_NPM_BITSADMIN_FLAG_RE = re.compile(r"/transfer\b", re.IGNORECASE)
_NPM_FETCH_RE = re.compile(r"\bfetch\s*\(", re.IGNORECASE)
_NPM_CMD_C_RE = re.compile(r"\bcmd(?:\.exe)?\s+/c\b", re.IGNORECASE)
_NPM_CMD_DANGER_RE = re.compile(
    r"(?:\b(?:curl|wget|powershell|pwsh|iwr|iex|certutil|bitsadmin|base64|"
    r"nc|ncat|socat|bash|sh|python3?|node)\b|https?://)",
    re.IGNORECASE,
)
_NPM_DEP_SECTIONS: tuple[str, ...] = (
    "dependencies",
    "devDependencies",
    "optionalDependencies",
    "peerDependencies",
)
_NPM_LIFECYCLE_HOOKS: tuple[str, ...] = (
    "preinstall",
    "install",
    "postinstall",
    "prepare",
    "preprepare",
    "postprepare",
    "prepack",
    "postpack",
    "preuninstall",
    "postuninstall",
    "prepublish",
)
_PIP_OPTION_PREFIXES: tuple[str, ...] = (
    "-r",
    "--requirement",
    "-c",
    "--constraint",
    "--find-links",
    "-f",
    "--no-index",
    "--only-binary",
    "--no-binary",
    "--prefer-binary",
    "--pre",
    "--require-hashes",
    "--hash=",
    "--use-feature",
)

VersionTuple = tuple[int, int, int, int]


@dataclass(frozen=True, slots=True)
class PinnedPackage:
    """Dependência com versão fixada elegível para enriquecimento online via OSV."""

    ecosystem: str
    name: str
    version: str
    file_path: str
    line_number: int | None = None


@dataclass(frozen=True, slots=True)
class _VersionRange:
    min_ver: VersionTuple | None = None
    max_ver: VersionTuple | None = None
    min_inclusive: bool = True
    max_inclusive: bool = True


@dataclass(frozen=True, slots=True)
class _VersionInterval:
    low: VersionTuple | None = None
    low_inc: bool = True
    high: VersionTuple | None = None
    high_inc: bool = True


@dataclass(frozen=True, slots=True)
class _CompromisedAdvisory:
    ecosystem: str
    package: str
    cvss_score: float
    advisory_ref: str
    summary: str
    ranges: tuple[_VersionRange, ...]
    in_cisa_kev: bool = False
    cve_ids: tuple[str, ...] = ()


_COMPROMISED_ADVISORIES: tuple[_CompromisedAdvisory, ...] = (
    _CompromisedAdvisory(
        ecosystem="npm",
        package="react-server-dom-webpack",
        cvss_score=10.0,
        advisory_ref="CVE-2025-55182",
        summary="React2Shell (RCE crítico em React Server Components, 19.0.0–19.2.0).",
        ranges=(_VersionRange(min_ver=(19, 0, 0, 0), max_ver=(19, 2, 0, 0)),),
        in_cisa_kev=True,
        cve_ids=("CVE-2025-55182",),
    ),
    _CompromisedAdvisory(
        ecosystem="npm",
        package="react-server-dom-turbopack",
        cvss_score=10.0,
        advisory_ref="CVE-2025-55182",
        summary="React2Shell (RCE crítico em React Server Components, 19.0.0–19.2.0).",
        ranges=(_VersionRange(min_ver=(19, 0, 0, 0), max_ver=(19, 2, 0, 0)),),
        in_cisa_kev=True,
        cve_ids=("CVE-2025-55182",),
    ),
    _CompromisedAdvisory(
        ecosystem="npm",
        package="react-server-dom-parcel",
        cvss_score=10.0,
        advisory_ref="CVE-2025-55182",
        summary="React2Shell (RCE crítico em React Server Components, 19.0.0–19.2.0).",
        ranges=(_VersionRange(min_ver=(19, 0, 0, 0), max_ver=(19, 2, 0, 0)),),
        in_cisa_kev=True,
        cve_ids=("CVE-2025-55182",),
    ),
    _CompromisedAdvisory(
        ecosystem="npm",
        package="next",
        cvss_score=10.0,
        advisory_ref="CVE-2025-66478",
        summary="Vulnerabilidade crítica Next.js RSC (React2Shell).",
        ranges=(
            _VersionRange(min_ver=(15, 0, 0, 0), max_ver=(15, 0, 4, 0)),
            _VersionRange(min_ver=(15, 1, 0, 0), max_ver=(15, 1, 8, 0)),
            _VersionRange(min_ver=(15, 2, 0, 0), max_ver=(15, 2, 5, 0)),
            _VersionRange(min_ver=(15, 3, 0, 0), max_ver=(15, 3, 5, 0)),
            _VersionRange(min_ver=(15, 4, 0, 0), max_ver=(15, 4, 7, 0)),
            _VersionRange(min_ver=(15, 5, 0, 0), max_ver=(15, 5, 6, 0)),
            _VersionRange(min_ver=(16, 0, 0, 0), max_ver=(16, 0, 6, 0)),
        ),
        in_cisa_kev=True,
        cve_ids=("CVE-2025-66478",),
    ),
    _CompromisedAdvisory(
        ecosystem="npm",
        package="pgserve",
        cvss_score=9.8,
        advisory_ref="CanisterSprawl-2026",
        summary="Pacote npm comprometido (campanha wormable CanisterSprawl 2026).",
        ranges=(_VersionRange(),),
        cve_ids=(),
    ),
    _CompromisedAdvisory(
        ecosystem="npm",
        package="plain-crypto-js",
        cvss_score=9.8,
        advisory_ref="Axios-Dropper-2026-03",
        summary="Pacote npm malicioso (dropper RAT da cadeia de suprimentos Axios mar/2026).",
        ranges=(_VersionRange(),),
        cve_ids=(),
    ),
    _CompromisedAdvisory(
        ecosystem="PyPI",
        package="litellm",
        cvss_score=9.8,
        advisory_ref="CVE-2026-59821/59822",
        summary="Versão afetada por falhas críticas e comprometimento supply chain mar/2026.",
        ranges=(_VersionRange(max_ver=(1, 82, 7, 0), max_inclusive=False),),
        cve_ids=("CVE-2026-59821", "CVE-2026-59822"),
    ),
    _CompromisedAdvisory(
        ecosystem="PyPI",
        package="langflow",
        cvss_score=9.8,
        advisory_ref="CVE-2026-9202",
        summary="Versão crítica vulnerável do Langflow (< 1.4.0).",
        ranges=(_VersionRange(max_ver=(1, 4, 0, 0), max_inclusive=False),),
        in_cisa_kev=True,
        cve_ids=("CVE-2026-9202",),
    ),
)

_ADVISORY_INDEX: dict[tuple[str, str], _CompromisedAdvisory] = {
    (adv.ecosystem, adv.package): adv for adv in _COMPROMISED_ADVISORIES
}


def get_known_advisory_cve_ids() -> tuple[str, ...]:
    """Retorna todos os CVEs válidos referenciados nos advisories embutidos, ordenados."""
    return tuple(
        sorted(
            {
                cve_id
                for advisory in _COMPROMISED_ADVISORIES
                for cve_id in advisory.cve_ids
            }
        )
    )


def _normalize_posix_path(file_path: str) -> str:
    normalized = file_path.replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    return normalized


def _basename(rel_posix: str) -> str:
    return rel_posix.rsplit("/", 1)[-1]


def is_requirements_filename(file_name: str) -> bool:
    """Indica se o nome corresponde a um manifesto requirements Python."""
    return is_requirements_path(file_name)


def is_requirements_path(file_path: str) -> bool:
    """
    Indica se o caminho corresponde a `requirements.txt`, `reqs.txt`,
    `requirements[-_]*.txt`, `*.requirements.txt` ou `*.txt` sob diretório `requirements/`.
    """
    rel_posix = _normalize_posix_path(file_path)
    parts = [part.lower() for part in rel_posix.split("/") if part]
    if not parts:
        return False
    name = parts[-1]
    if name in ("requirements.txt", "reqs.txt"):
        return True
    if name.endswith(".txt"):
        if name.startswith(("requirements-", "requirements_")):
            return True
        if name.endswith(".requirements.txt"):
            return True
        if "requirements" in parts[:-1]:
            return True
    return False


def _is_github_workflow(rel_posix: str) -> bool:
    return _GHA_WORKFLOW_PATH_RE.search(rel_posix) is not None


def _is_github_action(rel_posix: str) -> bool:
    return _GHA_ACTION_PATH_RE.search(rel_posix) is not None


def _normalize_pep503(name: str) -> str:
    return _PEP503_SEP_RE.sub("-", name.strip()).lower()


def _leading_spaces(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _strip_yaml_comment(value: str) -> str:
    """Remove comentário YAML iniciado por whitespace + `#`, preservando `#` embutido."""
    in_single = False
    in_double = False
    i = 0
    length = len(value)
    while i < length:
        ch = value[i]
        if in_single:
            if ch == "'":
                if i + 1 < length and value[i + 1] == "'":
                    i += 2
                    continue
                in_single = False
        elif in_double:
            if ch == "\\" and i + 1 < length:
                i += 2
                continue
            if ch == '"':
                in_double = False
        else:
            if ch == "'":
                in_single = True
            elif ch == '"':
                in_double = True
            elif ch == "#" and (i == 0 or value[i - 1] in (" ", "\t")):
                return value[:i].rstrip()
        i += 1
    return value.strip()


def _unquote_yaml_scalar(value: str) -> str:
    stripped = value.strip()
    if len(stripped) >= 2 and stripped[0] == stripped[-1] and stripped[0] in ("'", '"'):
        inner = stripped[1:-1]
        if stripped[0] == "'":
            return inner.replace("''", "'")
        return inner.replace('\\"', '"').replace("\\\\", "\\")
    return stripped


def _extract_anchor_and_value(raw_value: str) -> tuple[str | None, str]:
    cleaned = _strip_yaml_comment(raw_value)
    match = _YAML_ANCHOR_RE.match(cleaned)
    if match is None:
        return None, cleaned
    return match.group(1), (match.group(2) or "").strip()


def _resolve_alias_once(value: str, anchors: dict[str, str]) -> str:
    match = _YAML_ALIAS_RE.match(value.strip())
    if match is None:
        return value
    return anchors.get(match.group(1), value)


def _split_flow_mapping(flow_text: str) -> list[tuple[str, str]]:
    """Separa pares `chave: valor` em um mapping flow YAML `{...}` respeitando aspas."""
    stripped = flow_text.strip()
    if not (stripped.startswith("{") and stripped.endswith("}")):
        return []
    inner = stripped[1:-1]
    entries: list[str] = []
    start = 0
    in_single = False
    in_double = False
    depth = 0
    i = 0
    length = len(inner)
    while i < length:
        ch = inner[i]
        if in_single:
            if ch == "'":
                if i + 1 < length and inner[i + 1] == "'":
                    i += 2
                    continue
                in_single = False
        elif in_double:
            if ch == "\\" and i + 1 < length:
                i += 2
                continue
            if ch == '"':
                in_double = False
        else:
            if ch == "'":
                in_single = True
            elif ch == '"':
                in_double = True
            elif ch in ("{", "["):
                depth += 1
            elif ch in ("}", "]") and depth > 0:
                depth -= 1
            elif ch == "," and depth == 0:
                entries.append(inner[start:i].strip())
                start = i + 1
        i += 1
    tail = inner[start:].strip()
    if tail:
        entries.append(tail)

    pairs: list[tuple[str, str]] = []
    for entry in entries:
        if ":" in entry:
            key_raw, val_raw = entry.split(":", 1)
            pairs.append((_unquote_yaml_scalar(key_raw).lower(), val_raw.strip()))
        elif entry:
            pairs.append((_unquote_yaml_scalar(entry).lower(), ""))
    return pairs


def extract_gha_expressions(text: str) -> list[str]:
    """
    Extrator linear O(n) de expressões GitHub Actions `${{ ... }}` (RT-05).
    Trata strings entre aspas simples com escape `''`, `}` dentro de aspas e quebras de linha.
    """
    expressions: list[str] = []
    i = 0
    length = len(text)
    while i < length:
        start_marker = text.find("${{", i)
        if start_marker == -1:
            break
        expr_start = start_marker + 3
        j = expr_start
        in_quote = False
        found_end = False
        while j < length:
            ch = text[j]
            if in_quote:
                if ch == "'":
                    if j + 1 < length and text[j + 1] == "'":
                        j += 2
                        continue
                    in_quote = False
                j += 1
                continue
            if ch == "'":
                in_quote = True
                j += 1
                continue
            if text[j : j + 2] == "}}":
                expressions.append(text[expr_start:j])
                i = j + 2
                found_end = True
                break
            j += 1
        if not found_end:
            break
    return expressions


def _extract_gha_expressions_with_offsets(text: str) -> list[tuple[int, str]]:
    results: list[tuple[int, str]] = []
    i = 0
    length = len(text)
    while i < length:
        start_marker = text.find("${{", i)
        if start_marker == -1:
            break
        expr_start = start_marker + 3
        j = expr_start
        in_quote = False
        found_end = False
        while j < length:
            ch = text[j]
            if in_quote:
                if ch == "'":
                    if j + 1 < length and text[j + 1] == "'":
                        j += 2
                        continue
                    in_quote = False
                j += 1
                continue
            if ch == "'":
                in_quote = True
                j += 1
                continue
            if text[j : j + 2] == "}}":
                results.append((start_marker, text[expr_start:j]))
                i = j + 2
                found_end = True
                break
            j += 1
        if not found_end:
            break
    return results


def iter_logical_lines(text: str) -> list[tuple[int, str]]:
    """
    Une continuações `\\` em `requirements*.txt` (RT-08), preservando o número da
    primeira linha física e limitando cada linha lógica a 64 KiB.
    """
    logical: list[tuple[int, str]] = []
    buffer: list[str] = []
    buf_len = 0
    start_lineno: int | None = None

    for lineno, line in enumerate(text.splitlines(), start=1):
        if start_lineno is None:
            start_lineno = lineno
        stripped_bs = line.rstrip("\\")
        bs_count = len(line) - len(stripped_bs)
        continues = bs_count % 2 == 1
        piece = line[:-1] if continues else line
        remaining = MAX_LOGICAL_LINE_BYTES - buf_len
        if remaining > 0:
            if len(piece) > remaining:
                buffer.append(piece[:remaining])
                buf_len = MAX_LOGICAL_LINE_BYTES
            else:
                buffer.append(piece)
                buf_len += len(piece)
        if not continues:
            logical.append((start_lineno, "".join(buffer)))
            buffer = []
            buf_len = 0
            start_lineno = None

    if start_lineno is not None and buffer:
        logical.append((start_lineno, "".join(buffer)))
    return logical


def _strip_pip_inline_comment(line: str) -> str:
    return re.split(r"\s+#", line, maxsplit=1)[0].strip()


def _strip_pip_hashes(spec_text: str) -> str:
    return re.sub(r"\s+--hash=[A-Za-z0-9:_-]+", "", spec_text).strip()


def _strip_outer_parens(raw_spec: str) -> tuple[str, bool]:
    """
    Remove exatamente um par de parênteses externo (PEP 508 legacy: `pkg (<1.4.0)`).
    Retorna `(spec_limpo, False)` se houver parênteses desbalanceados, aninhados ou sobras.
    """
    stripped = raw_spec.strip()
    if stripped.startswith("(") and stripped.endswith(")"):
        depth = 0
        wraps_all = True
        last_idx = len(stripped) - 1
        for idx, ch in enumerate(stripped):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth < 0:
                    return stripped, False
                if depth == 0 and idx != last_idx:
                    wraps_all = False
                    break
        if wraps_all and depth == 0:
            inner = stripped[1:-1].strip()
            if "(" in inner or ")" in inner:
                return stripped, False
            return inner, True
        return stripped, False
    if "(" in stripped or ")" in stripped:
        return stripped, False
    return stripped, True


def _has_invalid_py_spec_clause(spec_norm: str) -> bool:
    """Retorna True se alguma cláusula separada por vírgula não for parsed como intervalo."""
    for part in spec_norm.split(","):
        clause_text = part.strip()
        if not clause_text:
            return True
        clause = _SPEC_CLAUSE_RE.fullmatch(clause_text)
        if clause is None:
            return True
        if _clause_to_interval(clause.group(1) or "", clause.group(2)) is None:
            return True
    return False


def _split_physical_lines(content: str) -> list[str]:
    """Divide exclusivamente em CRLF/CR/LF, evitando splits em \\u2028/\\x85/\\f (RT-O5-09)."""
    return content.replace("\r\n", "\n").replace("\r", "\n").split("\n")


def _build_toml_line_index(content: str) -> tuple[dict[str, int], dict[str, int]]:
    """
    Constrói índice linear O(N) de primeira ocorrência para `pyproject.toml` (RT-14e/RT-O5-09):
    - `quoted_index`: conteúdo de literais entre aspas simples ou duplas.
    - `key_index`: nomes de chaves TOML antes de `=` (incluindo chaves pontilhadas).
    Ignora conteúdo dentro de strings multiline (`\"\"\"` / `'''`).
    """
    quoted_index: dict[str, int] = {}
    key_index: dict[str, int] = {}
    multiline_delim: str | None = None

    for lineno, line in enumerate(_split_physical_lines(content), start=1):
        length = len(line)
        i = 0

        if multiline_delim is not None:
            while i < length:
                close_pos = line.find(multiline_delim, i)
                if close_pos == -1:
                    i = length
                    break
                if multiline_delim == '"""':
                    bs = 0
                    p = close_pos - 1
                    while p >= 0 and line[p] == "\\":
                        bs += 1
                        p -= 1
                    if bs % 2 == 1:
                        i = close_pos + 1
                        continue
                i = close_pos + 3
                multiline_delim = None
                break
            if multiline_delim is not None or i >= length:
                continue

        has_backslash = "\\" in line

        # Extrai chaves no início da linha antes de '=' (fora de comentários/tabelas).
        stripped = line.lstrip(" \t")
        if i == 0 and stripped and not stripped.startswith(("#", "[")) and "=" in stripped:
            eq_pos = -1
            in_q: str | None = None
            k = 0
            stripped_len = len(stripped)
            while k < stripped_len:
                ch = stripped[k]
                if in_q is not None:
                    if in_q == "'" or not has_backslash:
                        close_q = stripped.find(in_q, k)
                        if close_q == -1:
                            break
                        in_q = None
                        k = close_q + 1
                        continue
                    if ch == "\\" and k + 1 < stripped_len:
                        k += 2
                        continue
                    if ch == in_q:
                        in_q = None
                else:
                    if ch in ('"', "'"):
                        in_q = ch
                    elif ch == "#":
                        break
                    elif ch == "=":
                        eq_pos = k
                        break
                k += 1
            if eq_pos > 0:
                lhs = stripped[:eq_pos].strip()
                for part in lhs.split("."):
                    seg = part.strip()
                    if len(seg) >= 2 and seg[0] == seg[-1] and seg[0] in ('"', "'"):
                        seg = seg[1:-1]
                    if seg:
                        key_index.setdefault(seg, lineno)

        # Varredura linear única de strings entre aspas na linha (sem regex backtracking).
        while i < length:
            next_dq = line.find('"', i)
            next_sq = line.find("'", i)
            next_hash = line.find("#", i)
            candidates = [pos for pos in (next_dq, next_sq, next_hash) if pos != -1]
            if not candidates:
                break
            next_pos = min(candidates)
            if next_pos == next_hash:
                break
            i = next_pos
            ch = line[i]
            triple = line[i : i + 3]
            if triple in ('"""', "'''"):
                j = i + 3
                closed = False
                while j < length:
                    close_pos = line.find(triple, j)
                    if close_pos == -1:
                        break
                    if triple == '"""' and has_backslash:
                        bs = 0
                        p = close_pos - 1
                        while p >= 0 and line[p] == "\\":
                            bs += 1
                            p -= 1
                        if bs % 2 == 1:
                            j = close_pos + 1
                            continue
                    i = close_pos + 3
                    closed = True
                    break
                if not closed:
                    multiline_delim = triple
                    break
                continue

            quote_char = ch
            start = i + 1
            if quote_char == "'" or not has_backslash:
                close_q = line.find(quote_char, start)
                if close_q == -1:
                    break
                quoted_index.setdefault(line[start:close_q], lineno)
                i = close_q + 1
                continue
            j = start
            while j < length:
                cur = line[j]
                if cur == "\\" and j + 1 < length:
                    j += 2
                    continue
                if cur == quote_char:
                    quoted_index.setdefault(line[start:j], lineno)
                    i = j + 1
                    break
                j += 1
            else:
                break

    return quoted_index, key_index


_INDEXED_JSON_SECTIONS: frozenset[str] = frozenset((*_NPM_DEP_SECTIONS, "scripts"))


def _build_json_section_key_line_index(content: str) -> dict[tuple[str, str], int]:
    """
    Constrói índice linear O(N) `(secao, '"chave"') -> primeira linha` em `package.json`
    (RT-14e / RT-O5-09): só indexa chaves de profundidade 2 dentro de seções de dependências
    ou `scripts`, evitando colisões entre seções e subobjetos aninhados.
    """
    section_index: dict[tuple[str, str], int] = {}
    depth = 0
    in_string = False
    current_section: str | None = None
    pending_section: str | None = None

    for lineno, line in enumerate(_split_physical_lines(content), start=1):
        length = len(line)
        i = 0
        while i < length:
            ch = line[i]
            if in_string:
                if ch == "\\" and i + 1 < length:
                    i += 2
                    continue
                if ch == '"':
                    in_string = False
                i += 1
                continue

            if ch == "{":
                depth += 1
                if depth == 2:
                    current_section = pending_section
                    pending_section = None
                i += 1
                continue
            if ch == "}":
                if depth == 2:
                    current_section = None
                if depth > 0:
                    depth -= 1
                if depth < 1:
                    pending_section = None
                i += 1
                continue
            if ch != '"':
                i += 1
                continue

            quote_pos = i
            j = quote_pos + 1
            closed = False
            while j < length:
                cur = line[j]
                if cur == "\\" and j + 1 < length:
                    j += 2
                    continue
                if cur == '"':
                    closed = True
                    break
                j += 1
            if not closed:
                in_string = True
                break

            token = line[quote_pos : j + 1]
            tail = j + 1
            while tail < length and line[tail] in (" ", "\t"):
                tail += 1
            is_key = tail < length and line[tail] == ":"
            if is_key:
                if depth == 1:
                    sec_name = token[1:-1]
                    pending_section = sec_name if sec_name in _INDEXED_JSON_SECTIONS else None
                elif depth == 2 and current_section is not None:
                    section_index.setdefault((current_section, token), lineno)
            i = j + 1

    return section_index


def _build_json_key_line_index(content: str) -> dict[str, int]:
    """Compatibilidade: projeta o índice `(secao, '"chave"')` para `'"chave"' -> linha`."""
    flat: dict[str, int] = {}
    for (_section, token), lineno in _build_json_section_key_line_index(content).items():
        flat.setdefault(token, lineno)
    return flat


def _normalize_shell_obfuscation(cmd: str) -> str:
    normalized = cmd.replace("''", "").replace('""', "")
    normalized = re.sub(r"(?<=[A-Za-z0-9_])['\"\\](?=[A-Za-z0-9_])", "", normalized)
    return re.sub(r"\\(?=[A-Za-z])", "", normalized)


def _parse_version_parts(
    raw: str,
) -> tuple[int, int | None, int | None, int | None, int] | None:
    match = _VERSION_PARTS_RE.fullmatch(raw.strip())
    if match is None:
        return None
    major = int(match.group(1))
    minor_raw, patch_raw, extra_raw, tag_raw = (
        match.group(2),
        match.group(3),
        match.group(4),
        match.group(5),
    )
    wildcard_tokens = ("*", "x", "X")
    minor = None if minor_raw is None or minor_raw in wildcard_tokens else int(minor_raw)
    patch = None if patch_raw is None or patch_raw in wildcard_tokens else int(patch_raw)
    extra = None if extra_raw is None or extra_raw in wildcard_tokens else int(extra_raw)
    qualifier = 0
    if tag_raw:
        lower_tag = tag_raw.lower().lstrip("-._")
        if lower_tag.startswith("post"):
            qualifier = 1
        elif lower_tag.startswith("dev"):
            qualifier = -4
        elif lower_tag.startswith(("alpha", "a")):
            qualifier = -3
        elif lower_tag.startswith(("beta", "b")):
            qualifier = -2
        elif lower_tag.startswith(("rc", "c", "pre")):
            qualifier = -1
        else:
            qualifier = -1
    return major, minor, patch, extra, qualifier


def _to_tuple(
    major: int, minor: int | None, patch: int | None, extra: int | None, q: int
) -> VersionTuple:
    if extra is not None and extra > 0 and q == 0:
        return (major, minor or 0, patch or 0, extra)
    return (major, minor or 0, patch or 0, q)


def _interval_is_empty(interval: _VersionInterval) -> bool:
    if interval.low is None or interval.high is None:
        return False
    if interval.low > interval.high:
        return True
    return interval.low == interval.high and not (interval.low_inc and interval.high_inc)


def _intersect_intervals(a: _VersionInterval, b: _VersionInterval) -> _VersionInterval:
    low = a.low
    low_inc = a.low_inc
    if b.low is not None:
        if low is None or b.low > low:
            low, low_inc = b.low, b.low_inc
        elif b.low == low:
            low_inc = low_inc and b.low_inc

    high = a.high
    high_inc = a.high_inc
    if b.high is not None:
        if high is None or b.high < high:
            high, high_inc = b.high, b.high_inc
        elif b.high == high:
            high_inc = high_inc and b.high_inc

    return _VersionInterval(low=low, low_inc=low_inc, high=high, high_inc=high_inc)


def _clause_to_interval(op: str, raw_ver: str) -> _VersionInterval | None:
    parsed = _parse_version_parts(raw_ver)
    if parsed is None:
        return None
    major, minor, patch, extra, qualifier = parsed
    has_wildcard = any(tok in raw_ver for tok in ("*", "x", "X"))
    ver = _to_tuple(major, minor, patch, extra, qualifier)

    if op in ("", "==", "===", "="):
        if has_wildcard:
            if minor is None:
                return _VersionInterval(
                    low=(major, 0, 0, 0), high=(major + 1, 0, 0, 0), high_inc=False
                )
            if patch is None:
                return _VersionInterval(
                    low=(major, minor, 0, 0), high=(major, minor + 1, 0, 0), high_inc=False
                )
            return _VersionInterval(
                low=(major, minor, patch, 0), high=(major, minor, patch + 1, 0), high_inc=False
            )
        return _VersionInterval(low=ver, low_inc=True, high=ver, high_inc=True)

    if op == "!=":
        return _VersionInterval()
    if op == ">=":
        return _VersionInterval(low=ver, low_inc=True)
    if op == ">":
        return _VersionInterval(low=ver, low_inc=False)
    if op == "<=":
        return _VersionInterval(high=ver, high_inc=True)
    if op == "<":
        return _VersionInterval(high=ver, high_inc=False)

    if op == "^":
        if major > 0:
            upper: VersionTuple = (major + 1, 0, 0, 0)
        elif minor is not None and minor > 0:
            upper = (0, minor + 1, 0, 0)
        elif patch is not None:
            upper = (0, 0, patch + 1, 0)
        else:
            upper = (0, 1, 0, 0)
        return _VersionInterval(low=ver, low_inc=True, high=upper, high_inc=False)

    if op in ("~", "~="):
        if minor is not None and (op == "~" or patch is not None):
            upper = (major, minor + 1, 0, 0)
        else:
            upper = (major + 1, 0, 0, 0)
        return _VersionInterval(low=ver, low_inc=True, high=upper, high_inc=False)

    return None


def _spec_to_intervals(raw_spec: str) -> list[_VersionInterval]:
    spec, parens_ok = _strip_outer_parens(raw_spec)
    if not parens_ok:
        return [_VersionInterval()]
    if not spec or spec.lower() in ("*", "x") or spec.lower() in _MUTABLE_NPM_TAGS:
        return [_VersionInterval()]

    branches = [b.strip() for b in spec.split("||") if b.strip()]
    intervals: list[_VersionInterval] = []
    had_empty_intersection = False
    for branch in branches:
        if " - " in branch:
            left_raw, right_raw = branch.split(" - ", 1)
            left_iv = _clause_to_interval(">=", left_raw.strip())
            right_iv = _clause_to_interval("<=", right_raw.strip())
            if left_iv is not None and right_iv is not None:
                merged = _intersect_intervals(left_iv, right_iv)
                if not _interval_is_empty(merged):
                    intervals.append(merged)
                else:
                    had_empty_intersection = True
            continue

        parts = [p.strip() for p in re.split(r"[,\s]+", branch) if p.strip()]
        if not parts:
            continue

        tokens: list[str] = []
        idx = 0
        while idx < len(parts):
            tok = parts[idx]
            if tok in ("===", "==", "~=", "!=", ">=", "<=", ">", "<", "^", "~", "=") and (
                idx + 1 < len(parts)
            ):
                tokens.append(f"{tok}{parts[idx + 1]}")
                idx += 2
            else:
                tokens.append(tok)
                idx += 1

        combined = _VersionInterval()
        matched_any = False
        for token in tokens:
            clause = _SPEC_CLAUSE_RE.fullmatch(token)
            if clause is None:
                continue
            iv = _clause_to_interval(clause.group(1) or "", clause.group(2))
            if iv is None:
                continue
            matched_any = True
            combined = _intersect_intervals(combined, iv)

        if matched_any:
            if not _interval_is_empty(combined):
                intervals.append(combined)
            else:
                had_empty_intersection = True

    if not intervals and not had_empty_intersection:
        return [_VersionInterval()]
    return intervals


def _spec_matches_range(raw_spec: str, adv_range: _VersionRange) -> bool:
    if adv_range.min_ver is None and adv_range.max_ver is None:
        return True
    target = _VersionInterval(
        low=adv_range.min_ver,
        low_inc=adv_range.min_inclusive,
        high=adv_range.max_ver,
        high_inc=adv_range.max_inclusive,
    )
    return any(
        not _interval_is_empty(_intersect_intervals(iv, target))
        for iv in _spec_to_intervals(raw_spec)
    )


def _check_compromised_package(
    ecosystem: str,
    normalized_name: str,
    raw_spec: str,
    file_path: str,
    line_number: int | None,
) -> RawFinding | None:
    advisory = _ADVISORY_INDEX.get((ecosystem, normalized_name))
    if advisory is None:
        return None
    if not any(_spec_matches_range(raw_spec, rng) for rng in advisory.ranges):
        return None

    safe_name = redact_and_sanitize(normalized_name)
    safe_spec = redact_and_sanitize(raw_spec or "<unpinned>")
    return RawFinding(
        category=ScannerCategory.SUPPLY_CHAIN,
        severity=SeverityLevel.CRITICAL,
        cvss_score=advisory.cvss_score,
        title=(
            f"[SCA-COMP-001] Pacote Comprometido ou Crítico Detectado ({advisory.advisory_ref})"
        ),
        description=redact_and_sanitize(
            f"O manifesto declara '{safe_name}' ({ecosystem}, spec '{safe_spec}'), "
            f"associado ao advisory {advisory.advisory_ref}: {advisory.summary}"
        ),
        remediation=(
            f"Remova imediatamente o pacote comprometido ou atualize '{safe_name}' para "
            "uma versão corrigida verificada, rotacione credenciais expostas e audite o lockfile."
        ),
        file_path=file_path,
        line_number=line_number,
        cwe_id="CWE-1357",
        owasp_category="A03:2025",
        in_cisa_kev=advisory.in_cisa_kev,
        cve_ids=advisory.cve_ids,
    )


def _make_dep_finding(
    file_path: str,
    line_number: int | None,
    pkg_label: str,
    reason: str,
    *,
    severity: SeverityLevel = SeverityLevel.MEDIUM,
    cvss_score: float = 5.3,
) -> RawFinding:
    safe_pkg = redact_and_sanitize(pkg_label)
    safe_reason = redact_and_sanitize(reason)
    return RawFinding(
        category=ScannerCategory.SUPPLY_CHAIN,
        severity=severity,
        cvss_score=cvss_score,
        title="[SCA-DEP-001] Dependência Não Fixada ou Origem Insegura",
        description=f"A dependência '{safe_pkg}' apresenta risco de supply chain: {safe_reason}",
        remediation=(
            "Fixe versões exatas em lockfile com hashes verificáveis (ex.: '==x.y.z' ou "
            "semver exato) e utilize exclusivamente origens HTTPS/VCS fixadas por SHA."
        ),
        file_path=file_path,
        line_number=line_number,
        cwe_id="CWE-1104",
        owasp_category="A03:2025",
    )


def _is_insecure_url_or_ref(spec: str) -> bool:
    stripped = spec.strip()
    lower = stripped.lower()
    if _INSECURE_SCHEME_RE.search(lower):
        return True
    if _MUTABLE_VCS_REF_RE.search(lower):
        return True
    if _NPM_SHORTHAND_RE.match(lower) and not _SHA1_SUFFIX_RE.search(stripped):
        return True
    if _SCP_GIT_RE.match(stripped) and not _SHA1_SUFFIX_RE.search(stripped):
        return True
    return False


def _unwrap_npm_alias(raw_name: str, raw_spec: str) -> tuple[str, str]:
    stripped = raw_spec.strip()
    if not stripped.lower().startswith("npm:"):
        return raw_name.strip().lower(), stripped
    body = stripped[4:].strip()
    if body.startswith("@"):
        slash_idx = body.find("/")
        at_idx = body.find("@", slash_idx + 1) if slash_idx != -1 else -1
    else:
        at_idx = body.find("@")
    if at_idx == -1:
        return body.lower(), ""
    return body[:at_idx].strip().lower(), body[at_idx + 1 :].strip()


class SupplyChainScanner:
    """
    Motor 4 — Auditoria offline de Supply Chain / SCA:
    - Workflows GitHub Actions (`.github/workflows/*.yml|.yaml`): `SCA-GHA-001/002/003`.
    - Actions locais (`.github/actions/*/action.yml|.yaml`): `SCA-GHA-001/002`.
    - Manifestos Python (`requirements*.txt`, `reqs.txt`, `pyproject.toml`):
      `SCA-DEP-001`, `SCA-COMP-001`.
    - Manifestos Node/npm (`package.json`): `SCA-DEP-001`, `SCA-COMP-001`, `SCA-NPM-001`.
    """

    def scan_file(self, content: str, file_path: str) -> list[RawFinding]:
        rel_posix = _normalize_posix_path(file_path)
        file_name = _basename(rel_posix)

        if _is_github_workflow(rel_posix):
            return self._scan_github_yaml(content, file_path, is_workflow=True)
        if _is_github_action(rel_posix):
            return self._scan_github_yaml(content, file_path, is_workflow=False)
        if is_requirements_path(rel_posix):
            return self._scan_requirements_txt(content, file_path)
        if file_name.lower() == "pyproject.toml":
            return self._scan_pyproject_toml(content, file_path)
        if file_name.lower() == "package.json":
            return self._scan_package_json(content, file_path)
        return []

    def extract_pinned_packages(self, content: str, file_path: str) -> list[PinnedPackage]:
        """Extrai dependências com versão exata fixada para enriquecimento online OSV."""
        rel_posix = _normalize_posix_path(file_path)
        file_name = _basename(rel_posix)

        if is_requirements_path(rel_posix):
            return self._extract_requirements_pins(content, file_path)
        if file_name.lower() == "pyproject.toml":
            return self._extract_pyproject_pins(content, file_path)
        if file_name.lower() == "package.json":
            return self._extract_package_json_pins(content, file_path)
        return []

    def _collect_run_block(
        self,
        lines: list[str],
        start_idx: int,
        run_col: int,
        after_colon: str,
    ) -> tuple[str, int]:
        """Extrai o corpo completo de `run:` (bloco, plain multiline ou quoted multiline)."""
        stripped_val = _strip_yaml_comment(after_colon)
        total = len(lines)

        if _YAML_BLOCK_SCALAR_RE.match(stripped_val):
            buf: list[str] = []
            idx = start_idx + 1
            while idx < total:
                ln = lines[idx]
                if not ln.strip():
                    buf.append("")
                    idx += 1
                    continue
                if _leading_spaces(ln) <= run_col:
                    break
                buf.append(ln)
                idx += 1
            return "\n".join(buf), idx

        if after_colon.lstrip().startswith(("'", '"')):
            quote_char = after_colon.lstrip()[0]
            first = after_colon.lstrip()
            buf = [first]
            idx = start_idx
            while True:
                joined = "\n".join(buf)
                if self._quoted_scalar_closed(joined, quote_char):
                    return joined, idx + 1
                idx += 1
                if idx >= total:
                    return joined, total
                buf.append(lines[idx])

        buf = [after_colon]
        idx = start_idx + 1
        while idx < total:
            ln = lines[idx]
            if not ln.strip():
                idx += 1
                continue
            if _leading_spaces(ln) <= run_col:
                break
            buf.append(ln)
            idx += 1
        return "\n".join(buf), idx

    def _quoted_scalar_closed(self, text: str, quote_char: str) -> bool:
        i = 1
        length = len(text)
        while i < length:
            ch = text[i]
            if quote_char == "'":
                if ch == "'":
                    if i + 1 < length and text[i + 1] == "'":
                        i += 2
                        continue
                    return True
            else:
                if ch == "\\" and i + 1 < length:
                    i += 2
                    continue
                if ch == '"':
                    return True
            i += 1
        return False

    def _collect_indented_block(
        self,
        lines: list[str],
        start_idx: int,
        key_col: int,
    ) -> tuple[list[str], int]:
        collected: list[str] = []
        idx = start_idx + 1
        total = len(lines)
        while idx < total:
            ln = lines[idx]
            if not ln.strip():
                idx += 1
                continue
            if _leading_spaces(ln) <= key_col:
                break
            collected.append(ln)
            idx += 1
        return collected, idx

    def _scan_github_yaml(
        self,
        content: str,
        file_path: str,
        *,
        is_workflow: bool,
    ) -> list[RawFinding]:
        lines = content.splitlines()
        findings: list[RawFinding] = []
        anchors: dict[str, str] = {}

        idx = 0
        total = len(lines)
        while idx < total:
            line = lines[idx]
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                idx += 1
                continue

            stripped_no_comment = _strip_yaml_comment(line).strip()
            if stripped_no_comment.startswith(("- {", "{")) and stripped_no_comment.endswith("}"):
                brace_pos = stripped_no_comment.find("{")
                self._scan_gha_flow_mapping(
                    stripped_no_comment[brace_pos:],
                    file_path,
                    idx + 1,
                    anchors,
                    findings,
                    is_workflow=is_workflow,
                )
                idx += 1
                continue

            key_match = _YAML_KEY_LINE_RE.match(line)
            if key_match is None:
                idx += 1
                continue

            key_col = len(key_match.group(1))
            key_name = key_match.group(2).lower()
            raw_val = key_match.group(3)
            anchor_name, val_after_anchor = _extract_anchor_and_value(raw_val)

            if key_name == "run":
                if _YAML_BLOCK_SCALAR_RE.match(_strip_yaml_comment(raw_val)):
                    body, next_idx = self._collect_run_block(lines, idx, key_col, raw_val)
                    body_start_line = idx + 2
                else:
                    body, next_idx = self._collect_run_block(lines, idx, key_col, raw_val)
                    body_start_line = idx + 1
                resolved_body = _resolve_alias_once(body, anchors)
                if anchor_name is not None:
                    anchors[anchor_name] = resolved_body
                self._check_gha_run_injection(resolved_body, file_path, body_start_line, findings)
                idx = next_idx
                continue

            if key_name == "uses":
                uses_line_no = idx + 1
                if not val_after_anchor:
                    cont_lines, next_idx = self._collect_indented_block(lines, idx, key_col)
                    joined = " ".join(_strip_yaml_comment(ln) for ln in cont_lines).strip()
                    val_to_check = _resolve_alias_once(joined, anchors)
                    idx = next_idx
                else:
                    val_to_check = _resolve_alias_once(val_after_anchor, anchors)
                    idx += 1
                if anchor_name is not None:
                    anchors[anchor_name] = val_to_check
                self._check_gha_uses(val_to_check, file_path, uses_line_no, findings)
                continue

            if key_name == "permissions":
                perm_line_no = idx + 1
                if not val_after_anchor:
                    cont_lines, next_idx = self._collect_indented_block(lines, idx, key_col)
                    joined = " ".join(_strip_yaml_comment(ln) for ln in cont_lines).strip()
                    resolved_perm = _resolve_alias_once(joined, anchors)
                    idx = next_idx
                else:
                    resolved_perm = _resolve_alias_once(val_after_anchor, anchors)
                    idx += 1
                if anchor_name is not None:
                    anchors[anchor_name] = resolved_perm
                if is_workflow:
                    self._check_gha_permissions(resolved_perm, file_path, perm_line_no, findings)
                continue

            if anchor_name is not None:
                if val_after_anchor:
                    anchors[anchor_name] = val_after_anchor
                else:
                    cont_lines, next_idx = self._collect_indented_block(lines, idx, key_col)
                    anchors[anchor_name] = " ".join(
                        _strip_yaml_comment(ln) for ln in cont_lines
                    ).strip()
                    idx = next_idx
                    continue
            idx += 1

        return findings

    def _scan_gha_flow_mapping(
        self,
        flow_text: str,
        file_path: str,
        line_no: int,
        anchors: dict[str, str],
        findings: list[RawFinding],
        *,
        is_workflow: bool,
    ) -> None:
        for key, raw_val in _split_flow_mapping(flow_text):
            anchor_name, val_after_anchor = _extract_anchor_and_value(raw_val)
            resolved = _resolve_alias_once(val_after_anchor, anchors)
            if anchor_name is not None:
                anchors[anchor_name] = resolved
            if key == "uses":
                self._check_gha_uses(resolved, file_path, line_no, findings)
            elif key == "run":
                self._check_gha_run_injection(resolved, file_path, line_no, findings)
            elif key == "permissions" and is_workflow:
                self._check_gha_permissions(resolved, file_path, line_no, findings)

    def _check_gha_uses(
        self,
        raw_value: str,
        file_path: str,
        line_no: int,
        findings: list[RawFinding],
        *,
        line_no_override: int | None = None,
    ) -> None:
        cleaned = _unquote_yaml_scalar(_strip_yaml_comment(raw_value))
        if not cleaned or cleaned.startswith(("./", "../")):
            return
        effective_line = line_no_override if line_no_override is not None else line_no

        if cleaned.lower().startswith("docker://"):
            if _DOCKER_DIGEST_RE.fullmatch(cleaned):
                return
            safe_action = redact_and_sanitize(cleaned)
            findings.append(
                RawFinding(
                    category=ScannerCategory.SUPPLY_CHAIN,
                    severity=SeverityLevel.HIGH,
                    cvss_score=7.5,
                    title="[SCA-GHA-001] GitHub Action Não Fixada por Commit SHA",
                    description=(
                        f"A ação Docker '{safe_action}' não está fixada por digest "
                        "SHA-256 completo (64 caracteres hexadecimais)."
                    ),
                    remediation=(
                        "Fixe imagens Docker em workflows por digest SHA-256 "
                        "(ex.: 'docker://imagem@sha256:<64hex>')."
                    ),
                    file_path=file_path,
                    line_number=effective_line,
                    cwe_id="CWE-829",
                    owasp_category="A03:2025",
                )
            )
            return

        if "@" in cleaned:
            _action_name, ref = cleaned.rsplit("@", 1)
            if _SHA1_HEX_RE.fullmatch(ref):
                return

        safe_action = redact_and_sanitize(cleaned)
        findings.append(
            RawFinding(
                category=ScannerCategory.SUPPLY_CHAIN,
                severity=SeverityLevel.HIGH,
                cvss_score=7.5,
                title="[SCA-GHA-001] GitHub Action Não Fixada por Commit SHA",
                description=(
                    f"A referência '{safe_action}' não está fixada a um commit SHA completo "
                    "de 40 caracteres hexadecimais, permitindo hijacking de tag ou branch."
                ),
                remediation=(
                    "Fixe a action pelo commit SHA completo de 40 caracteres hexadecimais "
                    "(ex.: 'actions/checkout@<sha40> # v4')."
                ),
                file_path=file_path,
                line_number=effective_line,
                cwe_id="CWE-829",
                owasp_category="A03:2025",
            )
        )

    def _check_gha_permissions(
        self,
        raw_value: str,
        file_path: str,
        line_no: int,
        findings: list[RawFinding],
    ) -> None:
        cleaned = _unquote_yaml_scalar(_strip_yaml_comment(raw_value))
        if not cleaned:
            return
        if _GHA_WRITE_PERM_RE.search(cleaned):
            safe_val = redact_and_sanitize(cleaned)
            findings.append(
                RawFinding(
                    category=ScannerCategory.SUPPLY_CHAIN,
                    severity=SeverityLevel.MEDIUM,
                    cvss_score=5.5,
                    title="[SCA-GHA-003] Permissão Excessiva em 'permissions:'",
                    description=(
                        f"O workflow concede permissão de escrita excessiva ('{safe_val}') "
                        "ao GITHUB_TOKEN, ampliando o impacto de comprometimento em CI."
                    ),
                    remediation=(
                        "Aplique princípio do menor privilégio declarando 'permissions: "
                        "contents: read' no topo e elevando escopos só nos jobs necessários."
                    ),
                    file_path=file_path,
                    line_number=line_no,
                    cwe_id="CWE-250",
                    owasp_category="A03:2025",
                )
            )

    def _check_gha_run_injection(
        self,
        body: str,
        file_path: str,
        start_line: int,
        findings: list[RawFinding],
    ) -> None:
        reported_lines: set[int] = set()
        for offset, raw_expr in _extract_gha_expressions_with_offsets(body):
            line_no = start_line + body.count("\n", 0, offset)
            if line_no in reported_lines:
                continue
            normalized_expr = _BRACKET_PROP_RE.sub(r".\1", raw_expr)
            scoured = _SINGLE_QUOTED_STR_RE.sub(" ", normalized_expr)

            crit_match = _GHA_CRITICAL_CONTEXT_RE.search(scoured)
            med_match = _GHA_MEDIUM_CONTEXT_RE.search(scoured)
            if crit_match is not None:
                matched_ctx = crit_match.group(0)
                severity = SeverityLevel.CRITICAL
                cvss_score = 9.0
            elif med_match is not None:
                matched_ctx = med_match.group(0)
                severity = SeverityLevel.MEDIUM
                cvss_score = 5.5
            else:
                continue

            reported_lines.add(line_no)
            safe_ctx = redact_and_sanitize(matched_ctx)
            findings.append(
                RawFinding(
                    category=ScannerCategory.SUPPLY_CHAIN,
                    severity=severity,
                    cvss_score=cvss_score,
                    title="[SCA-GHA-002] Injeção de Expressão Não Confiável em 'run:'",
                    description=(
                        f"A expressão controlada por entrada externa '{safe_ctx}' é "
                        "interpolada diretamente dentro de um comando 'run:', permitindo "
                        "injeção de comandos no runner (Script Injection)."
                    ),
                    remediation=(
                        "Nunca interpole '${{ github.event.* }}', '${{ inputs.* }}' ou "
                        "'${{ github.ref_name }}' diretamente em 'run:'. "
                        "Atribua via bloco 'env:' e referencie a variável entre aspas."
                    ),
                    file_path=file_path,
                    line_number=line_no,
                    cwe_id="CWE-78",
                    owasp_category="A03:2025",
                )
            )

    def _scan_requirements_txt(self, content: str, file_path: str) -> list[RawFinding]:
        findings: list[RawFinding] = []
        for line_no, raw_logical in iter_logical_lines(content):
            cleaned = _strip_pip_inline_comment(raw_logical)
            if not cleaned or cleaned.startswith("#"):
                continue

            trusted_match = _PIP_TRUSTED_HOST_RE.match(cleaned)
            if trusted_match is not None:
                findings.append(
                    _make_dep_finding(
                        file_path,
                        line_no,
                        cleaned,
                        "uso de '--trusted-host' desabilita validação TLS do repositório pip.",
                        severity=SeverityLevel.HIGH,
                        cvss_score=7.5,
                    )
                )
                continue

            index_match = _PIP_INDEX_FLAG_RE.match(cleaned)
            if index_match is not None:
                index_url = index_match.group(1).strip()
                norm_index = index_url.rstrip("/").lower()
                if norm_index not in _ALLOWED_PYPI_INDICES:
                    is_http = norm_index.startswith("http://")
                    findings.append(
                        _make_dep_finding(
                            file_path,
                            line_no,
                            cleaned,
                            (
                                "índice pip HTTP inseguro permite MitM/dependency confusion."
                                if is_http
                                else "índice pip fora da allowlist oficial PyPI."
                            ),
                            severity=SeverityLevel.HIGH if is_http else SeverityLevel.MEDIUM,
                            cvss_score=7.5 if is_http else 5.3,
                        )
                    )
                continue

            lower = cleaned.lower()
            if lower.startswith("--editable="):
                target = cleaned.split("=", 1)[1].strip()
                if not target or target in (".",) or target.startswith(("./", "../")):
                    continue
                cleaned = target
                lower = cleaned.lower()
            elif lower.startswith(("-e ", "--editable ")):
                target = cleaned.split(None, 1)[1].strip()
                if not target or target in (".",) or target.startswith(("./", "../")):
                    continue
                cleaned = target
                lower = cleaned.lower()

            if lower.startswith(_PIP_OPTION_PREFIXES):
                continue

            cleaned = _strip_pip_hashes(cleaned).split(";", 1)[0].strip()
            if not cleaned:
                continue

            direct_match = _PY_DIRECT_URL_RE.match(cleaned)
            if direct_match is not None:
                url_part = direct_match.group(2).strip()
                if _is_insecure_url_or_ref(url_part):
                    findings.append(
                        _make_dep_finding(
                            file_path,
                            line_no,
                            cleaned,
                            "utiliza origem insegura ou referência VCS mutável.",
                        )
                    )
                continue

            if _is_insecure_url_or_ref(cleaned):
                findings.append(
                    _make_dep_finding(
                        file_path,
                        line_no,
                        cleaned,
                        "utiliza origem insegura ou referência VCS mutável.",
                    )
                )
                continue

            match = _PY_REQ_RE.match(cleaned)
            if match is None:
                continue
            norm_name = _normalize_pep503(match.group(1))
            spec = match.group(2).strip()
            spec_norm, parens_ok = _strip_outer_parens(spec)

            is_invalid_spec = (
                not parens_ok
                or not spec_norm
                or "*" in spec_norm
                or _PY_HAS_OPERATOR_RE.search(spec_norm) is None
                or _has_invalid_py_spec_clause(spec_norm)
            )
            if is_invalid_spec:
                findings.append(
                    _make_dep_finding(
                        file_path,
                        line_no,
                        norm_name,
                        "ausência de especificador de versão, sintaxe inválida ou curinga '*'.",
                    )
                )

            comp_finding = _check_compromised_package("PyPI", norm_name, spec, file_path, line_no)
            if comp_finding is not None:
                findings.append(comp_finding)
        return findings

    def _extract_requirements_pins(self, content: str, file_path: str) -> list[PinnedPackage]:
        pins: list[PinnedPackage] = []
        for line_no, raw_logical in iter_logical_lines(content):
            cleaned = _strip_pip_inline_comment(raw_logical)
            if not cleaned or cleaned.startswith(("#", "-")):
                continue
            cleaned = _strip_pip_hashes(cleaned).split(";", 1)[0].strip()
            if not cleaned or _PY_DIRECT_URL_RE.match(cleaned):
                continue
            match = _PY_REQ_RE.match(cleaned)
            if match is None:
                continue
            norm_name = _normalize_pep503(match.group(1))
            spec_norm, parens_ok = _strip_outer_parens(match.group(2))
            if not parens_ok:
                continue
            pin_match = _PY_EXACT_PIN_RE.fullmatch(spec_norm)
            if pin_match is None:
                continue
            pins.append(
                PinnedPackage(
                    ecosystem="PyPI",
                    name=norm_name,
                    version=pin_match.group(1).lstrip("vV"),
                    file_path=file_path,
                    line_number=line_no,
                )
            )
        return pins

    def _load_toml(self, content: str, file_path: str) -> dict[str, object] | None:
        try:
            data = tomllib.loads(content)
        except tomllib.TOMLDecodeError as exc:
            logger.warning(
                "Failed to parse TOML manifest %s (line=%s)",
                sanitize_terminal_text(file_path, single_line=True),
                getattr(exc, "lineno", "?"),
            )
            return None
        except (RecursionError, ValueError):
            logger.warning(
                "Failed to parse TOML manifest %s (invalid structure)",
                sanitize_terminal_text(file_path, single_line=True),
            )
            return None
        return data if isinstance(data, dict) else None

    def _iter_pyproject_deps(
        self, data: dict[str, object], content: str
    ) -> list[tuple[int | None, str]]:
        raw_deps: list[str] = []

        project = data.get("project")
        if isinstance(project, dict):
            main_deps = project.get("dependencies")
            if isinstance(main_deps, list):
                raw_deps.extend(item for item in main_deps if isinstance(item, str))
            opt_deps = project.get("optional-dependencies")
            if isinstance(opt_deps, dict):
                for group_deps in opt_deps.values():
                    if isinstance(group_deps, list):
                        raw_deps.extend(item for item in group_deps if isinstance(item, str))

        build_sys = data.get("build-system")
        if isinstance(build_sys, dict):
            requires = build_sys.get("requires")
            if isinstance(requires, list):
                raw_deps.extend(item for item in requires if isinstance(item, str))

        dep_groups = data.get("dependency-groups")
        if isinstance(dep_groups, dict):
            for group_items in dep_groups.values():
                if isinstance(group_items, list):
                    raw_deps.extend(item for item in group_items if isinstance(item, str))

        quoted_index, _key_index = _build_toml_line_index(content)
        return [(quoted_index.get(dep), dep) for dep in raw_deps]

    def _iter_poetry_deps(
        self, data: dict[str, object], content: str
    ) -> list[tuple[int | None, str, object]]:
        tool = data.get("tool")
        if not isinstance(tool, dict):
            return []
        poetry = tool.get("poetry")
        if not isinstance(poetry, dict):
            return []

        collected: list[tuple[str, object]] = []
        for section_key in ("dependencies", "dev-dependencies"):
            section = poetry.get(section_key)
            if isinstance(section, dict):
                collected.extend(
                    (k, v)
                    for k, v in section.items()
                    if isinstance(k, str) and k.lower() != "python"
                )
        groups = poetry.get("group")
        if isinstance(groups, dict):
            for group_cfg in groups.values():
                if isinstance(group_cfg, dict) and isinstance(group_cfg.get("dependencies"), dict):
                    collected.extend(
                        (k, v)
                        for k, v in group_cfg["dependencies"].items()
                        if isinstance(k, str) and k.lower() != "python"
                    )

        quoted_index, key_index = _build_toml_line_index(content)
        return [
            (key_index.get(name) or quoted_index.get(name), name, spec)
            for name, spec in collected
        ]

    def _scan_pyproject_toml(self, content: str, file_path: str) -> list[RawFinding]:
        data = self._load_toml(content, file_path)
        if data is None:
            return []

        findings: list[RawFinding] = []
        for line_no, raw_dep in self._iter_pyproject_deps(data, content):
            cleaned = raw_dep.split(";", 1)[0].strip()
            if not cleaned:
                continue

            direct_match = _PY_DIRECT_URL_RE.match(cleaned)
            if direct_match is not None:
                url_part = direct_match.group(2).strip()
                if _is_insecure_url_or_ref(url_part):
                    findings.append(
                        _make_dep_finding(
                            file_path,
                            line_no,
                            cleaned,
                            "utiliza URL direta insegura ou branch VCS mutável.",
                        )
                    )
                continue

            if _is_insecure_url_or_ref(cleaned):
                findings.append(
                    _make_dep_finding(
                        file_path,
                        line_no,
                        cleaned,
                        "utiliza origem insegura ou referência VCS mutável.",
                    )
                )
                continue

            match = _PY_REQ_RE.match(cleaned)
            if match is None:
                continue
            norm_name = _normalize_pep503(match.group(1))
            spec = match.group(2).strip()
            spec_norm, parens_ok = _strip_outer_parens(spec)

            is_invalid_spec = (
                not parens_ok
                or not spec_norm
                or "*" in spec_norm
                or _PY_HAS_OPERATOR_RE.search(spec_norm) is None
                or _has_invalid_py_spec_clause(spec_norm)
            )
            if is_invalid_spec:
                findings.append(
                    _make_dep_finding(
                        file_path,
                        line_no,
                        norm_name,
                        "especificação sem restrição de versão, sintaxe inválida ou curinga '*'.",
                    )
                )

            comp_finding = _check_compromised_package("PyPI", norm_name, spec, file_path, line_no)
            if comp_finding is not None:
                findings.append(comp_finding)

        for line_no, raw_name, raw_spec in self._iter_poetry_deps(data, content):
            norm_name = _normalize_pep503(raw_name)
            if isinstance(raw_spec, str):
                spec_str = raw_spec.strip()
                if spec_str in ("", "*") or _is_insecure_url_or_ref(spec_str):
                    label_ver = spec_str or "<vazio>"
                    findings.append(
                        _make_dep_finding(
                            file_path,
                            line_no,
                            norm_name,
                            f"especificação Poetry insegura ou não fixada ('{label_ver}').",
                        )
                    )
                comp_finding = _check_compromised_package(
                    "PyPI", norm_name, spec_str, file_path, line_no
                )
                if comp_finding is not None:
                    findings.append(comp_finding)
            elif isinstance(raw_spec, dict):
                if "path" in raw_spec:
                    continue
                url_val = raw_spec.get("url")
                git_val = raw_spec.get("git")
                rev_val = raw_spec.get("rev")
                branch_val = raw_spec.get("branch")
                if isinstance(url_val, str) and _is_insecure_url_or_ref(url_val):
                    findings.append(
                        _make_dep_finding(
                            file_path, line_no, norm_name, f"URL Poetry insegura ('{url_val}')."
                        )
                    )
                if isinstance(git_val, str):
                    is_bad_git = _is_insecure_url_or_ref(git_val) or (
                        isinstance(branch_val, str) and branch_val.lower() in ("main", "master")
                    ) or (
                        not (isinstance(rev_val, str) and _SHA1_HEX_RE.fullmatch(rev_val.strip()))
                        and not isinstance(raw_spec.get("tag"), str)
                    )
                    if is_bad_git:
                        findings.append(
                            _make_dep_finding(
                                file_path,
                                line_no,
                                norm_name,
                                f"origem git Poetry insegura ou não fixada por SHA ('{git_val}').",
                            )
                        )
                ver_val = raw_spec.get("version")
                if isinstance(ver_val, str):
                    ver_str = ver_val.strip()
                    if ver_str in ("", "*"):
                        findings.append(
                            _make_dep_finding(
                                file_path,
                                line_no,
                                norm_name,
                                "especificação Poetry sem versão ou com curinga '*'.",
                            )
                        )
                    comp_finding = _check_compromised_package(
                        "PyPI", norm_name, ver_str, file_path, line_no
                    )
                    if comp_finding is not None:
                        findings.append(comp_finding)

        return findings

    def _extract_pyproject_pins(self, content: str, file_path: str) -> list[PinnedPackage]:
        data = self._load_toml(content, file_path)
        if data is None:
            return []

        pins: list[PinnedPackage] = []
        for line_no, raw_dep in self._iter_pyproject_deps(data, content):
            cleaned = raw_dep.split(";", 1)[0].strip()
            if _PY_DIRECT_URL_RE.match(cleaned):
                continue
            match = _PY_REQ_RE.match(cleaned)
            if match is None:
                continue
            norm_name = _normalize_pep503(match.group(1))
            spec_norm, parens_ok = _strip_outer_parens(match.group(2))
            if not parens_ok:
                continue
            pin_match = _PY_EXACT_PIN_RE.fullmatch(spec_norm)
            if pin_match is None:
                continue
            pins.append(
                PinnedPackage(
                    ecosystem="PyPI",
                    name=norm_name,
                    version=pin_match.group(1).lstrip("vV"),
                    file_path=file_path,
                    line_number=line_no,
                )
            )

        for line_no, raw_name, raw_spec in self._iter_poetry_deps(data, content):
            ver_candidate = (
                raw_spec
                if isinstance(raw_spec, str)
                else (raw_spec.get("version") if isinstance(raw_spec, dict) else None)
            )
            if not isinstance(ver_candidate, str):
                continue
            ver_stripped = ver_candidate.strip()
            if ver_stripped.startswith("=="):
                ver_stripped = ver_stripped[2:].strip()
            match_pin = _POETRY_EXACT_VER_RE.fullmatch(ver_stripped)
            if match_pin is None:
                continue
            pins.append(
                PinnedPackage(
                    ecosystem="PyPI",
                    name=_normalize_pep503(raw_name),
                    version=match_pin.group(1),
                    file_path=file_path,
                    line_number=line_no,
                )
            )
        return pins

    def _scan_package_json(self, content: str, file_path: str) -> list[RawFinding]:
        data = safe_json_loads(content)
        if not isinstance(data, dict):
            return []

        json_key_index = _build_json_section_key_line_index(content)
        findings: list[RawFinding] = []

        for section_name in _NPM_DEP_SECTIONS:
            section = data.get(section_name)
            if not isinstance(section, dict):
                continue
            for raw_pkg, raw_ver in section.items():
                if not isinstance(raw_pkg, str) or not isinstance(raw_ver, str):
                    continue
                target_pkg, target_ver = _unwrap_npm_alias(raw_pkg, raw_ver)
                ver_lower = target_ver.lower()
                line_no = json_key_index.get((section_name, f'"{raw_pkg}"'))

                if not ver_lower.startswith(_SAFE_NPM_PROTOCOLS):
                    is_bad_dep = (
                        ver_lower in ("", "*", "x")
                        or ver_lower in _MUTABLE_NPM_TAGS
                        or _is_insecure_url_or_ref(target_ver)
                    )
                    if is_bad_dep:
                        label_ver = raw_ver or "<vazio>"
                        findings.append(
                            _make_dep_finding(
                                file_path,
                                line_no,
                                raw_pkg.strip().lower(),
                                f"especificador npm inseguro ou não fixado ('{label_ver}').",
                            )
                        )

                comp_finding = _check_compromised_package(
                    "npm", target_pkg, target_ver, file_path, line_no
                )
                if comp_finding is not None:
                    findings.append(comp_finding)

        scripts = data.get("scripts")
        if isinstance(scripts, dict):
            for hook in _NPM_LIFECYCLE_HOOKS:
                cmd = scripts.get(hook)
                if not isinstance(cmd, str):
                    continue
                shadow = _normalize_shell_obfuscation(cmd)
                indicator: str | None = None
                severity = SeverityLevel.HIGH
                cvss_score = 8.8

                high_match = _NPM_HIGH_SCRIPT_RE.search(shadow)
                if high_match is not None:
                    indicator = high_match.group(0).strip()
                elif _NPM_CERTUTIL_RE.search(shadow) and _NPM_CERTUTIL_FLAG_RE.search(shadow):
                    indicator = "certutil"
                elif _NPM_BITSADMIN_RE.search(shadow) and _NPM_BITSADMIN_FLAG_RE.search(shadow):
                    indicator = "bitsadmin /transfer"
                else:
                    fetch_match = _NPM_FETCH_RE.search(shadow)
                    cmd_match = _NPM_CMD_C_RE.search(shadow)
                    if fetch_match is not None:
                        indicator = fetch_match.group(0).strip()
                        severity = SeverityLevel.MEDIUM
                        cvss_score = 5.5
                    elif cmd_match is not None and _NPM_CMD_DANGER_RE.search(shadow):
                        indicator = cmd_match.group(0).strip()
                        severity = SeverityLevel.MEDIUM
                        cvss_score = 5.5

                if indicator is None:
                    continue
                safe_hook = redact_and_sanitize(hook)
                safe_indicator = redact_and_sanitize(indicator)
                line_no = json_key_index.get(("scripts", f'"{hook}"'))
                findings.append(
                    RawFinding(
                        category=ScannerCategory.SUPPLY_CHAIN,
                        severity=severity,
                        cvss_score=cvss_score,
                        title="[SCA-NPM-001] Script de Ciclo de Vida npm Suspeito",
                        description=(
                            f"O hook '{safe_hook}' em 'package.json' contém indicador de "
                            f"download ou execução remota/shell ('{safe_indicator}')."
                        ),
                        remediation=(
                            "Revise manualmente o script de ciclo de vida, remova comandos de "
                            "download/execução dinâmica e utilize '--ignore-scripts' em CI."
                        ),
                        file_path=file_path,
                        line_number=line_no,
                        cwe_id="CWE-506",
                        owasp_category="A03:2025",
                    )
                )

        return findings

    def _extract_package_json_pins(self, content: str, file_path: str) -> list[PinnedPackage]:
        data = safe_json_loads(content)
        if not isinstance(data, dict):
            return []

        json_key_index = _build_json_section_key_line_index(content)
        pins: list[PinnedPackage] = []
        for section_name in _NPM_DEP_SECTIONS:
            section = data.get(section_name)
            if not isinstance(section, dict):
                continue
            for raw_pkg, raw_ver in section.items():
                if not isinstance(raw_pkg, str) or not isinstance(raw_ver, str):
                    continue
                target_pkg, target_ver = _unwrap_npm_alias(raw_pkg, raw_ver)
                match = _NPM_EXACT_VER_RE.fullmatch(target_ver.strip())
                if match is None:
                    continue
                pins.append(
                    PinnedPackage(
                        ecosystem="npm",
                        name=target_pkg,
                        version=match.group(1),
                        file_path=file_path,
                        line_number=json_key_index.get((section_name, f'"{raw_pkg}"')),
                    )
                )
        return pins
