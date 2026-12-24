import logging
import os
import re
import stat
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from pathlib import Path, PurePosixPath, PureWindowsPath

from secsentinel.scanners.base import RawFinding
from secsentinel.scanners.sanitize import safe_json_loads, sanitize_terminal_text

logger = logging.getLogger(__name__)

DEFAULT_BASELINE_FILENAME = ".secsentinel-ignore.json"
MAX_BASELINE_SIZE_BYTES = 256 * 1024
LONG_LIVED_THRESHOLD_DAYS = 365
MAX_TTL_POLICY_DAYS = 3650


def validate_days_bound(
    value: int,
    name: str,
    *,
    min_days: int = 1,
    max_days: int = MAX_TTL_POLICY_DAYS,
) -> int:
    """Valida que um limite em dias seja int (não bool) dentro de `[min_days, max_days]`."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} deve ser um número inteiro.")
    if not (min_days <= value <= max_days):
        raise ValueError(f"{name} deve estar entre {min_days} e {max_days} dias.")
    return value

RULE_ID_RE = re.compile(r"^[A-Z]{1,32}-[A-Z0-9-]{1,64}$")
TITLE_RULE_ID_RE = re.compile(r"^\[([A-Z]{1,32}-[A-Z0-9-]{1,64})\]")
ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

_WINDOWS_REPARSE_POINT_ATTR = int(getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))
_POSIX_DIR_FD_SUPPORTED = (
    os.open in os.supports_dir_fd
    and hasattr(os, "O_NOFOLLOW")
    and hasattr(os, "O_DIRECTORY")
)


@dataclass(frozen=True, slots=True)
class BaselineEntry:
    """Entrada auditável de supressão carregada de `.secsentinel-ignore.json`."""

    rule_id: str
    file_path: str
    line_number: int | None
    reason: str
    owner: str
    expires_at: date


def _utc_today() -> date:
    return datetime.now(UTC).date()


def _normalize_baseline_path(raw_path: str) -> str | None:
    """Normaliza um caminho relativo POSIX e rejeita caminhos absolutos ou traversal (`..`)."""
    stripped = raw_path.strip()
    if not stripped or "\x00" in stripped:
        return None
    if stripped.startswith(("/", "\\")):
        return None
    if PureWindowsPath(stripped).is_absolute():
        return None

    normalized = stripped.replace("\\", "/")
    if PurePosixPath(normalized).is_absolute():
        return None

    segments: list[str] = []
    for part in normalized.split("/"):
        if not part or part == ".":
            continue
        if part == "..":
            return None
        segments.append(part)

    if not segments:
        return None
    # Rejeita prefixo de unidade Windows mesmo sem barra inicial (ex: "C:file.py").
    if len(segments[0]) >= 2 and segments[0][1] == ":" and segments[0][0].isalpha():
        return None
    return "/".join(segments)


def _is_reparse_point_or_symlink(path: Path) -> bool:
    try:
        info = os.lstat(path)
    except OSError:
        return True
    if stat.S_ISLNK(info.st_mode):
        return True
    file_attrs = int(getattr(info, "st_file_attributes", 0))
    return bool(file_attrs & _WINDOWS_REPARSE_POINT_ATTR)


def _read_baseline_bytes(path: Path, *, contained_in: Path | None = None) -> bytes | None:
    """Lê o arquivo de baseline com `O_NOFOLLOW`/`O_NONBLOCK`, `S_ISREG` e teto de 256 KB."""
    open_flags = (
        os.O_RDONLY
        | int(getattr(os, "O_NOFOLLOW", 0))
        | int(getattr(os, "O_NONBLOCK", 0))
        | int(getattr(os, "O_BINARY", 0))
        | int(getattr(os, "O_CLOEXEC", 0))
    )
    fd = -1
    dir_fd = -1
    try:
        if contained_in is not None:
            if _POSIX_DIR_FD_SUPPORTED and path.parent == contained_in:
                cloexec = int(getattr(os, "O_CLOEXEC", 0))
                dir_fd = os.open(contained_in, os.O_RDONLY | os.O_DIRECTORY | cloexec)
                fd = os.open(path.name, open_flags, dir_fd=dir_fd)
            else:
                if _is_reparse_point_or_symlink(path):
                    return None
                root_real = os.path.realpath(contained_in)
                target_real = os.path.realpath(path, strict=True)
                if os.path.commonpath([root_real, target_real]) != root_real:
                    return None
                fd = os.open(target_real, open_flags)
        else:
            if _is_reparse_point_or_symlink(path):
                return None
            fd = os.open(path, open_flags)

        file_stat = os.fstat(fd)
        if not stat.S_ISREG(file_stat.st_mode):
            return None
        if file_stat.st_size > MAX_BASELINE_SIZE_BYTES:
            logger.warning(
                "Baseline ignorado por exceder limite de %d bytes: %s",
                MAX_BASELINE_SIZE_BYTES,
                sanitize_terminal_text(path.name, single_line=True),
            )
            return None

        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw_bytes = fh.read(MAX_BASELINE_SIZE_BYTES + 1)
    except (OSError, ValueError):
        return None
    finally:
        if fd >= 0:
            os.close(fd)
        if dir_fd >= 0:
            os.close(dir_fd)

    if len(raw_bytes) > MAX_BASELINE_SIZE_BYTES:
        logger.warning(
            "Baseline ignorado por exceder limite de %d bytes: %s",
            MAX_BASELINE_SIZE_BYTES,
            sanitize_terminal_text(path.name, single_line=True),
        )
        return None
    return raw_bytes


def _parse_entry(
    raw_item: object,
    index: int,
    ref_today: date,
    *,
    max_ttl_days: int | None = None,
) -> BaselineEntry | None:
    if not isinstance(raw_item, dict):
        logger.warning("Entrada de baseline #%d ignorada: objeto JSON inválido.", index)
        return None

    rule_id_raw = raw_item.get("rule_id")
    file_path_raw = raw_item.get("file_path")
    line_raw = raw_item.get("line_number")
    reason_raw = raw_item.get("reason")
    owner_raw = raw_item.get("owner")
    expires_raw = raw_item.get("expires_at")

    if not isinstance(rule_id_raw, str):
        logger.warning("Entrada de baseline #%d ignorada: 'rule_id' inválido.", index)
        return None
    rule_id = rule_id_raw.strip()
    if not RULE_ID_RE.fullmatch(rule_id):
        logger.warning(
            "Entrada de baseline #%d ignorada: 'rule_id' fora do padrão exato permitido.",
            index,
        )
        return None

    if not isinstance(file_path_raw, str):
        logger.warning("Entrada de baseline #%d ignorada: 'file_path' inválido.", index)
        return None
    file_path = _normalize_baseline_path(file_path_raw)
    if file_path is None:
        logger.warning(
            "Entrada de baseline #%d ignorada: 'file_path' relativo inválido.",
            index,
        )
        return None

    line_number: int | None = None
    if line_raw is not None:
        if isinstance(line_raw, bool) or not isinstance(line_raw, int) or line_raw < 1:
            logger.warning("Entrada de baseline #%d ignorada: 'line_number' inválido.", index)
            return None
        line_number = line_raw

    if not isinstance(reason_raw, str) or not reason_raw.strip():
        logger.warning("Entrada de baseline #%d ignorada: 'reason' obrigatório ausente.", index)
        return None
    reason = reason_raw.strip()

    if not isinstance(owner_raw, str) or not owner_raw.strip():
        logger.warning("Entrada de baseline #%d ignorada: 'owner' obrigatório ausente.", index)
        return None
    owner = owner_raw.strip()

    if not isinstance(expires_raw, str) or not ISO_DATE_RE.fullmatch(expires_raw.strip()):
        logger.warning(
            "Entrada de baseline #%d ignorada: 'expires_at' deve usar formato YYYY-MM-DD.",
            index,
        )
        return None
    try:
        expires_at = date.fromisoformat(expires_raw.strip())
    except ValueError:
        logger.warning("Entrada de baseline #%d ignorada: 'expires_at' inexistente.", index)
        return None

    if expires_at < ref_today:
        logger.warning(
            "Entrada de baseline #%d expirada e ignorada (rule_id=%s, expires_at=%s).",
            index,
            sanitize_terminal_text(rule_id, single_line=True),
            expires_at.isoformat(),
        )
        return None

    if max_ttl_days is not None and expires_at > ref_today + timedelta(days=max_ttl_days):
        logger.warning(
            "Entrada de baseline #%d rejeitada por exceder max_ttl_days=%d "
            "(rule_id=%s, expires_at=%s).",
            index,
            max_ttl_days,
            sanitize_terminal_text(rule_id, single_line=True),
            expires_at.isoformat(),
        )
        return None

    if expires_at > ref_today + timedelta(days=LONG_LIVED_THRESHOLD_DAYS):
        logger.warning(
            "Entrada de baseline #%d possui validade superior a %d dias "
            "(rule_id=%s, expires_at=%s).",
            index,
            LONG_LIVED_THRESHOLD_DAYS,
            sanitize_terminal_text(rule_id, single_line=True),
            expires_at.isoformat(),
        )

    return BaselineEntry(
        rule_id=rule_id,
        file_path=file_path,
        line_number=line_number,
        reason=reason,
        owner=owner,
        expires_at=expires_at,
    )


def count_long_lived_entries(
    entries: Sequence[BaselineEntry],
    *,
    today: date | None = None,
) -> int:
    """Conta entradas de baseline com validade superior a 365 dias."""
    ref_today = today if today is not None else _utc_today()
    limit = ref_today + timedelta(days=LONG_LIVED_THRESHOLD_DAYS)
    return sum(1 for entry in entries if entry.expires_at > limit)


def load_baseline(
    path: Path,
    *,
    today: date | None = None,
    contained_in: Path | None = None,
    max_ttl_days: int | None = None,
) -> list[BaselineEntry]:
    """
    Carrega e valida de forma *fail-closed* um arquivo `.secsentinel-ignore.json`.
    Qualquer arquivo ilegível, symlink, excedente ao limite de 256 KB, JSON inválido,
    recursão excessiva, entrada malformada, expirada ou acima de `max_ttl_days` é
    registrada em log e ignorada.
    """
    if max_ttl_days is not None:
        validate_days_bound(max_ttl_days, "max_ttl_days")

    raw_bytes = _read_baseline_bytes(path, contained_in=contained_in)
    if raw_bytes is None:
        logger.warning(
            "Não foi possível ler o arquivo de baseline com segurança: %s",
            sanitize_terminal_text(path.name, single_line=True),
        )
        return []

    try:
        decoded = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        logger.warning(
            "Arquivo de baseline com UTF-8 inválido (ignorado): %s",
            sanitize_terminal_text(path.name, single_line=True),
        )
        return []

    data = safe_json_loads(decoded)
    if not isinstance(data, dict) or not isinstance(data.get("entries"), list):
        logger.warning(
            "Arquivo de baseline com JSON inválido ou sem lista 'entries': %s",
            sanitize_terminal_text(path.name, single_line=True),
        )
        return []

    ref_today = today if today is not None else _utc_today()
    entries: list[BaselineEntry] = []
    for idx, raw_item in enumerate(data["entries"]):
        entry = _parse_entry(raw_item, idx, ref_today, max_ttl_days=max_ttl_days)
        if entry is not None:
            entries.append(entry)
    return entries


def extract_rule_id(title: str) -> str | None:
    """Extrai o identificador `[RULE-ID]` do prefixo do título de um achado."""
    match = TITLE_RULE_ID_RE.match(title)
    if match is None:
        return None
    return match.group(1)


def apply_baseline_with_stats(
    findings: Sequence[RawFinding],
    entries: Sequence[BaselineEntry],
) -> tuple[list[RawFinding], int]:
    """
    Filtra achados cobertos por entradas válidas de baseline com igualdade exata de
    `line_number` (`None` casa apenas com `None`), retornando `(restantes, suprimidos)`.
    """
    if not entries:
        return list(findings), 0

    # RT-14: indexa por (rule_id, file_path) para busca O(F + E) em vez de O(F * E).
    entries_index: dict[tuple[str, str], list[BaselineEntry]] = {}
    for entry in entries:
        entries_index.setdefault((entry.rule_id, entry.file_path), []).append(entry)

    remaining: list[RawFinding] = []
    suppressed_count = 0
    for finding in findings:
        rule_id = extract_rule_id(finding.title)
        finding_path = _normalize_baseline_path(finding.file_path) if finding.file_path else None

        matched_entry: BaselineEntry | None = None
        if rule_id is not None and finding_path is not None:
            for entry in entries_index.get((rule_id, finding_path), ()):
                if entry.line_number == finding.line_number:
                    matched_entry = entry
                    break

        if matched_entry is not None:
            suppressed_count += 1
            logger.info(
                "Baseline suppressed finding rule_id=%s file=%s owner=%s expires_at=%s",
                sanitize_terminal_text(matched_entry.rule_id, single_line=True),
                sanitize_terminal_text(matched_entry.file_path, single_line=True),
                sanitize_terminal_text(matched_entry.owner, single_line=True),
                matched_entry.expires_at.isoformat(),
            )
            continue

        remaining.append(finding)

    return remaining, suppressed_count


def apply_baseline(
    findings: Sequence[RawFinding],
    entries: Sequence[BaselineEntry],
) -> list[RawFinding]:
    """Filtra achados cobertos por entradas válidas de baseline com log INFO auditável."""
    remaining, _ = apply_baseline_with_stats(findings, entries)
    return remaining
