import codecs
import fnmatch
import json
import logging
import os
import stat
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from secsentinel.scanners.base import RawFinding
from secsentinel.scanners.sanitize import sanitize_terminal_text
from secsentinel.scanners.sast.engine import SASTEngine
from secsentinel.scanners.secrets.engine import SecretScanner
from secsentinel.services.risk_engine import RiskAssessment, calculate_risk_assessment

logger = logging.getLogger(__name__)

DEFAULT_IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        ".mypy_cache",
        ".ruff_cache",
        ".pytest_cache",
        "dist",
        "build",
    }
)

MAX_FILE_SIZE_BYTES = 512 * 1024

TEXT_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".py",
        ".json",
        ".yaml",
        ".yml",
        ".toml",
        ".env",
        ".sh",
        ".ini",
        ".cfg",
        ".js",
        ".mjs",
        ".cjs",
        ".ts",
        ".tsx",
        ".jsx",
        ".tf",
        ".tfvars",
        ".pem",
        ".key",
        ".properties",
        ".conf",
    }
)

SPECIAL_FILENAMES: frozenset[str] = frozenset(
    {
        ".npmrc",
        ".pypirc",
        ".netrc",
        ".pgpass",
        "dockerfile",
        "containerfile",
        "makefile",
        ".env",
        ".env.example",
        "mcp.json",
    }
)


@dataclass(frozen=True, slots=True)
class LocalScanResult:
    """Resultado consolidado de uma varredura offline de diretório (Secrets + SAST)."""

    target: str
    files_scanned: int
    assessment: RiskAssessment
    findings: list[RawFinding]


def _is_eligible_file(file_name: str, suffix: str) -> bool:
    name_lower = file_name.lower()
    if name_lower in SPECIAL_FILENAMES or name_lower.startswith(
        (".env.", "dockerfile.", "containerfile.")
    ):
        return True
    return suffix.lower() in TEXT_EXTENSIONS


def _is_excluded(rel_posix: str, parts: tuple[str, ...], patterns: Sequence[str]) -> bool:
    for pattern in patterns:
        if fnmatch.fnmatch(rel_posix, pattern):
            return True
        if any(fnmatch.fnmatch(part, pattern) for part in parts):
            return True
    return False


def _resolve_contained_file(file_path: Path, root_resolved: Path) -> Path | None:
    """Resolve o arquivo e garante contenção dentro do diretório alvo (anti-traversal)."""
    try:
        resolved_file = file_path.resolve(strict=True)
        resolved_file.relative_to(root_resolved)
    except (OSError, ValueError):
        return None
    return resolved_file


def _read_eligible_text(file_path: Path, rel_posix: str) -> str | None:
    """
    Abre arquivo regular com O_NOFOLLOW/O_NONBLOCK, impõe limite de 512 KB
    e detecta BOM UTF-16/UTF-8 antes da checagem de byte nulo (binários).
    """
    # TODO (PR #3): POSIX dir_fd/openat ancestor walk
    flags = (
        os.O_RDONLY
        | int(getattr(os, "O_NOFOLLOW", 0))
        | int(getattr(os, "O_NONBLOCK", 0))
        | int(getattr(os, "O_BINARY", 0))
    )
    fd = -1
    try:
        fd = os.open(file_path, flags)
        file_stat = os.fstat(fd)
        if not stat.S_ISREG(file_stat.st_mode):
            return None
        if file_stat.st_size > MAX_FILE_SIZE_BYTES:
            logger.warning(
                "Arquivo ignorado por exceder limite de %d bytes: %s",
                MAX_FILE_SIZE_BYTES,
                sanitize_terminal_text(rel_posix),
            )
            return None
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw_bytes = fh.read(MAX_FILE_SIZE_BYTES + 1)
    except OSError:
        return None
    finally:
        if fd >= 0:
            os.close(fd)

    if len(raw_bytes) > MAX_FILE_SIZE_BYTES:
        logger.warning(
            "Arquivo ignorado por exceder limite de %d bytes: %s",
            MAX_FILE_SIZE_BYTES,
            sanitize_terminal_text(rel_posix),
        )
        return None

    if raw_bytes.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return raw_bytes.decode("utf-16", errors="replace")
    if raw_bytes.startswith(codecs.BOM_UTF8):
        return raw_bytes.decode("utf-8-sig", errors="replace")
    if b"\x00" in raw_bytes[:8192]:
        return None
    return raw_bytes.decode("utf-8", errors="replace")


def scan_directory(
    target_dir: Path,
    exclude_patterns: Sequence[str] = (),
) -> LocalScanResult:
    """
    Executa varredura offline (Secrets + SAST Python AST) em um diretório local,
    sem seguir symlinks e sem depender de banco de dados, Redis ou settings HTTP.
    """
    if not target_dir.exists() or not target_dir.is_dir():
        raise ValueError(f"Diretório inválido ou inexistente: {target_dir}")

    root_resolved = target_dir.resolve()
    secret_scanner = SecretScanner()
    sast_engine = SASTEngine()
    findings: list[RawFinding] = []
    files_scanned = 0

    for current_root, dirnames, filenames in os.walk(
        target_dir,
        topdown=True,
        followlinks=False,
    ):
        current_path = Path(current_root)
        dirnames[:] = sorted(
            name
            for name in dirnames
            if name not in DEFAULT_IGNORED_DIRS and not (current_path / name).is_symlink()
        )

        for file_name in sorted(filenames):
            file_path = current_path / file_name
            if file_path.is_symlink() or not _is_eligible_file(file_name, file_path.suffix):
                continue

            rel_path = file_path.relative_to(target_dir)
            rel_posix = rel_path.as_posix()
            if exclude_patterns and _is_excluded(rel_posix, rel_path.parts, exclude_patterns):
                continue

            resolved_file = _resolve_contained_file(file_path, root_resolved)
            if resolved_file is None:
                continue

            content = _read_eligible_text(resolved_file, rel_posix)
            if content is None:
                continue

            files_scanned += 1
            findings.extend(secret_scanner.scan_text(content, file_path=rel_posix))
            if file_path.suffix.lower() == ".py":
                findings.extend(sast_engine.scan_code(content, file_path=rel_posix))

    findings.sort(key=lambda f: f.cvss_score, reverse=True)
    assessment = calculate_risk_assessment(findings)
    return LocalScanResult(
        target=str(target_dir),
        files_scanned=files_scanned,
        assessment=assessment,
        findings=findings,
    )


def format_scan_text(result: LocalScanResult) -> str:
    """Formata o resultado da varredura offline para leitura humana no terminal."""
    safe_target = sanitize_terminal_text(result.target)
    lines = [
        "=" * 78,
        "SecSentinel Local Security Scan",
        "=" * 78,
        f"Alvo               : {safe_target}",
        f"Arquivos analisados: {result.files_scanned}",
        f"Total de achados   : {result.assessment.total_findings}",
        f"Risk Score         : {result.assessment.risk_score:.2f} / 10.00",
        f"Veredito           : {result.assessment.verdict.value}",
        "-" * 78,
    ]
    if not result.findings:
        lines.append("Nenhum achado de segurança detectado.")
    else:
        for finding in result.findings:
            location = sanitize_terminal_text(finding.file_path) if finding.file_path else "-"
            if finding.line_number is not None:
                location = f"{location}:{finding.line_number}"
            lines.append(
                f"[{finding.severity.value.upper()}] (CVSS {finding.cvss_score:.1f}) "
                f"[{finding.category.value}] {finding.title}"
            )
            lines.append(f"  Local     : {location}")
            lines.append(f"  Descrição : {finding.description}")
            lines.append(f"  Remediação: {finding.remediation}")
            lines.append("")
    lines.append("=" * 78)
    return "\n".join(lines)


def format_scan_json(result: LocalScanResult) -> str:
    """Formata o resultado da varredura offline como JSON estruturado."""
    payload = {
        "target": result.target,
        "files_scanned": result.files_scanned,
        "risk_score": result.assessment.risk_score,
        "verdict": result.assessment.verdict.value,
        "total_findings": result.assessment.total_findings,
        "severity_breakdown": result.assessment.severity_breakdown,
        "category_breakdown": result.assessment.category_breakdown,
        "findings": [
            {
                "category": finding.category.value,
                "severity": finding.severity.value,
                "cvss_score": finding.cvss_score,
                "title": finding.title,
                "description": finding.description,
                "remediation": finding.remediation,
                "file_path": finding.file_path,
                "line_number": finding.line_number,
            }
            for finding in result.findings
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)
