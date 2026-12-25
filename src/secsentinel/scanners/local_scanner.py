import asyncio
import codecs
import concurrent.futures
import json
import logging
import os
import re
import stat
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from secsentinel.intel.enricher import enrich_findings_with_intel
from secsentinel.intel.store import load_snapshot_safe
from secsentinel.scanners.base import RawFinding
from secsentinel.scanners.baseline import (
    DEFAULT_BASELINE_FILENAME,
    apply_baseline_with_stats,
    count_long_lived_entries,
    load_baseline,
    validate_days_bound,
)
from secsentinel.scanners.network import sanitize_url_for_output
from secsentinel.scanners.sanitize import sanitize_terminal_text
from secsentinel.scanners.sast.engine import SASTEngine
from secsentinel.scanners.secrets.engine import SecretScanner
from secsentinel.scanners.supply_chain.engine import (
    PinnedPackage,
    SupplyChainScanner,
    is_requirements_path,
)
from secsentinel.services.risk_engine import (
    RiskAssessment,
    _sanitize_cvss_score,
    _sanitize_epss_score,
    calculate_risk_assessment,
)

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

_WINDOWS_REPARSE_POINT_ATTR = int(getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))
_POSIX_DIR_FD_SUPPORTED = (
    os.open in os.supports_dir_fd
    and hasattr(os, "O_NOFOLLOW")
    and hasattr(os, "O_DIRECTORY")
)


@dataclass(frozen=True, slots=True)
class LocalScanResult:
    """Resultado consolidado de varredura offline (Secrets + SAST + Supply Chain/SCA)."""

    target: str
    files_scanned: int
    assessment: RiskAssessment
    findings: list[RawFinding]
    suppressed_count: int = 0
    long_lived_baseline_count: int = 0


def is_eligible_artifact_file(file_name: str, suffix: str, rel_posix: str = "") -> bool:
    """Indica se um arquivo é elegível para análise estática offline (reusado por submissions)."""
    return _is_eligible_file(file_name, suffix, rel_posix)


def _is_eligible_file(file_name: str, suffix: str, rel_posix: str = "") -> bool:
    name_lower = file_name.lower()
    if (
        name_lower in SPECIAL_FILENAMES
        or name_lower.startswith((".env.", "dockerfile.", "containerfile."))
        or is_requirements_path(rel_posix or file_name)
    ):
        return True
    return suffix.lower() in TEXT_EXTENSIONS


def _normalize_exclude_pattern(raw_pattern: str) -> tuple[str, bool]:
    """Normaliza separadores POSIX, `./`, `//` e `/./`, preservando `**/` e barra final."""
    normalized = raw_pattern.replace("\\", "/")
    dir_only = normalized.endswith("/")
    segments: list[str] = []
    for part in normalized.split("/"):
        if not part or part == ".":
            continue
        segments.append(part)
    return "/".join(segments), dir_only


def _translate_glob_segment(segment: str) -> str:
    parts: list[str] = []
    for ch in segment:
        if ch == "*":
            parts.append("[^/]*")
        elif ch == "?":
            parts.append("[^/]")
        else:
            parts.append(re.escape(ch))
    return "".join(parts)


def _compile_segment_glob(pattern: str, *, match_descendants: bool = False) -> re.Pattern[str]:
    segments = pattern.split("/")
    regex_parts: list[str] = []
    for idx, seg in enumerate(segments):
        is_last = idx == len(segments) - 1
        if seg == "**":
            if is_last:
                if regex_parts:
                    regex_parts.append("(?:/.*)?")
                else:
                    regex_parts.append(".*")
            else:
                regex_parts.append("(?:[^/]+/)*")
        else:
            if idx > 0 and segments[idx - 1] != "**":
                regex_parts.append("/")
            regex_parts.append(_translate_glob_segment(seg))
    if match_descendants and segments[-1] != "**":
        regex_parts.append("(?:/.*)?")
    return re.compile("^" + "".join(regex_parts) + "$")


def _is_excluded(rel_posix: str, file_name: str, patterns: Sequence[str]) -> bool:
    """
    Aplica exclusão determinística (case-sensitive, POSIX) com glob consciente de segmentos:
    - Padrão com barra final (`dir/`): exclui o diretório e todos os seus descendentes.
    - Padrão com `/`: compara exclusivamente contra o caminho relativo completo.
    - Padrão sem `/`: compara diretório de topo, igualdade exata ou nome do arquivo.
    """
    normalized_rel, _ = _normalize_exclude_pattern(rel_posix)
    for raw_pattern in patterns:
        pattern, dir_only = _normalize_exclude_pattern(raw_pattern)
        if not pattern:
            continue
        if dir_only:
            if _compile_segment_glob(pattern, match_descendants=True).fullmatch(normalized_rel):
                return True
            continue
        if "/" in pattern:
            if _compile_segment_glob(pattern).fullmatch(normalized_rel):
                return True
            continue
        if (
            normalized_rel == pattern
            or normalized_rel.startswith(f"{pattern}/")
            or _compile_segment_glob(pattern).fullmatch(file_name)
        ):
            return True
    return False


def _is_dir_unconditionally_excluded(rel_dir: str, patterns: Sequence[str]) -> bool:
    """
    Retorna True somente quando TODOS os arquivos dentro de `rel_dir` estão excluídos.
    Evita que padrões como `tests/*.py` podam prematuramente subdiretórios como `tests/sub/`.
    """
    normalized_dir, _ = _normalize_exclude_pattern(rel_dir)
    if not normalized_dir:
        return False
    for raw_pattern in patterns:
        pattern, dir_only = _normalize_exclude_pattern(raw_pattern)
        if not pattern:
            continue
        if dir_only:
            if _compile_segment_glob(pattern, match_descendants=True).fullmatch(normalized_dir):
                return True
        elif "/" not in pattern:
            if "*" not in pattern and "?" not in pattern:
                if normalized_dir == pattern or normalized_dir.startswith(f"{pattern}/"):
                    return True
        elif pattern.endswith("/**"):
            base_pattern = pattern[:-3]
            if base_pattern and _compile_segment_glob(
                base_pattern, match_descendants=True
            ).fullmatch(normalized_dir):
                return True
    return False


def _is_reparse_point_or_symlink(path: Path) -> bool:
    try:
        info = os.lstat(path)
    except OSError:
        return True
    if stat.S_ISLNK(info.st_mode):
        return True
    file_attrs = int(getattr(info, "st_file_attributes", 0))
    return bool(file_attrs & _WINDOWS_REPARSE_POINT_ATTR)


def _resolve_contained_file(file_path: Path, root_real: str) -> Path | None:
    """Resolve o arquivo e garante contenção dentro do diretório alvo (anti-traversal)."""
    try:
        target_real = os.path.realpath(file_path, strict=True)
        if os.path.commonpath([root_real, target_real]) != root_real:
            return None
    except (OSError, ValueError):
        return None
    return Path(target_real)


def decode_text_bytes(raw_bytes: bytes, rel_posix: str) -> str | None:
    """Decodifica bytes limitados (UTF-8/UTF-16 com BOM) rejeitando binários com NUL."""
    return _decode_bounded_bytes(raw_bytes, rel_posix)


def _decode_bounded_bytes(raw_bytes: bytes, rel_posix: str) -> str | None:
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
    if b"\x00" in raw_bytes:
        return None
    return raw_bytes.decode("utf-8", errors="replace")


def _read_eligible_text(
    file_name_or_path: str | Path,
    rel_posix: str,
    *,
    dir_fd: int | None = None,
) -> str | None:
    """
    Abre arquivo regular com O_NOFOLLOW/O_NONBLOCK (e dir_fd em POSIX),
    impõe limite de 512 KB, detecta BOM e checa byte nulo em todo o buffer limitado.
    """
    flags = (
        os.O_RDONLY
        | int(getattr(os, "O_NOFOLLOW", 0))
        | int(getattr(os, "O_NONBLOCK", 0))
        | int(getattr(os, "O_BINARY", 0))
        | int(getattr(os, "O_CLOEXEC", 0))
    )
    fd = -1
    try:
        if dir_fd is not None and _POSIX_DIR_FD_SUPPORTED:
            fd = os.open(file_name_or_path, flags, dir_fd=dir_fd)
        else:
            fd = os.open(file_name_or_path, flags)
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

    return _decode_bounded_bytes(raw_bytes, rel_posix)


def _scan_file_content(
    content: str,
    rel_posix: str,
    file_name: str,
    secret_scanner: SecretScanner,
    sast_engine: SASTEngine,
    supply_chain_scanner: SupplyChainScanner,
    findings: list[RawFinding],
    pinned_packages: list[PinnedPackage] | None = None,
) -> None:
    findings.extend(secret_scanner.scan_text(content, file_path=rel_posix))
    if Path(file_name).suffix.lower() == ".py":
        findings.extend(sast_engine.scan_code(content, file_path=rel_posix))
    findings.extend(supply_chain_scanner.scan_file(content, file_path=rel_posix))
    if pinned_packages is not None:
        pinned_packages.extend(
            supply_chain_scanner.extract_pinned_packages(content, file_path=rel_posix)
        )


def _scan_dir_posix_fd(
    target_dir: Path,
    exclude_patterns: Sequence[str],
    secret_scanner: SecretScanner,
    sast_engine: SASTEngine,
    supply_chain_scanner: SupplyChainScanner,
    pinned_packages: list[PinnedPackage] | None = None,
) -> tuple[int, list[RawFinding]]:
    cloexec = int(getattr(os, "O_CLOEXEC", 0))
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | cloexec
    root_fd = os.open(target_dir, os.O_RDONLY | os.O_DIRECTORY | cloexec)
    findings: list[RawFinding] = []
    files_scanned = 0

    def _walk_fd(current_fd: int, rel_prefix: str) -> None:
        nonlocal files_scanned
        subdirs: list[str] = []
        files: list[str] = []
        try:
            with os.scandir(current_fd) as entries:
                for entry in entries:
                    if entry.is_symlink():
                        continue
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            subdirs.append(entry.name)
                        elif entry.is_file(follow_symlinks=False):
                            files.append(entry.name)
                    except OSError:
                        continue
        except OSError:
            return

        for dir_name in sorted(subdirs):
            if dir_name in DEFAULT_IGNORED_DIRS:
                continue
            rel_dir = f"{rel_prefix}/{dir_name}" if rel_prefix else dir_name
            if exclude_patterns and _is_dir_unconditionally_excluded(rel_dir, exclude_patterns):
                continue
            try:
                child_fd = os.open(dir_name, dir_flags, dir_fd=current_fd)
            except OSError:
                continue
            try:
                _walk_fd(child_fd, rel_dir)
            finally:
                os.close(child_fd)

        for file_name in sorted(files):
            rel_posix = f"{rel_prefix}/{file_name}" if rel_prefix else file_name
            if not _is_eligible_file(file_name, Path(file_name).suffix, rel_posix):
                continue
            if exclude_patterns and _is_excluded(rel_posix, file_name, exclude_patterns):
                continue
            content = _read_eligible_text(file_name, rel_posix, dir_fd=current_fd)
            if content is None:
                continue
            files_scanned += 1
            _scan_file_content(
                content,
                rel_posix,
                file_name,
                secret_scanner,
                sast_engine,
                supply_chain_scanner,
                findings,
                pinned_packages=pinned_packages,
            )

    try:
        _walk_fd(root_fd, "")
    finally:
        os.close(root_fd)
    return files_scanned, findings


def _scan_dir_fallback(
    target_dir: Path,
    exclude_patterns: Sequence[str],
    secret_scanner: SecretScanner,
    sast_engine: SASTEngine,
    supply_chain_scanner: SupplyChainScanner,
    pinned_packages: list[PinnedPackage] | None = None,
) -> tuple[int, list[RawFinding]]:
    root_real = os.path.realpath(target_dir)
    findings: list[RawFinding] = []
    files_scanned = 0

    for current_root, dirnames, filenames in os.walk(
        target_dir,
        topdown=True,
        followlinks=False,
    ):
        current_path = Path(current_root)
        next_dirs: list[str] = []
        for name in sorted(dirnames):
            if name in DEFAULT_IGNORED_DIRS:
                continue
            child_path = current_path / name
            if _is_reparse_point_or_symlink(child_path):
                continue
            rel_dir = child_path.relative_to(target_dir).as_posix()
            if exclude_patterns and _is_dir_unconditionally_excluded(rel_dir, exclude_patterns):
                continue
            next_dirs.append(name)
        dirnames[:] = next_dirs

        for file_name in sorted(filenames):
            file_path = current_path / file_name
            rel_posix = file_path.relative_to(target_dir).as_posix()
            if _is_reparse_point_or_symlink(file_path) or not _is_eligible_file(
                file_name, file_path.suffix, rel_posix
            ):
                continue
            if exclude_patterns and _is_excluded(rel_posix, file_name, exclude_patterns):
                continue
            resolved_file = _resolve_contained_file(file_path, root_real)
            if resolved_file is None:
                continue
            content = _read_eligible_text(resolved_file, rel_posix)
            if content is None:
                continue
            files_scanned += 1
            _scan_file_content(
                content,
                rel_posix,
                file_name,
                secret_scanner,
                sast_engine,
                supply_chain_scanner,
                findings,
                pinned_packages=pinned_packages,
            )

    return files_scanned, findings


def _run_osv_sync(packages: Sequence[PinnedPackage]) -> list[RawFinding]:
    """Executa consulta OSV assíncrona mesmo quando já existe event loop ativo (RT-14d)."""
    from secsentinel.scanners.supply_chain.osv_client import query_osv_vulnerabilities

    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(query_osv_vulnerabilities(packages))
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, query_osv_vulnerabilities(packages)).result()


def scan_directory(
    target_dir: Path,
    exclude_patterns: Sequence[str] = (),
    ignore_file: Path | None = None,
    check_osv: bool = False,
    max_baseline_days: int | None = None,
    intel_dir: Path | None = None,
    use_intel: bool = True,
) -> LocalScanResult:
    """
    Executa varredura offline (Secrets + SAST Python AST + Supply Chain/SCA) em um
    diretório local, sem seguir symlinks/reparse points e sem depender de banco, Redis ou
    settings HTTP. O enriquecimento online via OSV é estritamente opt-in (`check_osv=True`).
    """
    if not target_dir.exists() or not target_dir.is_dir():
        raise ValueError(f"Diretório inválido ou inexistente: {target_dir}")
    if max_baseline_days is not None:
        validate_days_bound(max_baseline_days, "--max-baseline-days")

    secret_scanner = SecretScanner()
    sast_engine = SASTEngine()
    supply_chain_scanner = SupplyChainScanner()
    pinned_packages: list[PinnedPackage] | None = [] if check_osv else None

    if _POSIX_DIR_FD_SUPPORTED:
        files_scanned, findings = _scan_dir_posix_fd(
            target_dir,
            exclude_patterns,
            secret_scanner,
            sast_engine,
            supply_chain_scanner,
            pinned_packages=pinned_packages,
        )
    else:
        files_scanned, findings = _scan_dir_fallback(
            target_dir,
            exclude_patterns,
            secret_scanner,
            sast_engine,
            supply_chain_scanner,
            pinned_packages=pinned_packages,
        )

    if check_osv and pinned_packages:
        findings.extend(_run_osv_sync(pinned_packages))

    suppressed_count = 0
    long_lived_baseline_count = 0
    if ignore_file is not None:
        baseline_entries = load_baseline(ignore_file, max_ttl_days=max_baseline_days)
        long_lived_baseline_count = count_long_lived_entries(baseline_entries)
        findings, suppressed_count = apply_baseline_with_stats(findings, baseline_entries)
    else:
        default_baseline = target_dir / DEFAULT_BASELINE_FILENAME
        if os.path.lexists(default_baseline):
            baseline_entries = load_baseline(
                default_baseline,
                contained_in=target_dir,
                max_ttl_days=max_baseline_days,
            )
            long_lived_baseline_count = count_long_lived_entries(baseline_entries)
            findings, suppressed_count = apply_baseline_with_stats(findings, baseline_entries)

    if exclude_patterns and files_scanned == 0:
        logger.warning("Nenhum arquivo restante após aplicar padrões --exclude.")

    if use_intel:
        snapshot = load_snapshot_safe(intel_dir)
        if snapshot is not None:
            if snapshot.is_stale():
                logger.warning(
                    "Snapshot de threat intelligence está desatualizado (updated_at=%s).",
                    sanitize_terminal_text(
                        snapshot.metadata.updated_at, max_len=64, single_line=True
                    ),
                )
            findings = enrich_findings_with_intel(findings, snapshot)

    findings.sort(key=lambda f: _sanitize_cvss_score(f.cvss_score), reverse=True)
    assessment = calculate_risk_assessment(findings)
    return LocalScanResult(
        target=str(target_dir),
        files_scanned=files_scanned,
        assessment=assessment,
        findings=findings,
        suppressed_count=suppressed_count,
        long_lived_baseline_count=long_lived_baseline_count,
    )


def _format_target_for_output(target: str) -> str:
    lowered = target.strip().lower()
    if lowered.startswith(("http://", "https://")):
        return sanitize_url_for_output(target)
    return target


def format_scan_text(result: LocalScanResult) -> str:
    """Formata o resultado da varredura offline para leitura humana no terminal."""
    safe_target = sanitize_terminal_text(_format_target_for_output(result.target), single_line=True)
    safe_risk_score = _sanitize_cvss_score(result.assessment.risk_score)
    safe_max_epss = _sanitize_epss_score(result.assessment.max_epss_score)
    lines = [
        "=" * 78,
        "SecSentinel Local Security Scan",
        "=" * 78,
        f"Alvo               : {safe_target}",
        f"Arquivos analisados: {result.files_scanned}",
        f"Total de achados   : {result.assessment.total_findings}",
        f"Risk Score         : {safe_risk_score:.2f} / 10.00",
        f"Veredito           : {result.assessment.verdict.value}",
        f"Prioridade         : {result.assessment.priority_tier.value}",
    ]
    if result.assessment.kev_findings_count > 0:
        lines.append(f"CISA KEV detectados: {result.assessment.kev_findings_count}")
    if safe_max_epss is not None:
        lines.append(f"EPSS máximo        : {safe_max_epss:.2f}")
    lines.append("-" * 78)
    if not result.findings:
        lines.append("Nenhum achado de segurança detectado.")
    else:
        for finding in result.findings:
            location = (
                sanitize_terminal_text(finding.file_path, single_line=True)
                if finding.file_path
                else "-"
            )
            if finding.line_number is not None:
                location = f"{location}:{finding.line_number}"
            safe_title = sanitize_terminal_text(finding.title, single_line=True)
            safe_description = sanitize_terminal_text(finding.description)
            safe_remediation = sanitize_terminal_text(finding.remediation)
            safe_cvss = _sanitize_cvss_score(finding.cvss_score)
            safe_epss = _sanitize_epss_score(finding.epss_score)
            threat_badges: list[str] = []
            if finding.in_cisa_kev is True:
                threat_badges.append("[CISA KEV]")
            if safe_epss is not None:
                threat_badges.append(f"[EPSS: {safe_epss:.2f}]")
            badge_suffix = f" {' '.join(threat_badges)}" if threat_badges else ""
            lines.append(
                f"[{finding.severity.value.upper()}] (CVSS {safe_cvss:.1f}) "
                f"[{finding.category.value}]{badge_suffix} {safe_title}"
            )
            lines.append(f"  Local     : {location}")
            taxonomy_parts: list[str] = []
            if finding.cwe_id:
                taxonomy_parts.append(sanitize_terminal_text(finding.cwe_id, single_line=True))
            if finding.owasp_category:
                safe_owasp = sanitize_terminal_text(finding.owasp_category, single_line=True)
                taxonomy_parts.append(f"OWASP {safe_owasp}")
            if taxonomy_parts:
                lines.append(f"  Taxonomia : {' | '.join(taxonomy_parts)}")
            lines.append(f"  Descrição : {safe_description}")
            lines.append(f"  Remediação: {safe_remediation}")
            lines.append("")
    lines.append("=" * 78)
    return "\n".join(lines)


def format_scan_json(result: LocalScanResult) -> str:
    """Formata o resultado da varredura offline como JSON estruturado."""
    payload = {
        "target": _format_target_for_output(result.target),
        "files_scanned": result.files_scanned,
        "risk_score": _sanitize_cvss_score(result.assessment.risk_score),
        "verdict": result.assessment.verdict.value,
        "total_findings": result.assessment.total_findings,
        "kev_findings_count": result.assessment.kev_findings_count,
        "max_epss_score": _sanitize_epss_score(result.assessment.max_epss_score),
        "priority_tier": result.assessment.priority_tier.value,
        "severity_breakdown": result.assessment.severity_breakdown,
        "category_breakdown": result.assessment.category_breakdown,
        "suppressed_count": result.suppressed_count,
        "long_lived_baseline_count": result.long_lived_baseline_count,
        "findings": [
            {
                "category": finding.category.value,
                "severity": finding.severity.value,
                "cvss_score": _sanitize_cvss_score(finding.cvss_score),
                "cvss_vector": (
                    sanitize_terminal_text(finding.cvss_vector, max_len=512, single_line=True)
                    if isinstance(finding.cvss_vector, str)
                    else None
                ),
                "in_cisa_kev": finding.in_cisa_kev is True,
                "epss_score": _sanitize_epss_score(finding.epss_score),
                "cve_ids": list(finding.cve_ids),
                "title": finding.title,
                "description": finding.description,
                "remediation": finding.remediation,
                "file_path": finding.file_path,
                "line_number": finding.line_number,
                "cwe_id": finding.cwe_id,
                "owasp_category": finding.owasp_category,
            }
            for finding in result.findings
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False, allow_nan=False)
