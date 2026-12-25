"""Motor de análise unificado (arquivo, ZIP/TAR/TAR.GZ em memória e URL) do portal."""

from __future__ import annotations

import codecs
import json
import logging
import math
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING

from secsentinel.intel.enricher import enrich_findings_with_intel
from secsentinel.intel.store import load_snapshot_safe
from secsentinel.scanners.base import RawFinding
from secsentinel.scanners.local_scanner import (
    _run_osv_sync,
    decode_text_bytes,
    is_eligible_artifact_file,
)
from secsentinel.scanners.network import (
    is_forbidden_hostname,
    is_forbidden_ip,
    parse_http_target,
    parse_ip_literal,
    sanitize_url_for_output,
)
from secsentinel.scanners.sanitize import sanitize_terminal_text
from secsentinel.scanners.sast.engine import SASTEngine
from secsentinel.scanners.secrets.engine import SecretScanner
from secsentinel.scanners.supply_chain.engine import PinnedPackage, SupplyChainScanner
from secsentinel.services.risk_engine import (
    RiskAssessment,
    _sanitize_cvss_score,
    _sanitize_epss_score,
    calculate_risk_assessment,
)
from secsentinel.submissions.archive import (
    MAX_SINGLE_FILE_BYTES,
    MAX_UPLOAD_BYTES,
    ArtifactKind,
    ArtifactValidationError,
    compute_sha256_bytes,
    compute_url_sha256,
    consume_safe_archive_members,
    detect_artifact_kind,
    sanitize_artifact_name,
)

if TYPE_CHECKING:
    from secsentinel.scanners.dast.engine import APIProber

logger = logging.getLogger(__name__)

RULESET_VERSION = "0.3.0-o7"

_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_BINARY_MAGIC_HEADERS: tuple[bytes, ...] = (
    b"\x7fELF",
    b"MZ",
    b"\xfe\xed\xfa\xce",
    b"\xfe\xed\xfa\xcf",
    b"\xce\xfa\xed\xfe",
    b"\xcf\xfa\xed\xfe",
)
_WINDOWS_REPARSE_POINT_ATTR = int(getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))


@dataclass(frozen=True, slots=True)
class ArtifactScanResult:
    """Resultado consolidado da análise de um artefato ou URL submetido."""

    sha256: str
    artifact_name: str
    artifact_kind: ArtifactKind
    size_bytes: int
    files_scanned: int
    files_skipped: int
    ruleset_version: str
    intel_sha256: str | None
    assessment: RiskAssessment
    findings: list[RawFinding]


def _decode_single_text_strict(data: bytes, safe_name: str) -> str:
    if len(data) > MAX_SINGLE_FILE_BYTES:
        raise ArtifactValidationError(
            f"Arquivo único excede o limite de {MAX_SINGLE_FILE_BYTES} bytes."
        )
    if data.startswith(_BINARY_MAGIC_HEADERS):
        raise ArtifactValidationError("Arquivo binário não suportado para análise estática.")
    decoded = decode_text_bytes(data, safe_name)
    if decoded is None:
        raise ArtifactValidationError("Arquivo binário não suportado para análise estática.")
    try:
        if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
            data.decode("utf-16", errors="strict")
        elif data.startswith(codecs.BOM_UTF8):
            data.decode("utf-8-sig", errors="strict")
        else:
            data.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ArtifactValidationError(
            "Arquivo binário não suportado para análise estática."
        ) from exc
    return decoded


def _enrich_and_finalize(
    findings: list[RawFinding],
    *,
    intel_dir: Path | None,
    use_intel: bool,
) -> tuple[list[RawFinding], RiskAssessment, str | None]:
    intel_sha256: str | None = None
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
            intel_sha256 = snapshot.metadata.sha256

    findings.sort(key=lambda f: _sanitize_cvss_score(f.cvss_score), reverse=True)
    assessment = calculate_risk_assessment(findings)
    return findings, assessment, intel_sha256


def scan_artifact_bytes(
    data: bytes,
    filename: str = "artifact",
    *,
    intel_dir: Path | None = None,
    use_intel: bool = True,
    check_osv: bool = False,
    precomputed_sha256: str | None = None,
) -> ArtifactScanResult:
    """
    Analisa bytes em memória (arquivo único textual ou ZIP/TAR/TAR.GZ seguro sem escrita em disco)
    em streaming com Secrets + SAST Python AST + Supply Chain/SCA e CISA KEV/EPSS opcional.
    """
    if not data:
        raise ArtifactValidationError("Arquivo vazio não pode ser analisado.")
    if len(data) > MAX_UPLOAD_BYTES:
        raise ArtifactValidationError(
            f"Artefato excede o limite máximo de {MAX_UPLOAD_BYTES} bytes."
        )

    if precomputed_sha256 is not None and _SHA256_HEX_RE.fullmatch(precomputed_sha256):
        sha256 = precomputed_sha256.lower()
    else:
        sha256 = compute_sha256_bytes(data)

    safe_name = sanitize_artifact_name(filename)
    kind = detect_artifact_kind(data, safe_name)

    secret_scanner = SecretScanner()
    sast_engine = SASTEngine()
    supply_chain_scanner = SupplyChainScanner()
    pinned_packages: list[PinnedPackage] | None = [] if check_osv else None
    findings: list[RawFinding] = []

    def _scan_one(rel_posix: str, content: str) -> None:
        findings.extend(secret_scanner.scan_text(content, file_path=rel_posix))
        if PurePosixPath(rel_posix).suffix.lower() == ".py":
            findings.extend(sast_engine.scan_code(content, file_path=rel_posix))
        findings.extend(supply_chain_scanner.scan_file(content, file_path=rel_posix))
        if pinned_packages is not None:
            pinned_packages.extend(
                supply_chain_scanner.extract_pinned_packages(content, file_path=rel_posix)
            )

    if kind == ArtifactKind.FILE:
        text = _decode_single_text_strict(data, safe_name)
        _scan_one(safe_name, text)
        files_scanned = 1
        files_skipped = 0
    else:
        files_scanned, files_skipped = consume_safe_archive_members(
            data,
            kind,
            is_eligible_fn=is_eligible_artifact_file,
            decode_text_fn=decode_text_bytes,
            on_member=_scan_one,
        )

    if check_osv and pinned_packages:
        findings.extend(_run_osv_sync(pinned_packages))

    findings, assessment, intel_sha256 = _enrich_and_finalize(
        findings,
        intel_dir=intel_dir,
        use_intel=use_intel,
    )
    return ArtifactScanResult(
        sha256=sha256,
        artifact_name=safe_name,
        artifact_kind=kind,
        size_bytes=len(data),
        files_scanned=files_scanned,
        files_skipped=files_skipped,
        ruleset_version=RULESET_VERSION,
        intel_sha256=intel_sha256,
        assessment=assessment,
        findings=findings,
    )


def scan_local_path_as_artifact(
    path: Path,
    *,
    intel_dir: Path | None = None,
    use_intel: bool = True,
    check_osv: bool = False,
) -> ArtifactScanResult:
    """Lê um arquivo local regular (anti-symlink/O_NOFOLLOW/limite 10 MiB) e o analisa."""
    if "\x00" in str(path):
        raise ArtifactValidationError("Caminho do artefato contém byte nulo inválido.")

    if hasattr(os, "O_NOFOLLOW"):
        flags = (
            os.O_RDONLY
            | os.O_NOFOLLOW
            | int(getattr(os, "O_NONBLOCK", 0))
            | int(getattr(os, "O_BINARY", 0))
            | int(getattr(os, "O_CLOEXEC", 0))
        )
        fd = -1
        try:
            fd = os.open(path, flags)
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ArtifactValidationError("Apenas arquivos regulares podem ser submetidos.")
            if st.st_size <= 0:
                raise ArtifactValidationError("Arquivo vazio não pode ser analisado.")
            if st.st_size > MAX_UPLOAD_BYTES:
                raise ArtifactValidationError(
                    f"Artefato excede o limite máximo de {MAX_UPLOAD_BYTES} bytes."
                )
            with os.fdopen(fd, "rb") as fh:
                fd = -1
                raw = fh.read(MAX_UPLOAD_BYTES + 1)
        except ArtifactValidationError:
            raise
        except OSError as exc:
            raise ArtifactValidationError(
                "Não foi possível abrir o artefato (inexistente, symlink ou sem permissão)."
            ) from exc
        finally:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
    else:
        try:
            st = os.lstat(path)
        except OSError as exc:
            raise ArtifactValidationError(
                "Não foi possível acessar o artefato local."
            ) from exc
        file_attrs = int(getattr(st, "st_file_attributes", 0))
        if stat.S_ISLNK(st.st_mode) or bool(file_attrs & _WINDOWS_REPARSE_POINT_ATTR):
            raise ArtifactValidationError("Symlinks ou reparse points não são permitidos.")
        if not stat.S_ISREG(st.st_mode):
            raise ArtifactValidationError("Apenas arquivos regulares podem ser submetidos.")
        if st.st_size <= 0:
            raise ArtifactValidationError("Arquivo vazio não pode ser analisado.")
        if st.st_size > MAX_UPLOAD_BYTES:
            raise ArtifactValidationError(
                f"Artefato excede o limite máximo de {MAX_UPLOAD_BYTES} bytes."
            )
        try:
            with path.open("rb") as fh:
                raw = fh.read(MAX_UPLOAD_BYTES + 1)
        except OSError as exc:
            raise ArtifactValidationError("Não foi possível ler o artefato local.") from exc

    if len(raw) > MAX_UPLOAD_BYTES:
        raise ArtifactValidationError(
            f"Artefato excede o limite máximo de {MAX_UPLOAD_BYTES} bytes."
        )

    return scan_artifact_bytes(
        raw,
        path.as_posix(),
        intel_dir=intel_dir,
        use_intel=use_intel,
        check_osv=check_osv,
    )


async def scan_url_submission(
    url: str,
    *,
    timeout_seconds: float = 5.0,
    probe_discovery: bool = True,
    intel_dir: Path | None = None,
    use_intel: bool = True,
    dast_prober: APIProber | None = None,
) -> ArtifactScanResult:
    """Executa auditoria Mini-DAST com validação Anti-SSRF e enriquecimento CISA KEV/EPSS."""
    timeout = float(timeout_seconds)
    if not math.isfinite(timeout) or not (0.5 <= timeout <= 30.0):
        raise ValueError("Timeout deve estar entre 0.5 e 30.0 segundos.")

    cleaned_url = url.strip()
    _scheme, hostname, _port = parse_http_target(cleaned_url)
    if is_forbidden_hostname(hostname):
        raise ValueError("SSRF BLOCKED: Hostnames locais ou internos não são permitidos.")
    literal_ip = parse_ip_literal(hostname)
    if literal_ip is not None and is_forbidden_ip(literal_ip):
        raise ValueError("SSRF BLOCKED: O destino resolve para um endereço não permitido.")

    if dast_prober is not None:
        prober = dast_prober
    else:
        from secsentinel.scanners.dast.engine import APIProber

        prober = APIProber(timeout_seconds=timeout, probe_discovery=probe_discovery)

    findings = list(await prober.probe_endpoint(cleaned_url))
    findings, assessment, intel_sha256 = _enrich_and_finalize(
        findings,
        intel_dir=intel_dir,
        use_intel=use_intel,
    )
    return ArtifactScanResult(
        sha256=compute_url_sha256(cleaned_url),
        artifact_name=sanitize_url_for_output(cleaned_url),
        artifact_kind=ArtifactKind.URL,
        size_bytes=0,
        files_scanned=1,
        files_skipped=0,
        ruleset_version=RULESET_VERSION,
        intel_sha256=intel_sha256,
        assessment=assessment,
        findings=findings,
    )


def format_submission_text(result: ArtifactScanResult, *, cache_hit: bool = False) -> str:
    """Formata o relatório de submissão para leitura humana segura no terminal."""
    safe_name = sanitize_terminal_text(result.artifact_name, single_line=True)
    safe_risk_score = _sanitize_cvss_score(result.assessment.risk_score)
    safe_max_epss = _sanitize_epss_score(result.assessment.max_epss_score)
    safe_ruleset = sanitize_terminal_text(result.ruleset_version, max_len=64, single_line=True)
    lines = [
        "=" * 78,
        "SecSentinel Artifact Submission Report",
        "=" * 78,
        f"Artefato           : {safe_name}",
        f"Tipo               : {result.artifact_kind.value}",
        f"SHA-256            : {result.sha256}",
        f"Ruleset            : {safe_ruleset}",
        f"Cache Hit          : {'SIM' if cache_hit else 'NAO'}",
        f"Tamanho (bytes)    : {result.size_bytes}",
        f"Arquivos analisados: {result.files_scanned}",
        f"Arquivos ignorados : {result.files_skipped}",
    ]
    if result.files_scanned == 0 and result.files_skipped > 0:
        lines.append("Aviso              : nenhum arquivo elegível analisado (todos ignorados).")
    lines.extend(
        [
            f"Total de achados   : {result.assessment.total_findings}",
            f"Risk Score         : {safe_risk_score:.2f} / 10.00",
            f"Veredito           : {result.assessment.verdict.value}",
            f"Prioridade         : {result.assessment.priority_tier.value}",
        ]
    )
    if result.intel_sha256:
        lines.append(
            f"Intel SHA-256      : {sanitize_terminal_text(result.intel_sha256, single_line=True)}"
        )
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


def format_submission_json(result: ArtifactScanResult, *, cache_hit: bool = False) -> str:
    """Formata o relatório de submissão em JSON estrito (`allow_nan=False`)."""
    payload = {
        "sha256": result.sha256,
        "artifact_name": sanitize_terminal_text(result.artifact_name, single_line=True),
        "artifact_kind": result.artifact_kind.value,
        "size_bytes": result.size_bytes,
        "files_scanned": result.files_scanned,
        "files_skipped": result.files_skipped,
        "ruleset_version": result.ruleset_version,
        "intel_sha256": result.intel_sha256,
        "cache_hit": cache_hit,
        "risk_score": _sanitize_cvss_score(result.assessment.risk_score),
        "verdict": result.assessment.verdict.value,
        "priority_tier": result.assessment.priority_tier.value,
        "kev_findings_count": result.assessment.kev_findings_count,
        "max_epss_score": _sanitize_epss_score(result.assessment.max_epss_score),
        "total_findings": result.assessment.total_findings,
        "severity_breakdown": result.assessment.severity_breakdown,
        "category_breakdown": result.assessment.category_breakdown,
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
                "cve_ids": [
                    sanitize_terminal_text(cve, single_line=True) for cve in finding.cve_ids
                ],
                "title": sanitize_terminal_text(finding.title, single_line=True),
                "description": sanitize_terminal_text(finding.description, single_line=False),
                "remediation": sanitize_terminal_text(finding.remediation, single_line=False),
                "file_path": (
                    sanitize_terminal_text(finding.file_path, single_line=True)
                    if finding.file_path is not None
                    else None
                ),
                "line_number": finding.line_number,
                "cwe_id": (
                    sanitize_terminal_text(finding.cwe_id, single_line=True)
                    if finding.cwe_id is not None
                    else None
                ),
                "owasp_category": (
                    sanitize_terminal_text(finding.owasp_category, single_line=True)
                    if finding.owasp_category is not None
                    else None
                ),
            }
            for finding in result.findings
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False, allow_nan=False)
