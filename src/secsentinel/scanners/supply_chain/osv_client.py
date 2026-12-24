import asyncio
import logging
import math
import re
from collections.abc import Sequence

import httpx

from secsentinel.models.finding import ScannerCategory, SeverityLevel
from secsentinel.scanners.base import RawFinding
from secsentinel.scanners.sanitize import (
    redact_and_sanitize,
    safe_json_loads,
    sanitize_terminal_text,
)
from secsentinel.scanners.supply_chain.engine import PinnedPackage
from secsentinel.services.cvss import (
    calculate_cvss_v3_base_score,
    parse_cvss_vector_score,
)

logger = logging.getLogger(__name__)

OSV_QUERYBATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL_TEMPLATE = "https://api.osv.dev/v1/vulns/{vuln_id}"
OSV_BATCH_SIZE = 100
OSV_MAX_PACKAGES = 500
OSV_MAX_RESPONSE_BYTES = 512 * 1024
OSV_MAX_ENRICH_DEFAULT = 100
OSV_ENRICH_CONCURRENCY = 5
USER_AGENT = "SecSentinel-SupplyChain/0.1"
DEFAULT_OSV_SEVERITY = SeverityLevel.HIGH
DEFAULT_OSV_CVSS_SCORE = 7.5

_VULN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
_MAX_OSV_ALIASES = 20
_MAX_OSV_ALIAS_SCAN = 1000
_NAMED_SEVERITY_SCORES: dict[str, tuple[SeverityLevel, float]] = {
    "CRITICAL": (SeverityLevel.CRITICAL, 9.5),
    "HIGH": (SeverityLevel.HIGH, 7.5),
    "MODERATE": (SeverityLevel.MEDIUM, 5.5),
    "MEDIUM": (SeverityLevel.MEDIUM, 5.5),
    "LOW": (SeverityLevel.LOW, 2.5),
}

__all__ = [
    "OSVQueryError",
    "PinnedPackage",
    "calculate_cvss_v3_base_score",
    "query_osv_vulnerabilities",
]


class OSVQueryError(Exception):
    """Levantada quando a consulta online ao OSV falha ou viola limites de segurança."""


def _parse_header_tokens(headers: httpx.Headers, header_name: str) -> list[str]:
    return [
        part.strip().lower()
        for raw_val in headers.get_list(header_name)
        for part in raw_val.split(",")
        if part.strip()
    ]


def _score_to_severity(score: float) -> SeverityLevel:
    if score >= 9.0:
        return SeverityLevel.CRITICAL
    if score >= 7.0:
        return SeverityLevel.HIGH
    if score >= 4.0:
        return SeverityLevel.MEDIUM
    if score > 0.0:
        return SeverityLevel.LOW
    return SeverityLevel.INFO


def _coerce_cvss_score_and_vector(raw_value: object) -> tuple[float, str | None] | None:
    if isinstance(raw_value, bool):
        return None
    if isinstance(raw_value, (int, float)):
        candidate = float(raw_value)
        vector_str: str | None = None
    elif isinstance(raw_value, str):
        if len(raw_value) > 512:
            return None
        stripped = raw_value.strip(" ")
        if not stripped:
            return None
        vector_score = parse_cvss_vector_score(raw_value)
        if vector_score is not None:
            safe_vec = sanitize_terminal_text(stripped, max_len=512, single_line=True)
            return vector_score, safe_vec
        if len(stripped) > 16:
            return None
        try:
            candidate = float(stripped)
        except ValueError:
            return None
        vector_str = None
    else:
        return None
    if not math.isfinite(candidate):
        return None
    return round(max(0.0, min(10.0, candidate)), 1), vector_str


def _resolve_severity_score_and_vector(
    vuln: dict[str, object],
) -> tuple[SeverityLevel, float, str | None]:
    best_score: float | None = None
    best_vector: str | None = None
    severity_entries = vuln.get("severity")
    if isinstance(severity_entries, list):
        for item in severity_entries:
            if not isinstance(item, dict):
                continue
            raw_type = item.get("type")
            if raw_type is not None:
                if not isinstance(raw_type, str):
                    continue
                norm_type = raw_type.strip().upper()
                if norm_type and not norm_type.startswith("CVSS"):
                    continue
            parsed = _coerce_cvss_score_and_vector(item.get("score"))
            if parsed is None:
                continue
            score_val, vec_val = parsed
            if best_score is None or score_val > best_score:
                best_score = score_val
                best_vector = vec_val

    if best_score is not None:
        return _score_to_severity(best_score), best_score, best_vector

    for container_key in ("database_specific", "ecosystem_specific"):
        container = vuln.get(container_key)
        if not isinstance(container, dict):
            continue
        raw_num = _coerce_cvss_score_and_vector(container.get("cvss_score"))
        if raw_num is not None:
            return _score_to_severity(raw_num[0]), raw_num[0], raw_num[1]
        raw_label = container.get("severity")
        if isinstance(raw_label, str):
            mapped = _NAMED_SEVERITY_SCORES.get(raw_label.strip().upper())
            if mapped is not None:
                return mapped[0], mapped[1], None

    return DEFAULT_OSV_SEVERITY, DEFAULT_OSV_CVSS_SCORE, None


async def _read_bounded_json(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    *,
    json_body: dict[str, object] | None = None,
) -> dict[str, object]:
    headers = {"User-Agent": USER_AGENT, "Accept-Encoding": "identity"}
    if json_body is not None:
        headers["Content-Type"] = "application/json"

    chunks: list[bytes] = []
    total = 0
    async with client.stream(method, url, headers=headers, json=json_body) as response:
        if response.status_code != 200:
            raise OSVQueryError(f"Consulta OSV retornou HTTP {response.status_code}.")

        encodings = _parse_header_tokens(response.headers, "content-encoding")
        if any(enc != "identity" for enc in encodings):
            raise OSVQueryError(
                "Resposta OSV com Content-Encoding comprimido rejeitada (anti-bomb)."
            )

        # Quando MockTransport devolve Response pré-bufferizada, `aiter_raw()` levanta
        # StreamConsumed; apenas nesse caso lemos `response.content` já validado acima.
        if response.is_stream_consumed:
            raw_bytes = response.content
            if len(raw_bytes) > OSV_MAX_RESPONSE_BYTES:
                raise OSVQueryError(
                    f"Resposta OSV excedeu o limite de {OSV_MAX_RESPONSE_BYTES} bytes."
                )
        else:
            async for chunk in response.aiter_raw():
                if not chunk:
                    continue
                total += len(chunk)
                if total > OSV_MAX_RESPONSE_BYTES:
                    raise OSVQueryError(
                        f"Resposta OSV excedeu o limite de {OSV_MAX_RESPONSE_BYTES} bytes."
                    )
                chunks.append(chunk)
            raw_bytes = b"".join(chunks)

    parsed = safe_json_loads(raw_bytes.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise OSVQueryError("Resposta OSV inválida (esperado objeto JSON).")
    return parsed


async def _post_querybatch_bounded(
    client: httpx.AsyncClient,
    batch: Sequence[PinnedPackage],
) -> list[dict[str, object]]:
    payload: dict[str, object] = {
        "queries": [
            {
                "version": pkg.version,
                "package": {"name": pkg.name, "ecosystem": pkg.ecosystem},
            }
            for pkg in batch
        ]
    }
    parsed = await _read_bounded_json(client, "POST", OSV_QUERYBATCH_URL, json_body=payload)
    results = parsed.get("results")
    if not isinstance(results, list) or len(results) != len(batch):
        raise OSVQueryError("Resposta OSV inválida ou com tamanho divergente do lote.")

    validated: list[dict[str, object]] = []
    for item in results:
        if not isinstance(item, dict):
            raise OSVQueryError("Entrada malformada na resposta OSV 'results'.")
        vulns = item.get("vulns")
        if vulns is not None and not isinstance(vulns, list):
            raise OSVQueryError("Campo 'vulns' inválido na resposta OSV.")
        validated.append(item)
    return validated


async def _enrich_vuln_details(
    client: httpx.AsyncClient,
    vuln_ids: Sequence[str],
    *,
    max_enrich: int,
) -> dict[str, dict[str, object]]:
    unique_valid = sorted(
        {vid for vid in vuln_ids if _VULN_ID_RE.fullmatch(vid) and ".." not in vid}
    )
    if len(unique_valid) > max_enrich:
        logger.warning(
            "Enriquecimento OSV limitado a %d de %d IDs únicos.",
            max_enrich,
            len(unique_valid),
        )
        unique_valid = unique_valid[:max_enrich]

    sem = asyncio.Semaphore(OSV_ENRICH_CONCURRENCY)
    enriched: dict[str, dict[str, object]] = {}

    async def _fetch_one(vuln_id: str) -> None:
        url = OSV_VULN_URL_TEMPLATE.format(vuln_id=vuln_id)
        async with sem:
            try:
                detail = await _read_bounded_json(client, "GET", url)
            except (OSVQueryError, httpx.HTTPError, httpx.InvalidURL, ValueError, OSError):
                return
            enriched[vuln_id] = detail

    if unique_valid:
        await asyncio.gather(*(_fetch_one(vid) for vid in unique_valid))
    return enriched


def _deduplicate_and_cap(packages: Sequence[PinnedPackage]) -> list[PinnedPackage]:
    """Deduplica `(ecosystem, name, version)` deterministicamente antes do teto de 500 (RT-14c)."""
    ordered = sorted(
        packages,
        key=lambda p: (
            p.ecosystem,
            p.name.lower(),
            p.version,
            p.file_path,
            p.line_number or 0,
        ),
    )
    seen: set[tuple[str, str, str]] = set()
    unique: list[PinnedPackage] = []
    for pkg in ordered:
        key = (pkg.ecosystem, pkg.name.lower(), pkg.version)
        if key in seen:
            continue
        seen.add(key)
        unique.append(pkg)

    if len(unique) > OSV_MAX_PACKAGES:
        logger.warning(
            "Consulta OSV truncada de %d para %d pacotes únicos (limite máximo).",
            len(unique),
            OSV_MAX_PACKAGES,
        )
        unique = unique[:OSV_MAX_PACKAGES]
    return unique


def _extract_osv_cve_ids(
    raw_vuln: dict[str, object],
    detail: dict[str, object] | None = None,
) -> tuple[str, ...]:
    """
    Extrai CVEs válidos unindo `id` e `aliases` de `raw_vuln` e `detail`:
    limita varredura bruta a 1000 itens por lista, filtra `CVE-*` primeiro, ordena e
    só então aplica o teto `_MAX_OSV_ALIASES` (20).
    """
    cves: set[str] = set()
    sources = (raw_vuln, detail) if detail is not None else (raw_vuln,)
    for src in sources:
        raw_id = src.get("id")
        if isinstance(raw_id, str):
            norm_id = raw_id.strip().upper()
            if _CVE_ID_RE.fullmatch(norm_id) is not None:
                cves.add(norm_id)
        aliases = src.get("aliases")
        if isinstance(aliases, list):
            for item in aliases[:_MAX_OSV_ALIAS_SCAN]:
                if not isinstance(item, str):
                    continue
                norm_alias = item.strip().upper()
                if _CVE_ID_RE.fullmatch(norm_alias) is not None:
                    cves.add(norm_alias)
    return tuple(sorted(cves)[:_MAX_OSV_ALIASES])


def _build_osv_findings(
    matched_pairs: Sequence[tuple[PinnedPackage, dict[str, object]]],
    enriched: dict[str, dict[str, object]],
) -> list[RawFinding]:
    findings: list[RawFinding] = []
    for pkg, raw_vuln in matched_pairs:
        raw_id = raw_vuln.get("id")
        vuln_id = (
            raw_id.strip()
            if isinstance(raw_id, str) and raw_id.strip()
            else "OSV-UNKNOWN"
        )
        detail = enriched.get(vuln_id)
        merged: dict[str, object] = {**raw_vuln, **detail} if detail is not None else raw_vuln

        severity, cvss_score, cvss_vector = _resolve_severity_score_and_vector(merged)
        raw_summary = merged.get("summary")
        if not isinstance(raw_summary, str) or not raw_summary.strip():
            raw_details = merged.get("details")
            raw_summary = raw_details if isinstance(raw_details, str) else ""

        safe_id = redact_and_sanitize(vuln_id[:64])
        safe_eco = redact_and_sanitize(pkg.ecosystem[:32])
        safe_name = redact_and_sanitize(pkg.name[:128])
        safe_ver = redact_and_sanitize(pkg.version[:64])
        safe_summary = redact_and_sanitize(raw_summary.strip()[:300])

        description = (
            f"A dependência {safe_eco} '{safe_name}@{safe_ver}' possui a vulnerabilidade "
            f"conhecida '{safe_id}' reportada pela base OSV."
        )
        if safe_summary:
            description = f"{description} Resumo: {safe_summary}"

        findings.append(
            RawFinding(
                category=ScannerCategory.SUPPLY_CHAIN,
                severity=severity,
                cvss_score=cvss_score,
                title=f"[SCA-OSV-001] Vulnerabilidade Conhecida em Dependência ({safe_id})",
                description=description,
                remediation=(
                    f"Atualize '{safe_name}' ({safe_eco}) para uma versão corrigida "
                    f"conforme o advisory '{safe_id}' em osv.dev e regenere o lockfile."
                ),
                file_path=pkg.file_path,
                line_number=pkg.line_number,
                cwe_id="CWE-1395",
                owasp_category="A03:2025",
                cvss_vector=cvss_vector,
                cve_ids=_extract_osv_cve_ids(raw_vuln, detail),
            )
        )
    return findings


async def query_osv_vulnerabilities(
    packages: Sequence[PinnedPackage],
    *,
    timeout_seconds: float = 5.0,
    transport: httpx.AsyncBaseTransport | None = None,
    max_enrich: int = OSV_MAX_ENRICH_DEFAULT,
) -> list[RawFinding]:
    """
    Executa enriquecimento online *opt-in* via `https://api.osv.dev/v1/querybatch`
    e `GET /v1/vulns/{id}` (deduplicado, `Semaphore(5)`, teto `max_enrich`).
    """
    if not packages:
        return []
    if not math.isfinite(timeout_seconds) or timeout_seconds <= 0:
        raise OSVQueryError("Timeout inválido para consulta OSV.")

    selected = _deduplicate_and_cap(packages)
    matched_pairs: list[tuple[PinnedPackage, dict[str, object]]] = []
    candidate_ids: list[str] = []

    try:
        # SEGURANÇA: desativa redirects e proxies de ambiente para evitar desvios SSRF.
        async with httpx.AsyncClient(
            timeout=timeout_seconds,
            follow_redirects=False,
            trust_env=False,
            transport=transport,
        ) as client:
            for offset in range(0, len(selected), OSV_BATCH_SIZE):
                batch = selected[offset : offset + OSV_BATCH_SIZE]
                results = await _post_querybatch_bounded(client, batch)
                for pkg, result_item in zip(batch, results, strict=True):
                    vulns = result_item.get("vulns")
                    if not isinstance(vulns, list):
                        continue
                    for vuln in vulns:
                        if not isinstance(vuln, dict):
                            raise OSVQueryError(
                                "Objeto de vulnerabilidade inválido na resposta OSV."
                            )
                        matched_pairs.append((pkg, vuln))
                        vid = vuln.get("id")
                        if isinstance(vid, str) and vid.strip():
                            candidate_ids.append(vid.strip())

            enriched = await _enrich_vuln_details(
                client,
                candidate_ids,
                max_enrich=max(0, max_enrich),
            )
    except OSVQueryError:
        raise
    except (httpx.HTTPError, httpx.InvalidURL, ValueError, OSError):
        raise OSVQueryError("Falha ao consultar a base de vulnerabilidades OSV.") from None

    return _build_osv_findings(matched_pairs, enriched)
