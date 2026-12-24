from __future__ import annotations

import asyncio
import errno
import logging
import math
import os
import stat
import sys
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from secsentinel.intel.store import (
    _POSIX_DIR_FD_SUPPORTED,
    CVE_ID_RE,
    MAX_EPSS_ENTRIES,
    MAX_KEV_ENTRIES,
    EPSSEntry,
    KEVEntry,
    ThreatIntelStore,
    ThreatIntelStoreError,
    _is_symlink_or_reparse,
    _validate_dir_mode,
    get_default_intel_dir,
    load_snapshot_safe,
)
from secsentinel.scanners.sanitize import safe_json_loads, sanitize_terminal_text
from secsentinel.scanners.supply_chain.engine import get_known_advisory_cve_ids

if sys.platform != "win32":
    import fcntl

logger = logging.getLogger(__name__)

CISA_KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)
FIRST_EPSS_API_URL = "https://api.first.org/data/v1/epss"
ALLOWED_INTEL_HOSTS: frozenset[str] = frozenset({"www.cisa.gov", "api.first.org"})
CISA_KEV_MAX_BYTES = 10 * 1024 * 1024
EPSS_MAX_BYTES = 2 * 1024 * 1024
EPSS_BATCH_SIZE = 100
EPSS_MAX_CVES = 5_000
EPSS_CONCURRENCY = 4
USER_AGENT = "SecSentinel-ThreatIntel/0.2"
LOCK_FILENAME = ".intel-sync.lock"


class ThreatIntelSyncError(Exception):
    """Levantada quando a sincronização com feeds oficiais falha ou viola limites de segurança."""


class ThreatIntelSyncLockedError(ThreatIntelSyncError):
    """Levantada quando outra sincronização já detém o lock exclusivo do diretório."""


@dataclass(frozen=True, slots=True)
class SyncReport:
    """Resumo auditável retornado após sincronizar feeds CISA KEV e FIRST EPSS."""

    updated_at: str
    cisa_kev_count: int
    epss_count: int
    snapshot_path: str
    sha256: str
    warnings: tuple[str, ...] = ()


@contextmanager
def _acquire_sync_lock(intel_dir: Path) -> Iterator[None]:
    """Serializa sincronizações concorrentes via flock não bloqueante (sem remover o lockfile)."""
    if not (_POSIX_DIR_FD_SUPPORTED and sys.platform != "win32"):
        yield
        return

    if os.path.lexists(intel_dir):
        if _is_symlink_or_reparse(intel_dir):
            raise ThreatIntelStoreError("Diretório de threat intel não pode ser symlink.")
        if not intel_dir.is_dir():
            raise ThreatIntelStoreError("Caminho de threat intel não é um diretório válido.")

    try:
        intel_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    except OSError as exc:
        raise ThreatIntelStoreError("Falha ao preparar diretório local de threat intel.") from exc

    cloexec = int(getattr(os, "O_CLOEXEC", 0))
    dir_fd = -1
    lock_fd = -1
    locked = False
    try:
        try:
            dir_fd = os.open(intel_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | cloexec)
        except OSError as exc:
            if exc.errno == errno.ELOOP or (
                exc.errno == errno.ENOTDIR and _is_symlink_or_reparse(intel_dir)
            ):
                raise ThreatIntelStoreError(
                    "Diretório de threat intel não pode ser symlink."
                ) from exc
            raise ThreatIntelStoreError(
                "Falha ao abrir diretório local de threat intel."
            ) from exc

        _validate_dir_mode(dir_fd)

        try:
            lock_fd = os.open(
                LOCK_FILENAME,
                os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | cloexec,
                0o600,
                dir_fd=dir_fd,
            )
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ThreatIntelStoreError("Arquivo de lock não pode ser symlink.") from exc
            raise ThreatIntelStoreError("Falha ao criar arquivo de lock de sincronização.") from exc

        lock_st = os.fstat(lock_fd)
        if not stat.S_ISREG(lock_st.st_mode):
            raise ThreatIntelStoreError("Arquivo de lock de sincronização inválido.")

        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise ThreatIntelSyncLockedError(
                "Já existe uma sincronização de threat intelligence em andamento."
            ) from exc
        locked = True
        yield
    finally:
        if locked and lock_fd >= 0:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            except OSError:
                pass
        if lock_fd >= 0:
            try:
                os.close(lock_fd)
            except OSError:
                pass
        if dir_fd >= 0:
            try:
                os.close(dir_fd)
            except OSError:
                pass


def _parse_header_tokens(headers: httpx.Headers, header_name: str) -> list[str]:
    return [
        part.strip().lower()
        for raw_val in headers.get_list(header_name)
        for part in raw_val.split(",")
        if part.strip()
    ]


def _assert_allowed_url(url: str) -> None:
    if not url or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in url):
        raise ThreatIntelSyncError("URL de feed inválida ou com caracteres de controle.")
    try:
        parsed = urlsplit(url)
    except ValueError as exc:
        raise ThreatIntelSyncError("URL de feed malformada.") from exc

    if parsed.scheme.lower() != "https":
        raise ThreatIntelSyncError("Apenas HTTPS é permitido para feeds de threat intelligence.")
    if parsed.username is not None or parsed.password is not None:
        raise ThreatIntelSyncError("Credenciais embutidas não são permitidas em URLs de feed.")
    if parsed.port is not None:
        raise ThreatIntelSyncError("Portas customizadas não são permitidas em URLs de feed.")
    hostname = parsed.hostname.lower() if parsed.hostname else ""
    if hostname not in ALLOWED_INTEL_HOSTS:
        raise ThreatIntelSyncError("Host de feed fora da allowlist oficial.")


async def _read_bounded_json(
    client: httpx.AsyncClient,
    url: str,
    *,
    max_bytes: int,
    params: Mapping[str, str] | None = None,
) -> dict[str, object]:
    _assert_allowed_url(url)
    headers = {"User-Agent": USER_AGENT, "Accept-Encoding": "identity"}

    chunks: list[bytes] = []
    total = 0
    async with client.stream("GET", url, headers=headers, params=params) as response:
        if response.status_code != 200:
            raise ThreatIntelSyncError(
                f"Feed oficial retornou HTTP {response.status_code} (redirects bloqueados)."
            )

        encodings = _parse_header_tokens(response.headers, "content-encoding")
        if any(enc != "identity" for enc in encodings):
            raise ThreatIntelSyncError(
                "Resposta de feed com Content-Encoding comprimido rejeitada (anti-bomb)."
            )

        # Compatibilidade com MockTransport pré-bufferizado (mesmo padrão de osv_client.py).
        if response.is_stream_consumed:
            raw_bytes = response.content
            if len(raw_bytes) > max_bytes:
                raise ThreatIntelSyncError(
                    f"Resposta de feed excedeu o limite de {max_bytes} bytes."
                )
        else:
            async for chunk in response.aiter_raw():
                if not chunk:
                    continue
                total += len(chunk)
                if total > max_bytes:
                    raise ThreatIntelSyncError(
                        f"Resposta de feed excedeu o limite de {max_bytes} bytes."
                    )
                chunks.append(chunk)
            raw_bytes = b"".join(chunks)

    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ThreatIntelSyncError("Resposta de feed contém UTF-8 inválido.") from exc

    parsed = safe_json_loads(text)
    if not isinstance(parsed, dict):
        raise ThreatIntelSyncError("Resposta de feed inválida (esperado objeto JSON).")
    return parsed


def _parse_epss_float(value: object) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        candidate = float(value)
    elif isinstance(value, str):
        stripped = value.strip()
        if not stripped or len(stripped) > 32:
            return None
        try:
            candidate = float(stripped)
        except ValueError:
            return None
    else:
        return None

    if not math.isfinite(candidate) or candidate < 0.0 or candidate > 1.0:
        return None
    return candidate


async def fetch_cisa_kev(
    client: httpx.AsyncClient,
    *,
    warnings_out: list[str] | None = None,
) -> dict[str, KEVEntry]:
    """Obtém e normaliza o catálogo oficial CISA KEV (fail-closed se vazio/malformado)."""
    payload = await _read_bounded_json(client, CISA_KEV_URL, max_bytes=CISA_KEV_MAX_BYTES)
    vulns = payload.get("vulnerabilities")
    if not isinstance(vulns, list):
        raise ThreatIntelSyncError("Feed CISA KEV inválido: campo 'vulnerabilities' ausente.")

    if "count" in payload:
        raw_count = payload["count"]
        if isinstance(raw_count, bool) or not isinstance(raw_count, int) or raw_count < 0:
            raise ThreatIntelSyncError("Feed CISA KEV inválido: campo 'count' inválido.")
        if raw_count != len(vulns):
            raise ThreatIntelSyncError(
                "Feed CISA KEV inválido: campo 'count' diverge de 'vulnerabilities'."
            )

    entries: dict[str, KEVEntry] = {}
    for item in vulns:
        if not isinstance(item, dict):
            continue
        raw_cve = item.get("cveID")
        if not isinstance(raw_cve, str):
            continue
        cve_id = raw_cve.strip().upper()
        if CVE_ID_RE.fullmatch(cve_id) is None:
            continue

        if cve_id not in entries and len(entries) >= MAX_KEV_ENTRIES:
            msg = f"Catálogo CISA KEV truncado no limite de {MAX_KEV_ENTRIES} entradas."
            logger.warning("%s", msg)
            if warnings_out is not None:
                warnings_out.append(msg)
            break

        raw_vendor = item.get("vendorProject")
        raw_product = item.get("product")
        raw_date_added = item.get("dateAdded")
        raw_due_date = item.get("dueDate")
        raw_ransomware = item.get("knownRansomwareCampaignUse")

        vendor = (
            sanitize_terminal_text(raw_vendor.strip(), max_len=128, single_line=True)
            if isinstance(raw_vendor, str)
            else ""
        )
        product = (
            sanitize_terminal_text(raw_product.strip(), max_len=128, single_line=True)
            if isinstance(raw_product, str)
            else ""
        )
        date_added = (
            sanitize_terminal_text(raw_date_added.strip(), max_len=128, single_line=True)
            if isinstance(raw_date_added, str)
            else ""
        )
        due_date = (
            sanitize_terminal_text(raw_due_date.strip(), max_len=128, single_line=True)
            if isinstance(raw_due_date, str) and raw_due_date.strip()
            else None
        )
        known_ransomware = (
            isinstance(raw_ransomware, str) and raw_ransomware.strip().lower() == "known"
        )

        entries[cve_id] = KEVEntry(
            cve_id=cve_id,
            vendor=vendor,
            product=product,
            date_added=date_added,
            due_date=due_date,
            known_ransomware_use=known_ransomware,
        )

    if not entries:
        raise ThreatIntelSyncError("Feed CISA KEV sem entradas válidas (fail-closed).")
    return entries


async def fetch_first_epss(
    client: httpx.AsyncClient,
    cve_ids: Sequence[str],
    *,
    timeout_seconds: float = 15.0,
    warnings_out: list[str] | None = None,
) -> dict[str, EPSSEntry]:
    """Consulta scores EPSS oficiais em lotes de 100 CVEs preservando ordem de prioridade."""
    seen: set[str] = set()
    unique_valid: list[str] = []
    for raw in cve_ids:
        if not isinstance(raw, str):
            continue
        norm = raw.strip().upper()
        if norm in seen or CVE_ID_RE.fullmatch(norm) is None:
            continue
        seen.add(norm)
        unique_valid.append(norm)

    if not unique_valid:
        return {}

    if len(unique_valid) > EPSS_MAX_CVES:
        msg = (
            f"Consulta FIRST EPSS limitada a {EPSS_MAX_CVES} de "
            f"{len(unique_valid)} CVEs únicos."
        )
        logger.warning("%s", msg)
        if warnings_out is not None:
            warnings_out.append(msg)
        unique_valid = unique_valid[:EPSS_MAX_CVES]

    batches = [
        unique_valid[offset : offset + EPSS_BATCH_SIZE]
        for offset in range(0, len(unique_valid), EPSS_BATCH_SIZE)
    ]
    sem = asyncio.Semaphore(EPSS_CONCURRENCY)
    results: dict[str, EPSSEntry] = {}

    async def _fetch_batch(batch: list[str]) -> dict[str, EPSSEntry]:
        batch_set = frozenset(batch)
        async with sem:
            async with asyncio.timeout(timeout_seconds):
                payload = await _read_bounded_json(
                    client,
                    FIRST_EPSS_API_URL,
                    max_bytes=EPSS_MAX_BYTES,
                    params={"cve": ",".join(batch)},
                )
        data = payload.get("data")
        if not isinstance(data, list):
            raise ThreatIntelSyncError("Resposta FIRST EPSS inválida: campo 'data' ausente.")
        if batch and not data:
            raise ThreatIntelSyncError("Resposta FIRST EPSS vazia para lote não vazio.")

        batch_entries: dict[str, EPSSEntry] = {}
        for item in data:
            if not isinstance(item, dict):
                continue
            raw_cve = item.get("cve")
            if not isinstance(raw_cve, str):
                continue
            cve_id = raw_cve.strip().upper()
            if cve_id not in batch_set or CVE_ID_RE.fullmatch(cve_id) is None:
                continue
            epss_val = _parse_epss_float(item.get("epss"))
            if epss_val is None:
                continue
            percentile_val = _parse_epss_float(item.get("percentile"))
            raw_date = item.get("date")
            date_val = (
                sanitize_terminal_text(raw_date.strip(), max_len=32, single_line=True)
                if isinstance(raw_date, str) and raw_date.strip()
                else None
            )
            batch_entries[cve_id] = EPSSEntry(
                cve_id=cve_id,
                epss=epss_val,
                percentile=percentile_val,
                date=date_val,
            )
        return batch_entries

    batch_results = await asyncio.gather(*(_fetch_batch(batch) for batch in batches))
    for batch_map in batch_results:
        for cve_id, entry in batch_map.items():
            if cve_id not in results and len(results) >= MAX_EPSS_ENTRIES:
                break
            results[cve_id] = entry
    return results


def _build_prioritized_cves(
    kev_cves: Sequence[str],
    extra_cves: Sequence[str],
) -> list[str]:
    valid_extra = sorted(
        {
            c.strip().upper()
            for c in extra_cves
            if isinstance(c, str) and CVE_ID_RE.fullmatch(c.strip().upper())
        }
    )
    seen: set[str] = set()
    ordered: list[str] = []
    for group in (sorted(get_known_advisory_cve_ids()), sorted(kev_cves), valid_extra):
        for cve in group:
            if cve not in seen:
                seen.add(cve)
                ordered.append(cve)
    return ordered


async def sync_threat_intel(
    *,
    intel_dir: Path | None = None,
    include_epss: bool = True,
    extra_cves: Sequence[str] = (),
    timeout_seconds: float = 15.0,
    total_timeout_seconds: float = 90.0,
    allow_shrink: bool = False,
    strict_epss: bool = False,
    transport: httpx.AsyncBaseTransport | None = None,
) -> SyncReport:
    """
    Sincroniza feeds oficiais CISA KEV (obrigatório / fail-closed) e FIRST EPSS (opcional
    com preservação de cache anterior por padrão) sob lock exclusivo e deadline global.
    """
    if (
        isinstance(timeout_seconds, bool)
        or not math.isfinite(timeout_seconds)
        or timeout_seconds <= 0.0
        or timeout_seconds > 60.0
    ):
        raise ThreatIntelSyncError("Timeout inválido: deve ser finito entre 0 e 60 segundos.")
    if (
        isinstance(total_timeout_seconds, bool)
        or not math.isfinite(total_timeout_seconds)
        or total_timeout_seconds <= 0.0
        or total_timeout_seconds > 120.0
    ):
        raise ThreatIntelSyncError(
            "Timeout total inválido: deve ser finito entre 0 e 120 segundos."
        )

    resolved_dir = intel_dir if intel_dir is not None else get_default_intel_dir()
    if resolved_dir is None:
        raise ThreatIntelStoreError("Diretório de threat intelligence não configurado.")

    store = ThreatIntelStore(resolved_dir)
    warnings: list[str] = []
    sources: list[str] = ["cisa_kev"]
    epss_by_cve: dict[str, EPSSEntry] = {}

    with _acquire_sync_lock(resolved_dir):
        prior = load_snapshot_safe(resolved_dir)
        loop = asyncio.get_running_loop()
        deadline = loop.time() + total_timeout_seconds
        per_req_timeout = min(timeout_seconds, total_timeout_seconds)

        # SEGURANÇA: follow_redirects=False e trust_env=False evitam desvios SSRF e proxies.
        async with httpx.AsyncClient(
            timeout=per_req_timeout,
            follow_redirects=False,
            trust_env=False,
            transport=transport,
        ) as client:
            try:
                async with asyncio.timeout(per_req_timeout):
                    kev_by_cve = await fetch_cisa_kev(client, warnings_out=warnings)
            except ThreatIntelSyncError:
                raise
            except TimeoutError:
                raise ThreatIntelSyncError(
                    "Timeout ao consultar feed oficial CISA KEV."
                ) from None
            except (httpx.HTTPError, httpx.InvalidURL, ValueError, OSError):
                raise ThreatIntelSyncError(
                    "Falha de rede ou timeout ao consultar feed oficial CISA KEV."
                ) from None

            if (
                not allow_shrink
                and prior is not None
                and prior.kev_by_cve
                and len(kev_by_cve) * 2 < len(prior.kev_by_cve)
            ):
                raise ThreatIntelSyncError(
                    "Feed CISA KEV reduziu mais de 50% em relação ao snapshot anterior "
                    "(use --allow-shrink para confirmar)."
                )

            target_cves = _build_prioritized_cves(list(kev_by_cve.keys()), extra_cves)

            if include_epss:
                remaining = deadline - loop.time()
                try:
                    if remaining <= 0.0:
                        raise TimeoutError
                    epss_timeout = min(per_req_timeout, max(0.001, remaining))
                    async with asyncio.timeout(max(0.001, remaining)):
                        epss_by_cve = await fetch_first_epss(
                            client,
                            target_cves,
                            timeout_seconds=epss_timeout,
                            warnings_out=warnings,
                        )
                    sources.append("first_epss")
                except (
                    ThreatIntelSyncError,
                    TimeoutError,
                    httpx.HTTPError,
                    httpx.InvalidURL,
                    ValueError,
                    OSError,
                ) as exc:
                    if isinstance(exc, ThreatIntelSyncError):
                        safe_reason = sanitize_terminal_text(
                            str(exc), max_len=180, single_line=True
                        )
                    elif isinstance(exc, TimeoutError):
                        safe_reason = "timeout"
                    else:
                        safe_reason = "falha de rede ou timeout"

                    if strict_epss:
                        raise ThreatIntelSyncError(
                            f"Falha ao consultar API oficial FIRST EPSS: {safe_reason}"
                        ) from None

                    if prior is not None and prior.epss_by_cve:
                        epss_by_cve = dict(prior.epss_by_cve)
                        sources.append("first_epss_cached")
                        warnings.append(
                            f"EPSS indisponível ({safe_reason}); preservando "
                            f"{len(epss_by_cve)} entrada(s) do snapshot anterior."
                        )
                    else:
                        epss_by_cve = {}
                        warnings.append(
                            f"EPSS indisponível ({safe_reason}); snapshot salvo apenas com "
                            "CISA KEV."
                        )
            elif prior is not None and prior.epss_by_cve:
                epss_by_cve = dict(prior.epss_by_cve)
                sources.append("first_epss_cached")
                warnings.append(
                    f"Consulta EPSS desativada (--no-epss); preservando "
                    f"{len(epss_by_cve)} entrada(s) do snapshot anterior."
                )

        snapshot = store.save_snapshot(
            kev_by_cve=kev_by_cve,
            epss_by_cve=epss_by_cve,
            sources=sources,
        )

    return SyncReport(
        updated_at=snapshot.metadata.updated_at,
        cisa_kev_count=snapshot.metadata.cisa_kev_count,
        epss_count=snapshot.metadata.epss_count,
        snapshot_path=str(store.snapshot_path),
        sha256=snapshot.metadata.sha256,
        warnings=tuple(warnings),
    )
