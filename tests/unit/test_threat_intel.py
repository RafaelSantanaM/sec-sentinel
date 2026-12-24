"""Testes unitários e de integração da Onda 6: Threat Intelligence Auto-Sync (KEV + EPSS)."""

from __future__ import annotations

import ast
import gzip
import json
import math
import os
import sys
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import httpx
import pytest
import yaml
from fastapi import status
from httpx import ASGITransport, AsyncClient
from kombu.exceptions import KombuError  # type: ignore[import-untyped]
from pydantic import SecretStr

from secsentinel.api.deps import get_current_user
from secsentinel.api.v1.endpoints import intel as intel_endpoint
from secsentinel.api.v1.endpoints.intel import (
    IntelSyncAlreadyRunningError,
    IntelSyncBrokerError,
    default_intel_sync_dispatcher,
    get_intel_dir,
    get_intel_max_age_hours,
    get_intel_sync_dispatcher,
)
from secsentinel.cli import main as cli_main
from secsentinel.core.config import Settings
from secsentinel.intel import feeds as intel_feeds
from secsentinel.intel import store as intel_store
from secsentinel.intel.enricher import enrich_findings_with_intel, extract_cve_ids
from secsentinel.intel.feeds import (
    CISA_KEV_URL,
    FIRST_EPSS_API_URL,
    LOCK_FILENAME,
    SyncReport,
    ThreatIntelSyncError,
    ThreatIntelSyncLockedError,
    _acquire_sync_lock,
    _assert_allowed_url,
    _build_prioritized_cves,
    fetch_cisa_kev,
    fetch_first_epss,
    sync_threat_intel,
)
from secsentinel.intel.store import (
    EPSSEntry,
    KEVEntry,
    SnapshotMetadata,
    ThreatIntelSnapshot,
    ThreatIntelStore,
    ThreatIntelStoreError,
    get_default_intel_dir,
    load_snapshot_safe,
)
from secsentinel.main import create_app
from secsentinel.models.finding import ScannerCategory, SeverityLevel
from secsentinel.models.scan import Scan, ScanStatus, ScanType
from secsentinel.models.user import User, UserRole
from secsentinel.scanners.base import RawFinding
from secsentinel.scanners.local_scanner import format_scan_json, scan_directory
from secsentinel.scanners.supply_chain.engine import (
    PinnedPackage,
    SupplyChainScanner,
    get_known_advisory_cve_ids,
)
from secsentinel.scanners.supply_chain.osv_client import (
    _extract_osv_cve_ids,
    query_osv_vulnerabilities,
)
from secsentinel.services.risk_engine import (
    PriorityTier,
    SecurityVerdict,
    calculate_risk_assessment,
)
from secsentinel.services.scan_service import ScanService
from secsentinel.worker.celery_app import celery_app
from secsentinel.worker.tasks import sync_threat_intel_task

REPO_ROOT = Path(__file__).resolve().parents[2]


def _make_sample_kev(cve_id: str = "CVE-2025-55182", *, ransomware: bool = True) -> KEVEntry:
    return KEVEntry(
        cve_id=cve_id,
        vendor="Meta",
        product="React",
        date_added="2025-12-05",
        due_date="2025-12-26",
        known_ransomware_use=ransomware,
    )


def _make_sample_epss(
    cve_id: str = "CVE-2025-55182",
    epss: float = 0.94,
    percentile: float | None = 0.99,
) -> EPSSEntry:
    return EPSSEntry(cve_id=cve_id, epss=epss, percentile=percentile, date="2026-12-24")


def _make_raw_finding(
    *,
    category: ScannerCategory = ScannerCategory.SUPPLY_CHAIN,
    title: str = "[SCA-OSV-001] Falha em pacote",
    description: str = "Advisory de teste.",
    severity: SeverityLevel = SeverityLevel.MEDIUM,
    cvss_score: float = 5.5,
    epss_score: float | None = None,
    in_cisa_kev: bool = False,
    cve_ids: tuple[str, ...] = (),
) -> RawFinding:
    return RawFinding(
        category=category,
        severity=severity,
        cvss_score=cvss_score,
        title=title,
        description=description,
        remediation="Atualize o pacote.",
        file_path="package.json",
        line_number=3,
        cwe_id="CWE-1395",
        owasp_category="A03:2025",
        epss_score=epss_score,
        in_cisa_kev=in_cisa_kev,
        cve_ids=cve_ids,
    )


def _make_user(role: UserRole) -> User:
    return User(
        id=uuid4(),
        email=f"{role.value}@secsentinel.test",
        hashed_password="x",
        role=role,
        is_active=True,
    )


def test_store_roundtrip_and_tamper_detection(tmp_path: Path) -> None:
    store = ThreatIntelStore(tmp_path / "intel")
    assert store.load_snapshot() is None

    ts = datetime.now(UTC).isoformat().replace("+00:00", "Z")
    saved = store.save_snapshot(
        kev_by_cve={"CVE-2025-55182": _make_sample_kev()},
        epss_by_cve={"CVE-2025-55182": _make_sample_epss()},
        sources=("cisa_kev", "first_epss"),
        updated_at=ts,
    )
    loaded = store.load_snapshot()
    assert loaded is not None
    assert loaded == saved
    assert loaded.metadata.cisa_kev_count == 1
    assert loaded.metadata.epss_count == 1
    assert loaded.metadata.sources == ("cisa_kev", "first_epss")
    assert len(loaded.metadata.sha256) == 64

    # Adulteração de conteúdo sem recomputar SHA-256 deve falhar fechado.
    raw = json.loads(store.snapshot_path.read_text(encoding="utf-8"))
    raw["epss"][0]["epss"] = 0.01
    store.snapshot_path.write_text(json.dumps(raw), encoding="utf-8")
    with pytest.raises(ThreatIntelStoreError, match="SHA-256"):
        store.load_snapshot()

    # load_snapshot_safe degrada com None em caso de adulteração.
    assert load_snapshot_safe(store.intel_dir) is None


def test_store_rejects_symlinks_on_read_and_write(tmp_path: Path) -> None:
    real_dir = tmp_path / "real_intel"
    real_dir.mkdir(mode=0o700)
    real_store = ThreatIntelStore(real_dir)
    real_store.save_snapshot(
        kev_by_cve={"CVE-2025-55182": _make_sample_kev()},
        epss_by_cve={},
        sources=("cisa_kev",),
    )

    link_dir = tmp_path / "link_intel"
    try:
        os.symlink(real_dir, link_dir)
    except (OSError, NotImplementedError):
        pytest.skip("Criação de symlink indisponível neste ambiente.")

    with pytest.raises(ThreatIntelStoreError, match="symlink"):
        ThreatIntelStore(link_dir).load_snapshot()
    with pytest.raises(ThreatIntelStoreError, match="symlink"):
        ThreatIntelStore(link_dir).save_snapshot({}, {}, ("cisa_kev",))

    file_link_dir = tmp_path / "file_link_intel"
    file_link_dir.mkdir(mode=0o700)
    target_link = file_link_dir / intel_store.SNAPSHOT_FILENAME
    os.symlink(real_store.snapshot_path, target_link)

    with pytest.raises(ThreatIntelStoreError, match="symlink"):
        ThreatIntelStore(file_link_dir).load_snapshot()
    with pytest.raises(ThreatIntelStoreError, match="symlink"):
        ThreatIntelStore(file_link_dir).save_snapshot({}, {}, ("cisa_kev",))


@pytest.mark.skipif(os.name == "nt", reason="Verificação POSIX de permissões de diretório.")
def test_store_rejects_group_or_world_writable_dir(tmp_path: Path) -> None:
    intel_dir = tmp_path / "open_intel"
    intel_dir.mkdir(mode=0o700)
    os.chmod(intel_dir, 0o770)  # noqa: S103 - testa rejeição de diretório gravável por grupo
    store = ThreatIntelStore(intel_dir)
    with pytest.raises(ThreatIntelStoreError, match="inseguro"):
        store.save_snapshot({}, {}, ("cisa_kev",))
    with pytest.raises(ThreatIntelStoreError, match="inseguro"):
        store.load_snapshot()


def test_store_rejects_nan_infinity_and_oversized_payloads(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = ThreatIntelStore(tmp_path / "intel")
    store.intel_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    for bad_token in ("NaN", "Infinity", "-Infinity"):
        store.snapshot_path.write_text(
            f'{{"metadata": {{}}, "kev": [], "epss": [{bad_token}]}}',
            encoding="utf-8",
        )
        with pytest.raises(ThreatIntelStoreError, match="Constante JSON"):
            store.load_snapshot()

    monkeypatch.setattr(intel_store, "MAX_SNAPSHOT_BYTES", 256)
    with pytest.raises(ThreatIntelStoreError, match="limite"):
        store.save_snapshot(
            kev_by_cve={"CVE-2025-55182": _make_sample_kev()},
            epss_by_cve={"CVE-2025-55182": _make_sample_epss()},
            sources=("cisa_kev", "first_epss"),
        )

    store.snapshot_path.write_bytes(b"{" + b" " * 300 + b"}")
    with pytest.raises(ThreatIntelStoreError, match="limite"):
        store.load_snapshot()


def test_store_save_wraps_oserror_without_leaking_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret_dir = tmp_path / "internal_secret_dir"
    store = ThreatIntelStore(secret_dir)

    def _boom(*_args: Any, **_kwargs: Any) -> None:
        raise PermissionError(f"denied {secret_dir}")

    monkeypatch.setattr(Path, "mkdir", _boom)
    with pytest.raises(ThreatIntelStoreError) as exc_info:
        store.save_snapshot({}, {}, ("cisa_kev",))
    assert "internal_secret_dir" not in str(exc_info.value)


@pytest.mark.parametrize(
    "bad_epss",
    [-0.01, 1.01, math.nan, math.inf, -math.inf, True, False],
)
def test_store_rejects_invalid_epss_and_cve_values(tmp_path: Path, bad_epss: Any) -> None:
    store = ThreatIntelStore(tmp_path / "intel")
    with pytest.raises(ThreatIntelStoreError):
        store.save_snapshot(
            kev_by_cve={},
            epss_by_cve={"CVE-2025-55182": EPSSEntry(cve_id="CVE-2025-55182", epss=bad_epss)},
            sources=("first_epss",),
        )


def test_store_rejects_bad_cve_schema_extra_key_and_count_mismatch(tmp_path: Path) -> None:
    store = ThreatIntelStore(tmp_path / "intel")
    for bad_cve in ("cve-2025-55182", "CVE-2025-12", "CVE-2025-55182\n", "GHSA-xxxx"):
        with pytest.raises(ThreatIntelStoreError):
            store.save_snapshot(
                kev_by_cve={bad_cve: _make_sample_kev(bad_cve)},
                epss_by_cve={},
                sources=("cisa_kev",),
            )

    # Schema version booleano (True == 1 em Python) deve ser rejeitado.
    store.save_snapshot(
        kev_by_cve={"CVE-2025-55182": _make_sample_kev()},
        epss_by_cve={},
        sources=("cisa_kev",),
    )
    data = json.loads(store.snapshot_path.read_text(encoding="utf-8"))
    data["metadata"]["schema_version"] = True
    store.snapshot_path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ThreatIntelStoreError):
        store.load_snapshot()

    # Chave extra na raiz deve ser rejeitada.
    data = json.loads(store.snapshot_path.read_text(encoding="utf-8"))
    data["metadata"]["schema_version"] = 1
    data["extra"] = "unexpected"
    store.snapshot_path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ThreatIntelStoreError):
        store.load_snapshot()

    # Contagem divergente com SHA-256 válido deve falhar.
    store.save_snapshot(
        kev_by_cve={"CVE-2025-55182": _make_sample_kev()},
        epss_by_cve={},
        sources=("cisa_kev",),
    )
    data = json.loads(store.snapshot_path.read_text(encoding="utf-8"))
    data["metadata"]["cisa_kev_count"] = 2
    meta_no_sha = {k: v for k, v in data["metadata"].items() if k != "sha256"}
    data["metadata"]["sha256"] = intel_store._compute_sha256(
        {"metadata": meta_no_sha, "kev": data["kev"], "epss": data["epss"]}
    )
    store.snapshot_path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ThreatIntelStoreError, match="diverge"):
        store.load_snapshot()


def test_snapshot_is_stale_cases() -> None:
    now = datetime(2026, 12, 24, 12, 0, 0, tzinfo=UTC)

    def _snap(updated_at: str) -> ThreatIntelSnapshot:
        return ThreatIntelSnapshot(
            metadata=SnapshotMetadata(
                schema_version=1,
                updated_at=updated_at,
                cisa_kev_count=0,
                epss_count=0,
                sources=(),
                sha256="0" * 64,
            ),
            kev_by_cve={},
            epss_by_cve={},
        )

    assert _snap((now - timedelta(hours=1)).isoformat()).is_stale(48, now=now) is False
    assert _snap((now - timedelta(hours=49)).isoformat()).is_stale(48, now=now) is True
    assert _snap((now + timedelta(minutes=5)).isoformat()).is_stale(48, now=now) is True
    assert _snap("not-a-timestamp").is_stale(48, now=now) is True
    assert _snap("2026-12-24T11:00:00").is_stale(48, now=now) is True  # naive
    assert _snap(now.isoformat()).is_stale(True, now=now) is True  # type: ignore[arg-type]
    assert _snap(now.isoformat()).is_stale(10**12, now=now) is True  # OverflowError guard


def test_get_default_intel_dir_resolution(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    custom = tmp_path / "custom"
    monkeypatch.setenv("SECSENTINEL_INTEL_DIR", str(custom))
    assert get_default_intel_dir() == custom

    monkeypatch.setenv("SECSENTINEL_INTEL_DIR", "relative/intel")
    with pytest.raises(ThreatIntelStoreError, match="absoluto"):
        get_default_intel_dir()

    with monkeypatch.context() as ctx:
        ctx.setattr(intel_store.os, "environ", {"SECSENTINEL_INTEL_DIR": "bad\x00path"})
        with pytest.raises(ThreatIntelStoreError):
            get_default_intel_dir()

    # XDG relativo é ignorado; sem HOME retorna None (zero fallback para CWD).
    with monkeypatch.context() as ctx:
        ctx.setattr(intel_store.os, "environ", {"XDG_CACHE_HOME": "relative/cache"})
        assert get_default_intel_dir() is None
        with pytest.raises(ThreatIntelStoreError, match="não configurado"):
            ThreatIntelStore(None)
        assert load_snapshot_safe(None) is None

    xdg_abs = tmp_path / "xdg"
    with monkeypatch.context() as ctx:
        ctx.setattr(intel_store.os, "environ", {"XDG_CACHE_HOME": str(xdg_abs)})
        assert get_default_intel_dir() == xdg_abs / "secsentinel" / "intel"

    with monkeypatch.context() as ctx:
        ctx.setattr(intel_store.os, "environ", {})
        assert get_default_intel_dir() is None


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        "https://user:pass@www.cisa.gov/feed.json",
        "https://www.cisa.gov:8443/feed.json",
        "https://evil.example/known_exploited_vulnerabilities.json",
        "https://www.cisa.gov./sites/default/files/feeds/known_exploited_vulnerabilities.json",
        "https://api.first.org/data/v1/epss\r\nX-Injected: 1",
    ],
)
def test_feeds_host_allowlist_rejects_invalid_urls(bad_url: str) -> None:
    with pytest.raises(ThreatIntelSyncError):
        _assert_allowed_url(bad_url)


@pytest.mark.asyncio
async def test_feeds_kev_and_epss_batching_over_100(tmp_path: Path) -> None:
    kev_vulns = [
        {
            "cveID": f"CVE-2025-{10000 + i}",
            "vendorProject": "Acme\x1b[31m",
            "product": f"Prod-{i}",
            "dateAdded": "2025-12-01",
            "dueDate": "2025-12-22",
            "knownRansomwareCampaignUse": "Known" if i == 0 else "Unknown",
        }
        for i in range(105)
    ]
    epss_batches: list[list[str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == CISA_KEV_URL:
            return httpx.Response(
                200, json={"count": len(kev_vulns), "vulnerabilities": kev_vulns}
            )
        if str(request.url).startswith(FIRST_EPSS_API_URL):
            requested = [c for c in request.url.params.get("cve", "").split(",") if c]
            epss_batches.append(requested)
            data = [
                {
                    "cve": cve,
                    "epss": "0.87" if cve == "CVE-2025-10000" else "0.12",
                    "percentile": "0.95",
                    "date": "2026-12-24",
                }
                for cve in requested
            ]
            # Injeta CVE não solicitado e entradas malformadas que devem ser ignoradas.
            data.extend(
                [
                    {"cve": "CVE-1999-99999", "epss": "0.99"},
                    {"cve": "CVE-2025-10001", "epss": True},
                    {"cve": "CVE-2025-10002", "epss": "1.5"},
                    {"cve": "CVE-2025-10003", "epss": "NaN"},
                ]
            )
            return httpx.Response(200, json={"data": data})
        return httpx.Response(404)

    intel_dir = tmp_path / "intel"
    report = await sync_threat_intel(
        intel_dir=intel_dir,
        include_epss=True,
        transport=httpx.MockTransport(handler),
    )
    assert report.cisa_kev_count == 105
    assert len(epss_batches) == 2
    assert all(len(batch) <= 100 for batch in epss_batches)
    # Prioridade: advisories conhecidos vêm no primeiro lote antes dos KEVs restantes.
    assert "CVE-2026-59821" in epss_batches[0]
    assert "CVE-2026-59822" in epss_batches[0]

    loaded = ThreatIntelStore(intel_dir).load_snapshot()
    assert loaded is not None
    assert loaded.kev_by_cve["CVE-2025-10000"].known_ransomware_use is True
    assert "\x1b" not in loaded.kev_by_cve["CVE-2025-10000"].vendor
    assert "CVE-1999-99999" not in loaded.epss_by_cve
    assert loaded.epss_by_cve["CVE-2025-10000"].epss == 0.87
    assert report.warnings == ()


def test_build_prioritized_cves_order() -> None:
    ordered = _build_prioritized_cves(
        kev_cves=["CVE-2024-0001", "CVE-2025-55182"],
        extra_cves=["CVE-2023-9999", "CVE-2024-0001"],
    )
    known = list(get_known_advisory_cve_ids())
    assert ordered[: len(known)] == known
    assert ordered.index("CVE-2024-0001") < ordered.index("CVE-2023-9999")
    assert len(ordered) == len(set(ordered))


@pytest.mark.skipif(sys.platform == "win32", reason="flock não bloqueante exclusivo de POSIX.")
def test_acquire_sync_lock_rejects_concurrent_holder(tmp_path: Path) -> None:
    assert intel_store._POSIX_DIR_FD_SUPPORTED is True
    intel_dir = tmp_path / "lock_intel"
    with _acquire_sync_lock(intel_dir):
        assert (intel_dir / LOCK_FILENAME).exists()
        with pytest.raises(ThreatIntelSyncLockedError):
            with _acquire_sync_lock(intel_dir):
                pass
    # Lockfile não é removido após liberação (evita corrida de inode).
    assert (intel_dir / LOCK_FILENAME).exists()


@pytest.mark.asyncio
async def test_feeds_rejects_redirect_gzip_count_mismatch_oversized_and_empty_kev(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _fetch_with(handler: Any) -> dict[str, KEVEntry]:
        async with httpx.AsyncClient(
            follow_redirects=False,
            trust_env=False,
            transport=httpx.MockTransport(handler),
        ) as client:
            return await fetch_cisa_kev(client)

    with pytest.raises(ThreatIntelSyncError, match="302"):
        await _fetch_with(lambda _r: httpx.Response(302, headers={"Location": CISA_KEV_URL}))

    with pytest.raises(ThreatIntelSyncError, match="Content-Encoding"):
        await _fetch_with(
            lambda _r: httpx.Response(
                200,
                content=gzip.compress(b'{"vulnerabilities":[]}'),
                headers={"Content-Encoding": "gzip"},
            )
        )

    with pytest.raises(ThreatIntelSyncError, match="count"):
        await _fetch_with(
            lambda _r: httpx.Response(
                200,
                json={"count": 5, "vulnerabilities": [{"cveID": "CVE-2025-55182"}]},
            )
        )

    with pytest.raises(ThreatIntelSyncError, match="count"):
        await _fetch_with(
            lambda _r: httpx.Response(
                200,
                json={"count": True, "vulnerabilities": [{"cveID": "CVE-2025-55182"}]},
            )
        )

    class _HugeStream(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            yield b"a" * 512

        async def aclose(self) -> None:
            return None

    monkeypatch.setattr(intel_feeds, "CISA_KEV_MAX_BYTES", 128)
    with pytest.raises(ThreatIntelSyncError, match="limite"):
        await _fetch_with(lambda _r: httpx.Response(200, stream=_HugeStream()))

    monkeypatch.setattr(intel_feeds, "CISA_KEV_MAX_BYTES", 1024 * 1024)
    with pytest.raises(ThreatIntelSyncError, match="vulnerabilities"):
        await _fetch_with(lambda _r: httpx.Response(200, json={"other": []}))
    with pytest.raises(ThreatIntelSyncError, match="fail-closed"):
        await _fetch_with(lambda _r: httpx.Response(200, json={"vulnerabilities": []}))


@pytest.mark.asyncio
async def test_sync_shrink_guard_no_epss_preserve_and_timeout_bounds(tmp_path: Path) -> None:
    intel_dir = tmp_path / "intel"
    prior_kev = {
        f"CVE-2025-{20000 + i}": _make_sample_kev(f"CVE-2025-{20000 + i}") for i in range(4)
    }
    ThreatIntelStore(intel_dir).save_snapshot(
        kev_by_cve=prior_kev,
        epss_by_cve={"CVE-2025-20000": _make_sample_epss("CVE-2025-20000", epss=0.91)},
        sources=("cisa_kev", "first_epss"),
    )

    def single_kev_handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == CISA_KEV_URL:
            return httpx.Response(
                200,
                json={
                    "count": 1,
                    "vulnerabilities": [
                        {
                            "cveID": "CVE-2025-20000",
                            "vendorProject": "Meta",
                            "product": "React",
                            "dateAdded": "2025-12-05",
                            "knownRansomwareCampaignUse": "Known",
                        }
                    ],
                },
            )
        return httpx.Response(503, text="service unavailable")

    # 1 < 4 / 2 -> bloqueado pelo shrink guard.
    with pytest.raises(ThreatIntelSyncError, match="50%"):
        await sync_threat_intel(
            intel_dir=intel_dir,
            include_epss=True,
            allow_shrink=False,
            transport=httpx.MockTransport(single_kev_handler),
        )

    # allow_shrink=True + include_epss=False preserva EPSS em cache com aviso.
    report_no_epss = await sync_threat_intel(
        intel_dir=intel_dir,
        include_epss=False,
        allow_shrink=True,
        transport=httpx.MockTransport(single_kev_handler),
    )
    assert report_no_epss.cisa_kev_count == 1
    assert report_no_epss.epss_count == 1
    assert report_no_epss.warnings
    loaded = ThreatIntelStore(intel_dir).load_snapshot()
    assert loaded is not None
    assert loaded.metadata.sources == ("cisa_kev", "first_epss_cached")

    # Falha EPSS com strict_epss=False preserva cache; strict_epss=True aborta.
    report = await sync_threat_intel(
        intel_dir=intel_dir,
        include_epss=True,
        strict_epss=False,
        transport=httpx.MockTransport(single_kev_handler),
    )
    assert report.epss_count == 1
    assert len(report.warnings) == 1

    with pytest.raises(ThreatIntelSyncError, match="EPSS"):
        await sync_threat_intel(
            intel_dir=intel_dir,
            include_epss=True,
            strict_epss=True,
            transport=httpx.MockTransport(single_kev_handler),
        )

    with pytest.raises(ThreatIntelSyncError, match="Timeout"):
        await sync_threat_intel(intel_dir=intel_dir, timeout_seconds=0.0)
    with pytest.raises(ThreatIntelSyncError, match="Timeout total"):
        await sync_threat_intel(intel_dir=intel_dir, total_timeout_seconds=121.0)


@pytest.mark.asyncio
async def test_fetch_first_epss_empty_list_and_empty_data_rejection() -> None:
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _r: httpx.Response(500))
    ) as client:
        assert await fetch_first_epss(client, ["not-a-cve"]) == {}

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={"data": []}))
    ) as client:
        with pytest.raises(ThreatIntelSyncError, match="vazia"):
            await fetch_first_epss(client, ["CVE-2025-55182"])


@pytest.mark.asyncio
async def test_osv_alias_to_intel_enricher_and_risk_engine_v2_e2e(tmp_path: Path) -> None:
    """E2E: OSV GHSA -> aliases CVE -> snapshot KEV+EPSS -> RiskEngine v2 IMMEDIATE_KEV + BLOCK."""
    pkg = [
        PinnedPackage(
            ecosystem="npm",
            name="demo-pkg",
            version="1.0.0",
            file_path="package.json",
        )
    ]

    def osv_handler(request: httpx.Request) -> httpx.Response:
        if str(request.url).endswith("/querybatch"):
            return httpx.Response(
                200,
                json={"results": [{"vulns": [{"id": "GHSA-aaaa-bbbb-cccc"}]}]},
            )
        if "/vulns/GHSA-aaaa-bbbb-cccc" in str(request.url):
            aliases = [f"OTHER-{i}" for i in range(25)] + ["CVE-2025-55182"]
            return httpx.Response(
                200,
                json={
                    "id": "GHSA-aaaa-bbbb-cccc",
                    "summary": "Falha de teste",
                    "aliases": aliases,
                    "severity": [
                        {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"}
                    ],
                },
            )
        return httpx.Response(404)

    osv_findings = await query_osv_vulnerabilities(
        pkg, transport=httpx.MockTransport(osv_handler)
    )
    assert len(osv_findings) == 1
    assert osv_findings[0].cve_ids == ("CVE-2025-55182",)
    assert osv_findings[0].in_cisa_kev is False

    # Confirma união de raw_vuln e detail, filtro CVE-* antes do corte de 20.
    unioned = _extract_osv_cve_ids(
        {"id": "GHSA-1", "aliases": ["CVE-2026-0001", 123]},
        {"id": "GHSA-1", "aliases": [f"NONCVE-{i}" for i in range(30)] + ["CVE-2026-0002"]},
    )
    assert unioned == ("CVE-2026-0001", "CVE-2026-0002")

    store = ThreatIntelStore(tmp_path / "intel")
    snapshot = store.save_snapshot(
        kev_by_cve={"CVE-2025-55182": _make_sample_kev()},
        epss_by_cve={"CVE-2025-55182": _make_sample_epss(epss=0.94)},
        sources=("cisa_kev", "first_epss"),
    )

    enriched = enrich_findings_with_intel(osv_findings, snapshot)
    assert enriched[0].in_cisa_kev is True
    assert enriched[0].epss_score == 0.94

    assessment = calculate_risk_assessment(enriched)
    assert assessment.priority_tier == PriorityTier.IMMEDIATE_KEV
    assert assessment.verdict == SecurityVerdict.BLOCK
    assert assessment.risk_score >= 9.0
    assert assessment.kev_findings_count == 1
    assert assessment.max_epss_score == 0.94


def test_enricher_strict_extraction_and_supply_chain_cve_ids() -> None:
    known = get_known_advisory_cve_ids()
    assert "CVE-2025-55182" in known
    assert "CVE-2025-66478" in known
    assert "CVE-2026-59821" in known
    assert "CVE-2026-59822" in known
    assert "CVE-2026-9202" in known

    sca_litellm = SupplyChainScanner().scan_file("litellm==1.0.0\n", "requirements.txt")
    comp_litellm = [f for f in sca_litellm if "SCA-COMP-001" in f.title]
    assert comp_litellm and comp_litellm[0].cve_ids == ("CVE-2026-59821", "CVE-2026-59822")

    # Estruturado: não raspa title nem description.
    structured = _make_raw_finding(
        title="Bug CVE-2026-7777",
        description="Cita CVE-2026-8888",
        cve_ids=("CVE-2026-1234",),
        in_cisa_kev=True,
        epss_score=0.95,
    )
    assert extract_cve_ids(structured) == ("CVE-2026-1234",)

    # OSV sem cve_ids estruturado nunca raspa texto livre.
    osv_empty = _make_raw_finding(
        category=ScannerCategory.SUPPLY_CHAIN,
        title="[SCA-OSV-001] Vulnerabilidade CVE-2026-9999",
        description="Descrição com CVE-2026-8888",
        cve_ids=(),
    )
    assert extract_cve_ids(osv_empty) == ()

    # Não-OSV sem cve_ids raspa apenas title, nunca description.
    title_only = _make_raw_finding(
        category=ScannerCategory.DAST,
        title="Bug cve-2026-1234",
        description="Relacionado a CVE-2026-5678.",
        cve_ids=(),
    )
    assert extract_cve_ids(title_only) == ("CVE-2026-1234",)

    snapshot = ThreatIntelSnapshot(
        metadata=SnapshotMetadata(
            schema_version=1,
            updated_at=datetime.now(UTC).isoformat(),
            cisa_kev_count=0,
            epss_count=1,
            sources=("first_epss",),
            sha256="a" * 64,
        ),
        kev_by_cve={},
        epss_by_cve={"CVE-2026-1234": EPSSEntry(cve_id="CVE-2026-1234", epss=0.10)},
    )
    out = enrich_findings_with_intel([structured], snapshot)
    assert out[0].in_cisa_kev is True
    assert out[0].epss_score == 0.95
    assert out[0].cve_ids == ("CVE-2026-1234",)


def test_cli_intel_status_sync_and_scan_dir(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    intel_dir = tmp_path / "intel"

    # --intel-dir vazio/espaço deve falhar no argparse.
    with pytest.raises(SystemExit):
        cli_main(["intel-status", "--intel-dir", "   "])
    capsys.readouterr()

    # Sem HOME/XDG/SECSENTINEL_INTEL_DIR -> MISSING sem tocar CWD.
    empty_cwd = tmp_path / "empty_cwd"
    empty_cwd.mkdir()
    monkeypatch.chdir(empty_cwd)
    with monkeypatch.context() as ctx:
        ctx.setattr(intel_store.os, "environ", {})
        assert cli_main(["intel-status"]) == 0
        assert "MISSING" in capsys.readouterr().out
    assert list(empty_cwd.iterdir()) == []

    # MISSING explícito -> exit 0 normal, exit 1 com --fail-if-stale
    assert cli_main(["intel-status", "--intel-dir", str(intel_dir)]) == 0
    assert "MISSING" in capsys.readouterr().out
    assert cli_main(["intel-status", "--intel-dir", str(intel_dir), "--fail-if-stale"]) == 1
    capsys.readouterr()

    # FRESH
    store = ThreatIntelStore(intel_dir)
    store.save_snapshot(
        kev_by_cve={"CVE-2026-59821": _make_sample_kev("CVE-2026-59821")},
        epss_by_cve={"CVE-2026-59821": _make_sample_epss("CVE-2026-59821", epss=0.88)},
        sources=("cisa_kev", "first_epss"),
    )
    assert (
        cli_main(
            [
                "intel-status",
                "--intel-dir",
                str(intel_dir),
                "--fail-if-stale",
                "--format",
                "json",
            ]
        )
        == 0
    )
    status_json = json.loads(capsys.readouterr().out)
    assert status_json["status"] == "fresh"

    # scan-dir com --intel-dir vs --no-intel (litellm < 1.82.7 não é KEV estático)
    proj_dir = tmp_path / "proj"
    proj_dir.mkdir()
    (proj_dir / "requirements.txt").write_text("litellm==1.0.0\n", encoding="utf-8")

    with_intel = scan_directory(proj_dir, intel_dir=intel_dir, use_intel=True)
    with_intel_json = json.loads(format_scan_json(with_intel))
    assert with_intel.assessment.priority_tier == PriorityTier.IMMEDIATE_KEV
    assert with_intel_json["findings"][0]["in_cisa_kev"] is True
    assert with_intel_json["findings"][0]["epss_score"] == 0.88
    assert with_intel_json["findings"][0]["cve_ids"] == ["CVE-2026-59821", "CVE-2026-59822"]

    without_intel = scan_directory(proj_dir, intel_dir=intel_dir, use_intel=False)
    assert without_intel.findings[0].in_cisa_kev is False
    assert without_intel.findings[0].epss_score is None

    # STALE + warning em scan_directory
    old_ts = (datetime.now(UTC) - timedelta(hours=72)).isoformat().replace("+00:00", "Z")
    store.save_snapshot(
        kev_by_cve={"CVE-2026-59821": _make_sample_kev("CVE-2026-59821")},
        epss_by_cve={},
        sources=("cisa_kev",),
        updated_at=old_ts,
    )
    with caplog.at_level("WARNING", logger="secsentinel.scanners.local_scanner"):
        scan_directory(proj_dir, intel_dir=intel_dir, use_intel=True)
    assert "desatualizado" in caplog.text

    assert cli_main(["intel-status", "--intel-dir", str(intel_dir)]) == 0
    assert "STALE" in capsys.readouterr().out
    assert cli_main(["intel-status", "--intel-dir", str(intel_dir), "--fail-if-stale"]) == 1
    capsys.readouterr()

    # CORRUPTED -> exit 1 sempre
    store.snapshot_path.write_text("{corrupted", encoding="utf-8")
    assert cli_main(["intel-status", "--intel-dir", str(intel_dir)]) == 1
    err_out = capsys.readouterr()
    assert "CORRUPTED" in err_out.out

    # --max-age-hours inválido
    assert cli_main(["intel-status", "--max-age-hours", "0"]) == 1
    capsys.readouterr()

    # sync-intel --allow-shrink mockado
    captured_kwargs: dict[str, Any] = {}

    async def _fake_sync(**kwargs: Any) -> SyncReport:
        captured_kwargs.update(kwargs)
        return SyncReport(
            updated_at=datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            cisa_kev_count=10,
            epss_count=10,
            snapshot_path=str(store.snapshot_path),
            sha256="b" * 64,
            warnings=(),
        )

    monkeypatch.setattr(intel_feeds, "sync_threat_intel", _fake_sync)
    assert (
        cli_main(
            [
                "sync-intel",
                "--intel-dir",
                str(intel_dir),
                "--allow-shrink",
                "--format",
                "json",
            ]
        )
        == 0
    )
    sync_out = json.loads(capsys.readouterr().out)
    assert sync_out["cisa_kev_count"] == 10
    assert captured_kwargs["allow_shrink"] is True
    assert cli_main(["sync-intel", "--timeout", "0.5"]) == 1
    capsys.readouterr()


@pytest.mark.asyncio
async def test_api_intel_status_cache_and_sync_rbac_errors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    intel_endpoint._clear_status_cache()
    intel_dir = tmp_path / "secret_dir_name"
    ThreatIntelStore(intel_dir).save_snapshot(
        kev_by_cve={"CVE-2025-55182": _make_sample_kev()},
        epss_by_cve={"CVE-2025-55182": _make_sample_epss()},
        sources=("cisa_kev", "first_epss"),
        updated_at=(datetime.now(UTC) - timedelta(hours=2)).isoformat().replace("+00:00", "Z"),
    )

    load_calls = 0
    orig_load = ThreatIntelStore.load_snapshot

    def _counting_load(self: ThreatIntelStore) -> ThreatIntelSnapshot | None:
        nonlocal load_calls
        load_calls += 1
        return orig_load(self)

    monkeypatch.setattr(ThreatIntelStore, "load_snapshot", _counting_load)

    app = create_app()
    app.dependency_overrides[get_intel_dir] = lambda: intel_dir
    app.dependency_overrides[get_intel_max_age_hours] = lambda: 48
    app.dependency_overrides[get_intel_sync_dispatcher] = lambda: (lambda: "task-intel-123")

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        unauth = await client.get("/api/v1/intel/status")
        assert unauth.status_code == status.HTTP_401_UNAUTHORIZED

        app.dependency_overrides[get_current_user] = lambda: _make_user(UserRole.DEVELOPER)
        dev_status = await client.get("/api/v1/intel/status")
        assert dev_status.status_code == status.HTTP_200_OK
        body = dev_status.json()
        assert body["status"] == "fresh"
        assert body["cisa_kev_count"] == 1
        assert "secret_dir_name" not in dev_status.text
        assert "snapshot_path" not in body

        # Cache hit com max_age_hours menor deve recalcular staleness sem reler disco.
        app.dependency_overrides[get_intel_max_age_hours] = lambda: 1
        stale_status = await client.get("/api/v1/intel/status")
        assert stale_status.status_code == status.HTTP_200_OK
        assert stale_status.json()["status"] == "stale"
        assert load_calls == 1

        dev_sync = await client.post("/api/v1/intel/sync")
        assert dev_sync.status_code == status.HTTP_403_FORBIDDEN

        app.dependency_overrides[get_current_user] = lambda: _make_user(UserRole.AUDITOR)
        auditor_sync = await client.post("/api/v1/intel/sync")
        assert auditor_sync.status_code == status.HTTP_403_FORBIDDEN

        app.dependency_overrides[get_current_user] = lambda: _make_user(UserRole.ADMIN)
        admin_sync = await client.post("/api/v1/intel/sync")
        assert admin_sync.status_code == status.HTTP_202_ACCEPTED
        assert admin_sync.json()["task_id"] == "task-intel-123"

        def _raise_conflict() -> str:
            raise IntelSyncAlreadyRunningError("busy")

        app.dependency_overrides[get_intel_sync_dispatcher] = lambda: _raise_conflict
        conflict = await client.post("/api/v1/intel/sync")
        assert conflict.status_code == status.HTTP_409_CONFLICT

    # Fresh app avoids rate limit counter bleed from 2/minute sync test.
    app2 = create_app()
    app2.dependency_overrides[get_current_user] = lambda: _make_user(UserRole.ADMIN)

    def _raise_broker() -> str:
        raise IntelSyncBrokerError("redis down")

    app2.dependency_overrides[get_intel_sync_dispatcher] = lambda: _raise_broker
    async with AsyncClient(
        transport=ASGITransport(app=app2),
        base_url="http://test",
    ) as client:
        # Clear limiter storage if shared on app state.
        app2.state.limiter.reset()
        unavailable = await client.post("/api/v1/intel/sync")
        assert unavailable.status_code == status.HTTP_503_SERVICE_UNAVAILABLE


def test_default_intel_sync_dispatcher_dedup_and_rollback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_redis = MagicMock()
    monkeypatch.setattr(intel_endpoint.redis.Redis, "from_url", lambda *_a, **_kw: fake_redis)

    # Lock ocupado -> IntelSyncAlreadyRunningError.
    fake_redis.set.return_value = False
    with pytest.raises(IntelSyncAlreadyRunningError):
        default_intel_sync_dispatcher()
    fake_redis.close.assert_called()

    # Falha no broker -> libera lock via Lua e levanta IntelSyncBrokerError.
    fake_redis.reset_mock()
    fake_redis.set.return_value = True
    monkeypatch.setattr(
        "secsentinel.worker.tasks.sync_threat_intel_task.delay",
        MagicMock(side_effect=KombuError("broker down")),
    )
    with pytest.raises(IntelSyncBrokerError):
        default_intel_sync_dispatcher()
    fake_redis.eval.assert_called_once()
    fake_redis.close.assert_called_once()


@pytest.mark.asyncio
async def test_scan_service_enriches_with_intel_dir(tmp_path: Path) -> None:
    intel_dir = tmp_path / "intel"
    ThreatIntelStore(intel_dir).save_snapshot(
        kev_by_cve={"CVE-2025-99999": _make_sample_kev("CVE-2025-99999")},
        epss_by_cve={"CVE-2025-99999": _make_sample_epss("CVE-2025-99999", epss=0.92)},
        sources=("cisa_kev", "first_epss"),
    )

    scan = Scan(
        id=uuid4(),
        target="https://api.example.com",
        scan_type=ScanType.API_AUDIT,
        status=ScanStatus.PENDING,
        triggered_by_id=uuid4(),
        risk_score=0.0,
    )
    repo = AsyncMock()
    repo.get_by_id.return_value = scan
    repo.mark_running.return_value = scan
    captured: dict[str, Any] = {}

    async def _complete(**kwargs: Any) -> Scan:
        captured.update(kwargs)
        return scan

    repo.complete_scan_with_findings.side_effect = _complete

    prober = AsyncMock()
    prober.probe_endpoint.return_value = [
        _make_raw_finding(
            category=ScannerCategory.DAST,
            title="Exposure CVE-2025-99999",
            cvss_score=5.0,
        )
    ]

    service = ScanService(scan_repo=repo, intel_dir=intel_dir)
    await service.execute_scan_pipeline(scan.id, dast_prober=prober)
    assert captured["risk_score"] >= 9.0
    assert captured["raw_findings"][0].in_cisa_kev is True
    assert captured["raw_findings"][0].epss_score == 0.92


def test_celery_beat_and_task_lifecycle(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    assert celery_app.conf.task_serializer == "json"
    assert celery_app.conf.accept_content == ["json"]
    assert celery_app.conf.result_serializer == "json"
    assert celery_app.conf.result_expires == 300
    assert "secsentinel-sync-threat-intel" in celery_app.conf.beat_schedule
    entry = celery_app.conf.beat_schedule["secsentinel-sync-threat-intel"]
    assert entry["task"] == "secsentinel.sync_threat_intel"
    assert sync_threat_intel_task.ignore_result is True
    assert sync_threat_intel_task.soft_time_limit == 120
    assert sync_threat_intel_task.time_limit == 150

    released: list[str] = []
    monkeypatch.setattr(
        "secsentinel.worker.tasks._release_redis_sync_lock",
        lambda tok: released.append(tok),
    )

    async def _fake_sync(**_kwargs: Any) -> SyncReport:
        return SyncReport(
            updated_at="2026-12-24T12:00:00Z",
            cisa_kev_count=5,
            epss_count=5,
            snapshot_path=str(tmp_path / "should_not_leak.json"),
            sha256="c" * 64,
            warnings=("aviso sintético",),
        )

    monkeypatch.setattr("secsentinel.worker.tasks.sync_threat_intel", _fake_sync)
    result = sync_threat_intel_task.run(include_epss=True, lock_token="tok-1")
    assert "snapshot_path" not in result
    assert result["cisa_kev_count"] == 5
    assert result["warnings"] == ["aviso sintético"]
    assert released == ["tok-1"]

    async def _locked_sync(**_kwargs: Any) -> SyncReport:
        raise ThreatIntelSyncLockedError("busy")

    monkeypatch.setattr("secsentinel.worker.tasks.sync_threat_intel", _locked_sync)
    skipped = sync_threat_intel_task.run(include_epss=True, lock_token="tok-2")
    assert skipped == {"status": "skipped", "reason": "sync_already_running"}
    assert released == ["tok-1", "tok-2"]

    async def _boom_sync(**_kwargs: Any) -> SyncReport:
        raise ThreatIntelSyncError("internal detail")

    monkeypatch.setattr("secsentinel.worker.tasks.sync_threat_intel", _boom_sync)
    with pytest.raises(RuntimeError, match="Falha ao sincronizar"):
        sync_threat_intel_task.run(include_epss=True, lock_token="tok-3")
    assert released == ["tok-1", "tok-2", "tok-3"]


def test_config_intel_validators(tmp_path: Path) -> None:
    base_kwargs: dict[str, Any] = {
        "_env_file": None,
        "ENVIRONMENT": "testing",
        "JWT_SECRET_KEY": SecretStr("a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6"),
        "POSTGRES_USER": "u",
        "POSTGRES_PASSWORD": SecretStr("p"),
        "POSTGRES_DB": "d",
    }
    with pytest.raises(ValueError, match="THREAT_INTEL_SYNC_INTERVAL_HOURS"):
        Settings(**base_kwargs, THREAT_INTEL_SYNC_INTERVAL_HOURS=0)
    with pytest.raises(ValueError, match="absoluto"):
        Settings(**base_kwargs, SECSENTINEL_INTEL_DIR="relative/dir")
    with pytest.raises(ValueError, match="nulos"):
        Settings(**base_kwargs, SECSENTINEL_INTEL_DIR=f"{tmp_path}\x00bad")
    cfg = Settings(**base_kwargs, SECSENTINEL_INTEL_DIR=str(tmp_path))
    assert cfg.SECSENTINEL_INTEL_DIR == str(tmp_path)


def test_docker_compose_beat_hardening_and_mounts() -> None:
    compose = yaml.safe_load((REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    assert "inteldata" in compose["volumes"]
    assert "beatdata" in compose["volumes"]

    api_vols = compose["services"]["api"]["volumes"]
    worker_vols = compose["services"]["worker"]["volumes"]
    assert any(v.endswith("/var/lib/secsentinel/intel:ro") for v in api_vols)
    assert any(v.endswith("/var/lib/secsentinel/intel") for v in worker_vols)

    beat = compose["services"]["beat"]
    assert beat["read_only"] is True
    assert "ALL" in beat["cap_drop"]
    assert "no-new-privileges:true" in beat["security_opt"]
    assert "--schedule=/var/lib/secsentinel/beat/celerybeat-schedule" in beat["command"]
    assert any(v.endswith("/var/lib/secsentinel/beat") for v in beat["volumes"])
    assert "SECSENTINEL_INTEL_DIR" not in beat["environment"]
    assert "healthcheck" in beat

    for svc_name in ("migrations", "api", "worker", "beat"):
        tmpfs_entries = compose["services"][svc_name]["tmpfs"]
        assert any(
            "noexec" in entry and "nosuid" in entry and "nodev" in entry and "size=64m" in entry
            for entry in tmpfs_entries
        ), f"tmpfs não endurecido em {svc_name}"


def test_pure_domain_modules_have_no_framework_imports() -> None:
    forbidden = ("fastapi", "sqlalchemy", "redis", "secsentinel.core.config")
    for pkg in ("intel", "scanners"):
        for py_file in (REPO_ROOT / "src" / "secsentinel" / pkg).rglob("*.py"):
            tree = ast.parse(py_file.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        assert not alias.name.startswith(forbidden), (
                            f"{py_file} importa {alias.name}"
                        )
                elif isinstance(node, ast.ImportFrom) and node.module:
                    assert not node.module.startswith(forbidden), (
                        f"{py_file} importa {node.module}"
                    )
