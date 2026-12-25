"""Testes unitários e de segurança da Onda 7 + remediações RT-01..RT-11."""

from __future__ import annotations

import ast
import asyncio
import gzip
import hashlib
import importlib.util
import io
import json
import os
import stat
import subprocess
import sys
import tarfile
import unicodedata
import zipfile
from collections.abc import AsyncIterator, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import httpx
import pytest
import sqlalchemy as sa
from alembic.migration import MigrationContext
from alembic.operations import Operations
from fastapi import status
from httpx import ASGITransport, AsyncClient
from sqlalchemy.dialects import postgresql

from secsentinel.api.deps import get_current_user
from secsentinel.api.v1.endpoints import submissions as submissions_endpoint
from secsentinel.api.v1.endpoints.intel import get_intel_dir
from secsentinel.api.v1.endpoints.submissions import get_dast_prober, get_scan_repo
from secsentinel.cli import main as cli_main
from secsentinel.core.security import hash_password
from secsentinel.intel.store import EPSSEntry, KEVEntry, ThreatIntelStore
from secsentinel.main import create_app
from secsentinel.models.finding import Finding, ScannerCategory, SeverityLevel
from secsentinel.models.scan import Scan, ScanStatus, ScanType
from secsentinel.models.user import User, UserRole
from secsentinel.repositories.scan_repo import ScanRepository, _serialize_cve_ids, parse_cve_ids
from secsentinel.scanners.base import RawFinding
from secsentinel.scanners.dast.engine import SSRFResolutionError
from secsentinel.scanners.local_scanner import decode_text_bytes, is_eligible_artifact_file
from secsentinel.schemas.scan import FindingRead
from secsentinel.services.risk_engine import PriorityTier, SecurityVerdict
from secsentinel.services.scan_service import ScanService
from secsentinel.submissions import archive as archive_mod
from secsentinel.submissions.archive import (
    MAX_ARCHIVE_FILES,
    MAX_UPLOAD_BYTES,
    ArchiveBombError,
    ArchiveSecurityError,
    ArtifactKind,
    ArtifactValidationError,
    compute_file_dedup_key,
    compute_sha256_bytes,
    compute_url_dedup_key,
    compute_url_sha256,
    consume_safe_archive_members,
    detect_artifact_kind,
    iter_safe_archive_members,
    sanitize_artifact_name,
    sanitize_member_path,
)
from secsentinel.submissions.engine import (
    RULESET_VERSION,
    ArtifactScanResult,
    format_submission_json,
    format_submission_text,
    scan_artifact_bytes,
    scan_local_path_as_artifact,
    scan_url_submission,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


def _make_zip(
    entries: list[tuple[str, bytes, int, int]],
    *,
    compress_type: int = zipfile.ZIP_DEFLATED,
) -> bytes:
    """Cria ZIP em memória a partir de (nome, conteúdo, flag_bits, external_attr)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=compress_type) as zf:
        for name, content, flag_bits, external_attr in entries:
            info = zipfile.ZipInfo(name)
            info.compress_type = compress_type
            info.flag_bits = flag_bits
            info.external_attr = external_attr
            zf.writestr(info, content)
    return buf.getvalue()


def _patch_zip_flag_bits(data: bytes, mask: int) -> bytes:
    """Ativa bits específicos de `flag_bits` nos cabeçalhos local e central de um ZIP."""
    buf = bytearray(data)
    local_idx = buf.find(b"PK\x03\x04")
    assert local_idx >= 0
    buf[local_idx + 6] |= mask & 0xFF
    cd_idx = buf.find(b"PK\x01\x02")
    assert cd_idx >= 0
    buf[cd_idx + 8] |= mask & 0xFF
    return bytes(buf)


def _patch_zip_sizes(
    data: bytes, *, file_size: int | None = None, compress_size: int | None = None
) -> bytes:
    """Sobrescreve tamanhos no primeiro cabeçalho local e central de um ZIP sintético."""
    buf = bytearray(data)
    local_idx = buf.find(b"PK\x03\x04")
    cd_idx = buf.find(b"PK\x01\x02")
    assert local_idx >= 0 and cd_idx >= 0
    if compress_size is not None:
        raw_c = compress_size.to_bytes(4, "little")
        buf[local_idx + 18 : local_idx + 22] = raw_c
        buf[cd_idx + 20 : cd_idx + 24] = raw_c
    if file_size is not None:
        raw_f = file_size.to_bytes(4, "little")
        buf[local_idx + 22 : local_idx + 26] = raw_f
        buf[cd_idx + 24 : cd_idx + 28] = raw_f
    return bytes(buf)


def _finalize_tar_header(header: bytearray) -> bytes:
    header[148:156] = b" " * 8
    chksum = sum(header)
    header[148:156] = f"{chksum:06o}\x00 ".encode("ascii")
    return bytes(header)


def _make_raw_tar_block(
    name: bytes,
    size_field: bytes,
    typeflag: bytes,
    *,
    magic: bytes = b"ustar\x00",
) -> bytes:
    hdr = bytearray(512)
    hdr[0 : len(name)] = name
    hdr[100:108] = b"0000644\x00"
    hdr[108:116] = b"0000000\x00"
    hdr[116:124] = b"0000000\x00"
    hdr[124:136] = size_field
    hdr[136:148] = b"00000000000\x00"
    hdr[156:157] = typeflag
    hdr[257:263] = magic
    hdr[263:265] = b"00"
    return _finalize_tar_header(hdr)


def _make_tar_bytes(
    entries: list[tuple[str, bytes, bytes, str]],
    *,
    gzipped: bool = False,
) -> bytes:
    """Cria TAR/TAR.GZ em memória a partir de (nome, conteúdo, tar_type, linkname)."""
    raw_buf = io.BytesIO()
    with tarfile.open(fileobj=raw_buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for name, content, tar_type, linkname in entries:
            info = tarfile.TarInfo(name=name)
            info.type = tar_type
            info.linkname = linkname
            if tar_type == tarfile.REGTYPE:
                info.size = len(content)
                tf.addfile(info, io.BytesIO(content))
            else:
                info.size = 0
                tf.addfile(info)
    tar_data = raw_buf.getvalue()
    if gzipped:
        return gzip.compress(tar_data)
    return tar_data


def _make_user(role: UserRole = UserRole.DEVELOPER, email: str = "dev@secsentinel.io") -> User:
    return User(
        id=uuid4(),
        email=email,
        hashed_password=hash_password("StrongPass#2026!"),
        role=role,
        is_active=True,
    )


def _load_migration_module(filename: str) -> Any:
    path = REPO_ROOT / "alembic" / "versions" / filename
    spec = importlib.util.spec_from_file_location("migration_under_test", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _InMemorySubmissionRepo(ScanRepository):
    """Repositório em memória com suporte completo a dedup_key e metadados KEV/EPSS."""

    def __init__(self) -> None:
        self.scans: dict[UUID, Scan] = {}
        self.release_calls = 0
        self._seq = 0

    async def release_connection(self) -> None:
        self.release_calls += 1

    async def create(
        self,
        target: str,
        scan_type: ScanType,
        triggered_by_id: UUID,
        *,
        artifact_sha256: str | None = None,
        artifact_kind: str | None = None,
        ruleset_version: str | None = None,
        dedup_key: str | None = None,
    ) -> Scan:
        self._seq += 1
        ts = datetime(2026, 12, 25, 12, 0, 0, tzinfo=UTC) + timedelta(seconds=self._seq)
        scan = Scan(
            id=uuid4(),
            target=target,
            scan_type=scan_type,
            status=ScanStatus.PENDING,
            triggered_by_id=triggered_by_id,
            risk_score=0.0,
            artifact_sha256=artifact_sha256.lower() if artifact_sha256 else None,
            artifact_kind=artifact_kind,
            ruleset_version=ruleset_version,
            dedup_key=dedup_key.lower() if dedup_key else None,
            created_at=ts,
            updated_at=ts,
            findings=[],
        )
        self.scans[scan.id] = scan
        return scan

    async def complete_scan_with_findings(
        self,
        scan: Scan,
        raw_findings: Sequence[RawFinding],
        risk_score: float,
        *,
        intel_sha256: str | None = None,
        files_scanned: int | None = None,
        files_skipped: int | None = None,
        size_bytes: int | None = None,
    ) -> Scan:
        scan.status = ScanStatus.COMPLETED
        scan.risk_score = risk_score
        scan.intel_sha256 = intel_sha256.lower() if intel_sha256 else None
        scan.files_scanned = files_scanned
        scan.files_skipped = files_skipped
        scan.size_bytes = size_bytes
        scan.findings = [
            Finding(
                id=uuid4(),
                scan_id=scan.id,
                category=raw.category,
                severity=raw.severity,
                cvss_score=raw.cvss_score,
                title=raw.title,
                description=raw.description,
                file_path=raw.file_path,
                line_number=raw.line_number,
                cwe_id=raw.cwe_id,
                owasp_category=raw.owasp_category,
                remediation=raw.remediation,
                in_cisa_kev=raw.in_cisa_kev is True,
                epss_score=raw.epss_score,
                cve_ids=_serialize_cve_ids(raw.cve_ids),
                cvss_vector=raw.cvss_vector,
            )
            for raw in raw_findings
        ]
        return scan

    async def get_latest_completed_by_sha256(
        self,
        sha256: str,
        *,
        triggered_by_id: UUID | None = None,
        ruleset_version: str | None = None,
        scan_type: ScanType | None = None,
        artifact_kind: str | None = None,
        dedup_key: str | None = None,
    ) -> Scan | None:
        target_sha = sha256.lower()
        target_dedup = dedup_key.lower() if dedup_key else None
        candidates = [
            s
            for s in self.scans.values()
            if s.artifact_sha256 == target_sha
            and s.status == ScanStatus.COMPLETED
            and (triggered_by_id is None or s.triggered_by_id == triggered_by_id)
            and (ruleset_version is None or s.ruleset_version == ruleset_version)
            and (scan_type is None or s.scan_type == scan_type)
            and (artifact_kind is None or s.artifact_kind == artifact_kind)
            and (target_dedup is None or s.dedup_key == target_dedup)
        ]
        if not candidates:
            return None
        candidates.sort(key=lambda s: s.created_at, reverse=True)
        return candidates[0]


def test_magic_byte_detection_sanitization_and_dedup_keys() -> None:
    zip_bytes = _make_zip([("app.py", b"x = 1\n", 0, 0)])
    tar_bytes = _make_tar_bytes([("app.py", b"x = 1\n", tarfile.REGTYPE, "")])
    targz_bytes = _make_tar_bytes([("app.py", b"x = 1\n", tarfile.REGTYPE, "")], gzipped=True)

    # Magic bytes prevalecem sobre extensões enganosas; 'ustar' sem checksum válido vira FILE.
    assert detect_artifact_kind(zip_bytes, "notes.txt") == ArtifactKind.ZIP
    assert detect_artifact_kind(tar_bytes, "notes.txt") == ArtifactKind.TAR
    assert detect_artifact_kind(targz_bytes, "notes.txt") == ArtifactKind.TAR_GZ
    assert detect_artifact_kind(b"PK\x05\x06" + b"\x00" * 18, "empty.bin") == ArtifactKind.ZIP
    assert detect_artifact_kind(b"print('ok')\n", "fake.zip") == ArtifactKind.FILE
    fake_ustar = b"A" * 257 + b"ustar\x00" + b"B" * 249
    assert detect_artifact_kind(fake_ustar, "fake.tar") == ArtifactKind.FILE

    # RT-02: sanitização preserva GHA paths e extensões sem `...[truncated]`.
    assert sanitize_artifact_name(r"C:\evil\path\sample.zip") == "sample.zip"
    assert sanitize_artifact_name("../../dir/sub/\x1b[31mapp.py\r\n") == "app.py"
    assert sanitize_artifact_name("app.py. ") == "app.py"
    assert sanitize_artifact_name("..") == "artifact"
    assert sanitize_artifact_name(None) == "artifact"
    assert (
        sanitize_artifact_name("/opt/repo/.github/workflows/ci.yml") == ".github/workflows/ci.yml"
    )
    assert (
        sanitize_artifact_name(r"C:\repo\.github\actions\deploy\action.yaml")
        == ".github/actions/deploy/action.yaml"
    )
    long_py = sanitize_artifact_name("a" * 180 + ".py")
    assert len(long_py) <= 128
    assert long_py.endswith(".py")
    assert "truncated" not in long_py

    # RT-01: dedup keys vinculam tipo/nome(FILE)/ruleset e probe_discovery(URL).
    sha = "a" * 64
    assert compute_file_dedup_key(sha, ArtifactKind.FILE, "a.py", RULESET_VERSION) != (
        compute_file_dedup_key(sha, ArtifactKind.FILE, "b.py", RULESET_VERSION)
    )
    assert compute_file_dedup_key(sha, ArtifactKind.ZIP, "one.zip", RULESET_VERSION) == (
        compute_file_dedup_key(sha, ArtifactKind.ZIP, "two.zip", RULESET_VERSION)
    )
    assert compute_file_dedup_key(sha, ArtifactKind.FILE, "a.py", RULESET_VERSION) != (
        compute_file_dedup_key(sha, ArtifactKind.FILE, "a.py", "other-ruleset")
    )

    h1 = compute_url_sha256("HTTPS://Example.COM:443/api/v1?b=2#frag1")
    h2 = compute_url_sha256("https://example.com/api/v1?b=2#frag2")
    h3 = compute_url_sha256("https://example.com:8443/api/v1?b=2")
    assert h1 == h2
    assert h1 != h3
    assert compute_url_dedup_key(h1, probe_discovery=True, ruleset_version=RULESET_VERSION) != (
        compute_url_dedup_key(h1, probe_discovery=False, ruleset_version=RULESET_VERSION)
    )


def test_zero_disk_archive_scan_intel_and_output_sanitization(tmp_path: Path) -> None:
    intel_dir = tmp_path / "intel"
    ThreatIntelStore(intel_dir).save_snapshot(
        kev_by_cve={
            "CVE-2026-9202": KEVEntry(
                cve_id="CVE-2026-9202",
                vendor="Langflow",
                product="Langflow",
                date_added="2026-03-01",
                known_ransomware_use=False,
            )
        },
        epss_by_cve={"CVE-2026-9202": EPSSEntry(cve_id="CVE-2026-9202", epss=0.96)},
        sources=("cisa_kev", "first_epss"),
    )

    work_dir = tmp_path / "cwd"
    work_dir.mkdir()
    tar_gz_bytes = _make_tar_bytes(
        [
            ("./", b"", tarfile.DIRTYPE, ""),
            ("./app.py", b"eval(user_input)\n", tarfile.REGTYPE, ""),
            ("./requirements.txt", b"langflow==1.0.0\n", tarfile.REGTYPE, ""),
            ("./nested.zip", b"not-scanned", tarfile.REGTYPE, ""),
            ("./image.png", b"\x89PNG\r\n\x1a\n\x00\x00", tarfile.REGTYPE, ""),
        ],
        gzipped=True,
    )

    fixed_sha = "b" * 64
    result = scan_artifact_bytes(
        tar_gz_bytes,
        "bundle.tar.gz",
        intel_dir=intel_dir,
        precomputed_sha256=fixed_sha,
    )
    assert result.sha256 == fixed_sha
    assert result.artifact_kind == ArtifactKind.TAR_GZ
    assert result.files_scanned == 2
    assert result.files_skipped == 2
    assert result.ruleset_version == RULESET_VERSION
    assert result.intel_sha256 is not None
    assert result.assessment.verdict == SecurityVerdict.BLOCK
    assert result.assessment.priority_tier == PriorityTier.IMMEDIATE_KEV
    assert result.assessment.kev_findings_count >= 1
    assert result.assessment.max_epss_score == 0.96
    assert list(work_dir.iterdir()) == []

    # RT-08: aviso de cobertura zero + sanitização ANSI/controles no JSON.
    only_bin_zip = _make_zip([("blob.png", b"\x89PNG\x00", 0, 0)])
    empty_cov = scan_artifact_bytes(only_bin_zip, "imgs.zip", use_intel=False)
    assert empty_cov.files_scanned == 0 and empty_cov.files_skipped == 1
    assert "nenhum arquivo elegível" in format_submission_text(empty_cov)

    dirty_result = ArtifactScanResult(
        sha256="c" * 64,
        artifact_name="\x1b[31mdirty.py",
        artifact_kind=ArtifactKind.FILE,
        size_bytes=10,
        files_scanned=1,
        files_skipped=0,
        ruleset_version=RULESET_VERSION,
        intel_sha256=None,
        assessment=empty_cov.assessment,
        findings=[
            RawFinding(
                category=ScannerCategory.SAST,
                severity=SeverityLevel.LOW,
                cvss_score=3.0,
                title="\x1b[31mTitle\r\n",
                description="Desc\x1b[0m",
                remediation="Fix\x1b[0m",
                file_path="a\x1b[32m.py\n",
                line_number=1,
                cwe_id="CWE-1\r\n",
                owasp_category="A01\r\n",
                cve_ids=("CVE-2026-0001\x1b[31m",),
            )
        ],
    )
    parsed = json.loads(format_submission_json(dirty_result, cache_hit=True))
    f0 = parsed["findings"][0]
    assert "\x1b" not in f0["title"] and "\r" not in f0["title"]
    assert "\x1b" not in f0["file_path"] and "\n" not in f0["file_path"]
    assert "\x1b" not in f0["description"] and "\x1b" not in f0["remediation"]
    assert "\r" not in f0["cwe_id"] and "\r" not in f0["owasp_category"]
    assert f0["cve_ids"] == ["CVE-2026-0001"]


def test_single_file_gha_local_path_and_binary_rejection(tmp_path: Path) -> None:
    res = scan_artifact_bytes(b"eval(data)\n", "snippet.py", use_intel=False)
    assert res.artifact_kind == ArtifactKind.FILE
    assert res.files_scanned == 1
    assert any("SAST-EXEC-001" in f.title for f in res.findings)

    utf16_bytes = "x = 1\n".encode("utf-16")
    assert scan_artifact_bytes(utf16_bytes, "bom.py", use_intel=False).files_scanned == 1

    # RT-02: caminho local `.github/workflows/ci.yml` preservado para SupplyChainScanner.
    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    wf_file = wf_dir / "ci.yml"
    wf_file.write_text(
        "name: CI\non: push\npermissions: write-all\njobs:\n  t:\n"
        "    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n",
        encoding="utf-8",
    )
    wf_res = scan_local_path_as_artifact(wf_file, use_intel=False)
    assert wf_res.artifact_name == ".github/workflows/ci.yml"
    assert any("SCA-GHA-" in f.title for f in wf_res.findings)

    # RT-08: byte nulo no caminho local é rejeitado.
    with pytest.raises(ArtifactValidationError):
        scan_local_path_as_artifact(Path("bad\x00.py"), use_intel=False)

    for bad_bytes in (
        b"",
        b"\x7fELF\x02\x01\x01\x00",
        b"MZ\x90\x00binary",
        b"\xfe\xed\xfa\xcepayload",
        b"\xcf\xfa\xed\xfepayload",
        b"abc\x00def",
        b"\x80\x81\x82\x83",
        b"a" * (512 * 1024 + 1),
    ):
        with pytest.raises(ArtifactValidationError):
            scan_artifact_bytes(bad_bytes, "sample.bin", use_intel=False)

    with pytest.raises(ArtifactValidationError):
        scan_artifact_bytes(b"x" * (MAX_UPLOAD_BYTES + 1), "big.bin", use_intel=False)

    with pytest.raises(ArtifactValidationError):
        scan_local_path_as_artifact(tmp_path, use_intel=False)

    sample_file = tmp_path / "sample.py"
    sample_file.write_text("eval(cmd)\n", encoding="utf-8")
    link_path = tmp_path / "link.py"
    try:
        os.symlink(sample_file, link_path)
    except (OSError, NotImplementedError):
        return
    with pytest.raises(ArtifactValidationError):
        scan_local_path_as_artifact(link_path, use_intel=False)


@pytest.mark.parametrize(
    "bad_member",
    [
        "",
        "../evil.py",
        "a/../../evil.py",
        "/etc/passwd",
        "\\windows\\system32\\cmd.exe",
        "dir\\sub.py",
        "C:/evil.py",
        "a\x00b.py",
        "a\nb.py",
        "a\u202eb.py",
        "foo.py:stream",
        "app.py ",
        "app.py.",
        "a" * 513,
        "/".join(f"d{i}" for i in range(21)) + "/f.py",
        ".",
        "./",
    ],
)
def test_sanitize_member_path_rejects_traversal_controls_and_win_tricks(bad_member: str) -> None:
    with pytest.raises(ArchiveSecurityError):
        sanitize_member_path(bad_member)


def test_archive_security_guards_zip_and_tar_rt04_rt09_rt10() -> None:
    zip_slip = _make_zip([("../escape.py", b"x=1\n", 0, 0)])
    zip_sym = _make_zip([("link.py", b"target", 0, (stat.S_IFLNK | 0o777) << 16)])
    zip_fifo = _make_zip([("pipe", b"", 0, (stat.S_IFIFO | 0o600) << 16)])
    zip_dev = _make_zip([("dev", b"", 0, (stat.S_IFCHR | 0o600) << 16)])
    zip_reparse = _make_zip([("reparse.py", b"x=1\n", 0, 0x0400)])
    zip_enc = _patch_zip_flag_bits(_make_zip([("secret.py", b"x=1\n", 0, 0)]), 0x01)
    zip_strong_enc = _patch_zip_flag_bits(_make_zip([("secret.py", b"x=1\n", 0, 0)]), 0x40)
    zip_bzip2 = _make_zip([("a.py", b"x=1\n", 0, 0)], compress_type=zipfile.ZIP_BZIP2)
    zip_zero_comp = _patch_zip_sizes(_make_zip([("a.py", b"x=1\n", 0, 0)]), compress_size=0)
    zip_spoof_small = _patch_zip_sizes(
        _make_zip([("a.py", b"a" * 200, 0, 0)]),
        file_size=10,
    )
    zip_dup_case = _make_zip([("App.py", b"x=1\n", 0, 0), ("app.py", b"eval(a)\n", 0, 0)])
    nfc_name = unicodedata.normalize("NFC", "caf\u00e9.py")
    nfd_name = unicodedata.normalize("NFD", "caf\u00e9.py")
    zip_dup_unicode = _make_zip([(nfc_name, b"x=1\n", 0, 0), (nfd_name, b"eval(a)\n", 0, 0)])

    for bad_zip, exc_cls in (
        (zip_slip, ArchiveSecurityError),
        (zip_sym, ArchiveSecurityError),
        (zip_fifo, ArchiveSecurityError),
        (zip_dev, ArchiveSecurityError),
        (zip_reparse, ArchiveSecurityError),
        (zip_enc, ArtifactValidationError),
        (zip_strong_enc, ArtifactValidationError),
        (zip_bzip2, ArtifactValidationError),
        (zip_zero_comp, ArchiveBombError),
        (zip_spoof_small, ArtifactValidationError),
        (zip_dup_case, ArchiveSecurityError),
        (zip_dup_unicode, ArchiveSecurityError),
        (b"PK\x03\x04corrupted", ArtifactValidationError),
    ):
        with pytest.raises(exc_cls):
            scan_artifact_bytes(bad_zip, "bad.zip", use_intel=False)

    # TAR: symlink, hardlink, FIFO, device, dir traversal, NFC/NFD dup, sparse, PAX global.
    tar_sym = _make_tar_bytes([("lnk", b"", tarfile.SYMTYPE, "/etc/passwd")])
    tar_lnk = _make_tar_bytes([("hlnk", b"", tarfile.LNKTYPE, "app.py")])
    tar_fifo = _make_tar_bytes([("fifo", b"", tarfile.FIFOTYPE, "")])
    tar_dev = _make_tar_bytes([("chr", b"", tarfile.CHRTYPE, "")])
    tar_dir_slip = _make_tar_bytes([("../bad/", b"", tarfile.DIRTYPE, "")])
    tar_dup = _make_tar_bytes(
        [
            (nfc_name, b"x=1\n", tarfile.REGTYPE, ""),
            (nfd_name, b"eval(x)\n", tarfile.REGTYPE, ""),
        ]
    )
    tar_sparse = _make_raw_tar_block(b"s.py", b"00000000000\x00", b"S") + (b"\x00" * 1024)
    pax_payload = b"11 k=value\n"
    pax_padded = pax_payload + b"\x00" * (512 - len(pax_payload))
    pax_hdr = _make_raw_tar_block(b"PaxHeader", f"{len(pax_payload):011o}\x00".encode(), b"g")
    tar_two_pax_g = pax_hdr + pax_padded + pax_hdr + pax_padded + (b"\x00" * 1024)
    tar_neg_b256 = (
        _make_raw_tar_block(b"neg.py", b"\xff" + b"\x00" * 11, b"0") + (b"\x00" * 1024)
    )
    tar_bad_chk = bytearray(_make_raw_tar_block(b"a.py", b"00000000000\x00", b"0"))
    tar_bad_chk[148:156] = b"000000\x00 "
    tar_bad_chk_bytes = bytes(tar_bad_chk) + (b"\x00" * 1024)
    raw_gz = gzip.compress(b"not a tar archive")
    trailing_gz = _make_tar_bytes(
        [("a.py", b"x=1\n", tarfile.REGTYPE, "")], gzipped=True
    ) + b"GARBAGE"

    for bad_tar, exc_cls in (
        (tar_sym, ArchiveSecurityError),
        (tar_lnk, ArchiveSecurityError),
        (tar_fifo, ArchiveSecurityError),
        (tar_dev, ArchiveSecurityError),
        (tar_dir_slip, ArchiveSecurityError),
        (tar_dup, ArchiveSecurityError),
        (tar_sparse, ArchiveSecurityError),
        (tar_two_pax_g, ArchiveBombError),
        (tar_neg_b256, ArchiveBombError),
        (raw_gz, ArtifactValidationError),
        (trailing_gz, ArtifactValidationError),
    ):
        with pytest.raises(exc_cls):
            scan_artifact_bytes(bad_tar, "bad.tar", use_intel=False)

    # Checksum TAR corrompido é detectado como FILE (não como TAR válido) ou rejeitado direto.
    assert detect_artifact_kind(tar_bad_chk_bytes) == ArtifactKind.FILE
    with pytest.raises(ArtifactValidationError):
        iter_safe_archive_members(
            tar_bad_chk_bytes,
            ArtifactKind.TAR,
            is_eligible_fn=is_eligible_artifact_file,
            decode_text_fn=decode_text_bytes,
        )


def test_archive_bombs_per_member_gzip_and_streaming_callback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Zip-Bomb real: 4 arquivos .py de 400 KiB de zeros (~1.6 MiB, razão global > 50).
    zero_block = b" " * (400 * 1024)
    zip_bomb = _make_zip([(f"f{i}.py", zero_block, 0, 0) for i in range(4)])
    with pytest.raises(ArchiveBombError):
        scan_artifact_bytes(zip_bomb, "bomb.zip", use_intel=False)

    # RT-04: membro ZIP individual com razão > 100:1 acima de 64 KiB mesmo em ZIP preenchido.
    padded_zip = _make_zip(
        [
            ("bomb.py", b" " * (100 * 1024), 0, 0),
            ("pad.bin", os.urandom(20_000), 0, 0),
        ]
    )
    with pytest.raises(ArchiveBombError):
        scan_artifact_bytes(padded_zip, "padded_bomb.zip", use_intel=False)

    # Gzip-Bomb concatenado: membro pequeno de bomba seguido de bloco aleatório.
    bomb_member = gzip.compress(b"\x00" * (128 * 1024))
    pad_member = gzip.compress(os.urandom(32_000))
    with pytest.raises(ArchiveBombError):
        scan_artifact_bytes(bomb_member + pad_member, "concat_bomb.tar.gz", use_intel=False)

    # Mais de 16 membros gzip concatenados -> ArchiveBombError.
    too_many_gz = b"".join(gzip.compress(b"x") for _ in range(17))
    with pytest.raises(ArchiveBombError):
        scan_artifact_bytes(too_many_gz, "many.tar.gz", use_intel=False)

    # Excesso de membros em ZIP e TAR.
    many_zip = _make_zip([(f"f{i}.py", b"x=1\n", 0, 0) for i in range(MAX_ARCHIVE_FILES + 1)])
    with pytest.raises(ArchiveBombError):
        scan_artifact_bytes(many_zip, "many.zip", use_intel=False)

    many_tar = _make_tar_bytes(
        [(f"f{i}.py", b"x=1\n", tarfile.REGTYPE, "") for i in range(MAX_ARCHIVE_FILES + 1)]
    )
    with pytest.raises(ArchiveBombError):
        scan_artifact_bytes(many_tar, "many.tar", use_intel=False)

    # Streaming callback processa membro a membro.
    seen: list[str] = []
    ok_zip = _make_zip([("a.py", b"x=1\n", 0, 0), ("b.bin", b"\x00", 0, 0)])
    scanned, skipped = consume_safe_archive_members(
        ok_zip,
        ArtifactKind.ZIP,
        is_eligible_fn=is_eligible_artifact_file,
        decode_text_fn=decode_text_bytes,
        on_member=lambda p, _t: seen.append(p),
    )
    assert seen == ["a.py"] and scanned == 1 and skipped == 1

    # Cabeçalho de tamanho declarado maior que MAX_EXTRACTED_BYTES.
    monkeypatch.setattr(archive_mod, "MAX_EXTRACTED_BYTES", 2048)
    big_declared_tar = _make_tar_bytes([("big.bin", b"a" * 4096, tarfile.REGTYPE, "")])
    with pytest.raises(ArchiveBombError):
        iter_safe_archive_members(
            big_declared_tar,
            ArtifactKind.TAR,
            is_eligible_fn=is_eligible_artifact_file,
            decode_text_fn=decode_text_bytes,
        )


def test_alembic_f8a2b3c4d5e6_sqlite_fk_guard_and_pg_offline_sql(tmp_path: Path) -> None:
    db_path = tmp_path / "alembic_o7.db"
    engine = sa.create_engine(f"sqlite:///{db_path}")

    migrations = [
        _load_migration_module("6d8a16076670_initial_schema.py"),
        _load_migration_module("9c4f2a7b1e30_add_finding_taxonomy_fields.py"),
        _load_migration_module("d4e8f1a2b3c4_widen_finding_file_path.py"),
        _load_migration_module("e7f9a1b2c3d5_add_supply_chain_category.py"),
    ]
    mig_o7 = _load_migration_module("f8a2b3c4d5e6_add_artifact_submission_fields.py")

    expected_scan_cols = {
        "artifact_sha256",
        "artifact_kind",
        "ruleset_version",
        "dedup_key",
        "intel_sha256",
        "files_scanned",
        "files_skipped",
        "size_bytes",
    }
    expected_finding_cols = {"in_cisa_kev", "epss_score", "cve_ids", "cvss_vector"}

    # RT-11: com PRAGMA foreign_keys=ON via connect event dentro de transação, falha fechada.
    def _enable_sqlite_fk(dbapi_conn: Any, _rec: Any) -> None:
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    sa.event.listen(engine, "connect", _enable_sqlite_fk)
    with engine.begin() as conn:
        ctx = MigrationContext.configure(conn)
        with Operations.context(ctx):
            for mod in migrations:
                mod.upgrade()
            with pytest.raises(RuntimeError, match="PRAGMA foreign_keys=OFF"):
                mig_o7.upgrade()
    engine.dispose()

    # Fora de transação explícita (AUTOCOMMIT) com FK=ON: migra, verifica e restaura FK=ON.
    engine_auto = sa.create_engine(f"sqlite:///{db_path}", isolation_level="AUTOCOMMIT")
    sa.event.listen(engine_auto, "connect", _enable_sqlite_fk)
    with engine_auto.connect() as conn:
        ctx = MigrationContext.configure(conn)
        with Operations.context(ctx):
            mig_o7.upgrade()
        assert int(conn.execute(sa.text("PRAGMA foreign_keys")).scalar_one()) == 1

        insp = sa.inspect(conn)
        assert expected_scan_cols.issubset({c["name"] for c in insp.get_columns("scans")})
        assert expected_finding_cols.issubset({c["name"] for c in insp.get_columns("findings")})
        idx_names = {idx["name"] for idx in insp.get_indexes("scans")}
        assert {"ix_scans_artifact_sha256", "ix_scans_dedup_key"}.issubset(idx_names)

        user_id = uuid4().hex
        scan_id = uuid4().hex
        conn.execute(
            sa.text(
                "INSERT INTO users (id, email, hashed_password, role, is_active, "
                "created_at, updated_at) VALUES (:id, :e, 'h', 'DEVELOPER', 1, 'now', 'now')"
            ),
            {"id": user_id, "e": "u@secsentinel.io"},
        )
        conn.execute(
            sa.text(
                "INSERT INTO scans (id, target, scan_type, status, triggered_by_id, risk_score, "
                "artifact_sha256, artifact_kind, ruleset_version, dedup_key, intel_sha256, "
                "files_scanned, files_skipped, size_bytes, created_at, updated_at) "
                "VALUES (:id, 'artifact:a.zip', 'ARTIFACT_AUDIT', 'COMPLETED', :u, 9.0, "
                ":sha, 'zip', '0.3.0-o7', :dk, :isha, 2, 1, 100, 'now', 'now')"
            ),
            {"id": scan_id, "u": user_id, "sha": "a" * 64, "dk": "b" * 64, "isha": "c" * 64},
        )

        # Downgrade fail-closed enquanto houver ARTIFACT_AUDIT.
        ctx = MigrationContext.configure(conn)
        with Operations.context(ctx):
            with pytest.raises(RuntimeError, match="ARTIFACT_AUDIT"):
                mig_o7.downgrade()

        conn.execute(sa.text("DELETE FROM scans WHERE id = :id"), {"id": scan_id})
        ctx = MigrationContext.configure(conn)
        with Operations.context(ctx):
            mig_o7.downgrade()
        assert int(conn.execute(sa.text("PRAGMA foreign_keys")).scalar_one()) == 1

        insp_down = sa.inspect(conn)
        assert expected_scan_cols.isdisjoint({c["name"] for c in insp_down.get_columns("scans")})
        assert expected_finding_cols.isdisjoint(
            {c["name"] for c in insp_down.get_columns("findings")}
        )
    engine_auto.dispose()

    # PostgreSQL offline --sql deve gerar DO $$ ... RAISE EXCEPTION sem ';;'.
    output_buffer = io.StringIO()
    pg_ctx = MigrationContext.configure(
        dialect=postgresql.dialect(),
        opts={"as_sql": True, "output_buffer": output_buffer},
    )
    with Operations.context(pg_ctx):
        mig_o7.downgrade()
    full_sql = output_buffer.getvalue()
    assert "DO $$" in full_sql
    assert "RAISE EXCEPTION" in full_sql
    assert ";;" not in full_sql


@pytest.mark.asyncio
async def test_api_file_submission_streaming_dedup_kev_and_bola(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    intel_dir = tmp_path / "intel"
    ThreatIntelStore(intel_dir).save_snapshot(
        kev_by_cve={
            "CVE-2026-9202": KEVEntry(
                cve_id="CVE-2026-9202",
                vendor="Langflow",
                product="Langflow",
                date_added="2026-03-01",
                known_ransomware_use=False,
            )
        },
        epss_by_cve={"CVE-2026-9202": EPSSEntry(cve_id="CVE-2026-9202", epss=0.95)},
        sources=("cisa_kev", "first_epss"),
    )

    dev_a = _make_user(UserRole.DEVELOPER, "deva@secsentinel.io")
    dev_b = _make_user(UserRole.DEVELOPER, "devb@secsentinel.io")
    auditor = _make_user(UserRole.AUDITOR, "aud@secsentinel.io")
    repo = _InMemorySubmissionRepo()
    app = create_app()
    app.state.limiter.reset()
    app.dependency_overrides[get_scan_repo] = lambda: repo
    app.dependency_overrides[get_intel_dir] = lambda: intel_dir

    zip_bytes = _make_zip(
        [
            ("requirements.txt", b"langflow==1.0.0\n", 0, 0),
            ("pic.png", b"\x89PNG\x00", 0, 0),
        ]
    )
    expected_sha = hashlib.sha256(zip_bytes).hexdigest()

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        unauth = await client.post("/api/v1/submissions/file", content=zip_bytes)
        assert unauth.status_code == status.HTTP_401_UNAUTHORIZED

        app.dependency_overrides[get_current_user] = lambda: dev_a

        assert (
            await client.post(
                "/api/v1/submissions/file",
                content=b"--boundary\r\n",
                headers={"Content-Type": "multipart/form-data; boundary=boundary"},
            )
        ).status_code == status.HTTP_415_UNSUPPORTED_MEDIA_TYPE

        for bad_headers in (
            {"Content-Length": "-5"},
            {"Content-Length": "12abc"},
            [("Content-Length", "10"), ("Content-Length", "10")],
        ):
            r = await client.post(
                "/api/v1/submissions/file",
                content=zip_bytes,
                headers=bad_headers,
            )
            assert r.status_code == status.HTTP_400_BAD_REQUEST

        too_big_cl = await client.post(
            "/api/v1/submissions/file",
            content=b"x",
            headers={"Content-Length": str(MAX_UPLOAD_BYTES + 1)},
        )
        assert too_big_cl.status_code == status.HTTP_413_CONTENT_TOO_LARGE

        async def _oversized_stream() -> AsyncIterator[bytes]:
            yield b"a" * (MAX_UPLOAD_BYTES // 2)
            yield b"b" * (MAX_UPLOAD_BYTES // 2 + 1)

        too_big_stream = await client.post(
            "/api/v1/submissions/file",
            content=_oversized_stream(),
            headers={"Content-Type": "application/octet-stream"},
        )
        assert too_big_stream.status_code == status.HTTP_413_CONTENT_TOO_LARGE

        assert (
            await client.post(
                "/api/v1/submissions/file",
                content=b"",
                headers={"Content-Type": "application/octet-stream"},
            )
        ).status_code == status.HTTP_400_BAD_REQUEST

        app.state.limiter.reset()
        assert (
            await client.post(
                "/api/v1/submissions/file",
                content=b"\x7fELF\x02\x01\x01\x00",
                headers={"Content-Type": "application/octet-stream", "X-Filename": "bin"},
            )
        ).status_code == status.HTTP_422_UNPROCESSABLE_CONTENT

        first = await client.post(
            "/api/v1/submissions/file",
            content=zip_bytes,
            headers={"Content-Type": "application/octet-stream", "X-Filename": "../demo.zip"},
        )
        assert first.status_code == status.HTTP_201_CREATED
        body1 = first.json()
        assert body1["cache_hit"] is False
        assert body1["sha256"] == expected_sha
        assert body1["artifact_name"] == "demo.zip"
        assert body1["files_scanned"] == 1
        assert body1["files_skipped"] == 1
        assert body1["size_bytes"] == len(zip_bytes)
        assert body1["intel_sha256"] is not None
        assert body1["kev_findings_count"] >= 1
        assert body1["max_epss_score"] == 0.95
        assert body1["priority_tier"] == "immediate_kev"
        assert body1["risk_score"] >= 9.0
        assert repo.release_calls >= 2

        # Cache hit preserva integralmente KEV/EPSS/CVEs e metadados persistidos (RT-03).
        hit = await client.post(
            "/api/v1/submissions/file",
            content=zip_bytes,
            headers={"Content-Type": "application/octet-stream"},
        )
        assert hit.status_code == status.HTTP_200_OK
        body_hit = hit.json()
        assert body_hit["cache_hit"] is True
        assert body_hit["scan_id"] == body1["scan_id"]
        assert body_hit["kev_findings_count"] == body1["kev_findings_count"]
        assert body_hit["max_epss_score"] == 0.95
        assert body_hit["priority_tier"] == "immediate_kev"
        assert any("CVE-2026-9202" in f["cve_ids"] for f in body_hit["findings"])

        # RT-01: FILE único com mesmo conteúdo e nome diferente não colide em cache.
        f1 = await client.post(
            "/api/v1/submissions/file",
            content=b"eval(x)\n",
            headers={"Content-Type": "application/octet-stream", "X-Filename": "a.py"},
        )
        f2 = await client.post(
            "/api/v1/submissions/file",
            content=b"eval(x)\n",
            headers={"Content-Type": "application/octet-stream", "X-Filename": "b.py"},
        )
        assert f1.status_code == 201 and f2.status_code == 201
        assert f1.json()["scan_id"] != f2.json()["scan_id"]

        # RT-01: POST nunca compartilha cache entre usuários (nem mesmo para AUDITOR).
        app.dependency_overrides[get_current_user] = lambda: dev_b
        other = await client.post(
            "/api/v1/submissions/file",
            content=zip_bytes,
            headers={"Content-Type": "application/octet-stream"},
        )
        assert other.status_code == status.HTTP_201_CREATED
        assert other.json()["cache_hit"] is False

        app.dependency_overrides[get_current_user] = lambda: auditor
        aud_post = await client.post(
            "/api/v1/submissions/file",
            content=zip_bytes,
            headers={"Content-Type": "application/octet-stream"},
        )
        assert aud_post.status_code == status.HTTP_201_CREATED
        assert aud_post.json()["cache_hit"] is False

        # RT-08: coverage_warning quando nenhum membro foi elegível.
        only_bin = _make_zip([("x.png", b"\x89PNG\x00", 0, 0)])
        cov = await client.post(
            "/api/v1/submissions/file",
            content=only_bin,
            headers={"Content-Type": "application/octet-stream"},
        )
        assert cov.status_code == status.HTTP_201_CREATED
        assert cov.json()["coverage_warning"] is not None

        # RT-05: semáforo esgotado -> 503; timeout -> 504.
        app.state.limiter.reset()
        assert submissions_endpoint._FILE_SCAN_SEMAPHORE.acquire(blocking=False)
        assert submissions_endpoint._FILE_SCAN_SEMAPHORE.acquire(blocking=False)
        try:
            busy = await client.post(
                "/api/v1/submissions/file?force_rescan=true",
                content=zip_bytes,
                headers={"Content-Type": "application/octet-stream"},
            )
            assert busy.status_code == status.HTTP_503_SERVICE_UNAVAILABLE
        finally:
            submissions_endpoint._FILE_SCAN_SEMAPHORE.release()
            submissions_endpoint._FILE_SCAN_SEMAPHORE.release()

        def _slow_scan(*_a: Any, **_kw: Any) -> ArtifactScanResult:
            import time

            time.sleep(0.25)
            return scan_artifact_bytes(zip_bytes, "demo.zip", use_intel=False)

        monkeypatch.setattr(submissions_endpoint, "_FILE_SCAN_TIMEOUT_SECONDS", 0.05)
        monkeypatch.setattr(submissions_endpoint, "scan_artifact_bytes", _slow_scan)
        timed_out = await client.post(
            "/api/v1/submissions/file?force_rescan=true",
            content=zip_bytes,
            headers={"Content-Type": "application/octet-stream"},
        )
        assert timed_out.status_code == status.HTTP_504_GATEWAY_TIMEOUT


@pytest.mark.asyncio
async def test_api_url_submission_ssrf_redaction_and_hash_lookup_bola(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dev_a = _make_user(UserRole.DEVELOPER, "url_a@secsentinel.io")
    dev_b = _make_user(UserRole.DEVELOPER, "url_b@secsentinel.io")
    auditor = _make_user(UserRole.AUDITOR, "url_aud@secsentinel.io")
    repo = _InMemorySubmissionRepo()

    class _FakeProber:
        def __init__(self, exc: Exception | None = None, delay: float = 0.0) -> None:
            self._exc = exc
            self._delay = delay

        async def probe_endpoint(self, target_url: str) -> list[RawFinding]:
            if self._delay:
                await asyncio.sleep(self._delay)
            if self._exc is not None:
                raise self._exc
            return [
                RawFinding(
                    category=ScannerCategory.DAST,
                    severity=SeverityLevel.MEDIUM,
                    cvss_score=5.3,
                    title="[DAST-HDR-001] Ausência de Header HSTS",
                    description="Sem HSTS.",
                    remediation="Adicionar HSTS.",
                    file_path=target_url,
                    cwe_id="CWE-319",
                    owasp_category="A02:2025",
                )
            ]

    app = create_app()
    app.state.limiter.reset()
    app.dependency_overrides[get_scan_repo] = lambda: repo
    app.dependency_overrides[get_intel_dir] = lambda: tmp_path / "no-intel"
    app.dependency_overrides[get_dast_prober] = lambda: _FakeProber()
    app.dependency_overrides[get_current_user] = lambda: dev_a

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        for ssrf_url in (
            "http://169.254.169.254/latest/meta-data/",
            "http://127.0.0.1:8000/health",
            "http://localhost/admin",
            "file:///etc/passwd",
        ):
            r = await client.post("/api/v1/submissions/url", json={"target_url": ssrf_url})
            assert r.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
            msg = r.json()["detail"][0]["msg"]
            if ssrf_url.startswith(("http://", "https://")):
                assert "SSRF BLOCKED:" in msg
            assert "169.254.169.254" not in msg
            assert "127.0.0.1" not in msg

        first = await client.post(
            "/api/v1/submissions/url",
            json={"target_url": "https://api.example.com/v1?x=1", "probe_discovery": True},
        )
        assert first.status_code == status.HTTP_201_CREATED
        sha = first.json()["sha256"]
        assert first.json()["cache_hit"] is False
        assert repo.release_calls >= 1

        # Equivalência canônica com mesmo probe_discovery -> cache hit 200.
        canon_hit = await client.post(
            "/api/v1/submissions/url",
            json={
                "target_url": "HTTPS://API.EXAMPLE.COM:443/v1?x=1#ignored",
                "probe_discovery": True,
            },
        )
        assert canon_hit.status_code == status.HTTP_200_OK
        assert canon_hit.json()["cache_hit"] is True

        # RT-01: probe_discovery diferente -> novo scan 201.
        no_disc = await client.post(
            "/api/v1/submissions/url",
            json={"target_url": "https://api.example.com/v1?x=1", "probe_discovery": False},
        )
        assert no_disc.status_code == status.HTTP_201_CREATED
        assert no_disc.json()["cache_hit"] is False

        # RT-06: SSRFResolutionError não vaza IP/detalhe interno.
        app.dependency_overrides[get_dast_prober] = lambda: _FakeProber(
            SSRFResolutionError("SSRF DNS REBINDING BLOCKED: 10.20.30.40")
        )
        dns_err = await client.post(
            "/api/v1/submissions/url",
            json={"target_url": "https://rebind.example.com/api", "force_rescan": True},
        )
        assert dns_err.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
        assert "SSRF BLOCKED:" in dns_err.text
        assert "10.20.30.40" not in dns_err.text

        app.dependency_overrides[get_dast_prober] = lambda: _FakeProber(
            httpx.ConnectError("secret internal traceback")
        )
        net_err = await client.post(
            "/api/v1/submissions/url",
            json={"target_url": "https://down.example.com/api", "force_rescan": True},
        )
        assert net_err.status_code == status.HTTP_502_BAD_GATEWAY
        assert "secret internal traceback" not in net_err.text

        # RT-05: timeout na sondagem URL -> 504.
        monkeypatch.setattr(submissions_endpoint, "_URL_SCAN_TIMEOUT_SECONDS", 0.05)
        app.dependency_overrides[get_dast_prober] = lambda: _FakeProber(delay=0.25)
        url_timeout = await client.post(
            "/api/v1/submissions/url",
            json={"target_url": "https://slow.example.com/api", "force_rescan": True},
        )
        assert url_timeout.status_code == status.HTTP_504_GATEWAY_TIMEOUT

        # GET /hash/{sha256}: leitura global para AUDITOR, isolada para DEVELOPER.
        assert (
            await client.get("/api/v1/submissions/hash/not-a-sha")
        ).status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
        assert (
            await client.get(f"/api/v1/submissions/hash/{'b' * 64}")
        ).status_code == status.HTTP_404_NOT_FOUND
        own_lookup = await client.get(f"/api/v1/submissions/hash/{sha.upper()}")
        assert own_lookup.status_code == status.HTTP_200_OK
        assert own_lookup.json()["cache_hit"] is True

        app.dependency_overrides[get_current_user] = lambda: dev_b
        assert (
            await client.get(f"/api/v1/submissions/hash/{sha}")
        ).status_code == status.HTTP_404_NOT_FOUND

        app.dependency_overrides[get_current_user] = lambda: auditor
        assert (
            await client.get(f"/api/v1/submissions/hash/{sha}")
        ).status_code == status.HTTP_200_OK


def test_finding_cve_ids_serialization_and_scan_service_intel_sha(tmp_path: Path) -> None:
    assert parse_cve_ids(None) == ()
    assert parse_cve_ids("not-json") == ()
    assert parse_cve_ids('["CVE-2026-0001", 123, ""]') == ("CVE-2026-0001",)
    read = FindingRead(
        id=uuid4(),
        category=ScannerCategory.SUPPLY_CHAIN,
        severity=SeverityLevel.HIGH,
        cvss_score=8.0,
        title="t",
        description="d",
        remediation="r",
        cve_ids='["CVE-2026-0002"]',  # type: ignore[arg-type]
    )
    assert read.cve_ids == ["CVE-2026-0002"]

    intel_dir = tmp_path / "intel"
    snap = ThreatIntelStore(intel_dir).save_snapshot(
        kev_by_cve={
            "CVE-2026-9999": KEVEntry(
                cve_id="CVE-2026-9999",
                vendor="V",
                product="P",
                date_added="2026-01-01",
            )
        },
        epss_by_cve={},
        sources=("cisa_kev",),
    )
    captured: dict[str, Any] = {}
    scan = Scan(
        id=uuid4(),
        target="https://api.example.com",
        scan_type=ScanType.API_AUDIT,
        status=ScanStatus.PENDING,
        triggered_by_id=uuid4(),
        risk_score=0.0,
    )

    class _FakeRepo(ScanRepository):
        def __init__(self) -> None:
            pass

        async def get_by_id(self, _scan_id: UUID) -> Scan | None:
            return scan

        async def mark_running(self, s: Scan) -> Scan:
            return s

        async def complete_scan_with_findings(
            self,
            scan: Scan,
            raw_findings: Sequence[RawFinding],
            risk_score: float,
            *,
            intel_sha256: str | None = None,
            files_scanned: int | None = None,
            files_skipped: int | None = None,
            size_bytes: int | None = None,
        ) -> Scan:
            captured["intel_sha256"] = intel_sha256
            return scan

    class _Prober:
        async def probe_endpoint(self, _u: str) -> list[RawFinding]:
            return []

    service = ScanService(scan_repo=_FakeRepo(), intel_dir=intel_dir)
    asyncio.run(service.execute_scan_pipeline(scan.id, dast_prober=_Prober()))  # type: ignore[arg-type]
    assert captured["intel_sha256"] == snap.metadata.sha256


@pytest.mark.asyncio
async def test_scan_url_submission_redacts_ssrf_ip() -> None:
    with pytest.raises(ValueError) as exc_info:
        await scan_url_submission("http://169.254.169.254/latest/meta-data/")
    msg = str(exc_info.value)
    assert "SSRF BLOCKED:" in msg
    assert "169.254.169.254" not in msg


def test_cli_submit_offline_and_ssrf_block(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    zip_path = tmp_path / "payload.zip"
    zip_path.write_bytes(_make_zip([("app.py", b"eval(user_data)\n", 0, 0)]))

    code = cli_main(["submit", str(zip_path), "--format", "json", "--no-intel"])
    assert code == 1
    out = capsys.readouterr().out
    assert "SAST-EXEC-001" in out
    assert compute_sha256_bytes(zip_path.read_bytes()) in out

    env_clean = {"PYTHONPATH": str(REPO_ROOT / "src")}
    proc = subprocess.run(  # noqa: S603
        [
            sys.executable,
            "-m",
            "secsentinel.cli",
            "submit",
            str(zip_path),
            "--format",
            "text",
            "--no-intel",
        ],
        env=env_clean,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 1
    assert "SHA-256" in proc.stdout
    assert "SAST-EXEC-001" in proc.stdout

    # RT-06: IP literal não vaza em stderr.
    ssrf_code = cli_main(["submit", "http://169.254.169.254/latest/meta-data/"])
    assert ssrf_code == 1
    ssrf_err = capsys.readouterr().err
    assert "SSRF BLOCKED" in ssrf_err
    assert "169.254.169.254" not in ssrf_err

    # RT-08: esquemas não-HTTP e byte nulo são rejeitados.
    assert cli_main(["submit", "file:///etc/passwd"]) == 1
    assert "SSRF BLOCKED" in capsys.readouterr().err
    assert cli_main(["submit", "gopher://example.com/"]) == 1
    assert "SSRF BLOCKED" in capsys.readouterr().err
    assert cli_main(["submit", "bad\x00path.py"]) == 1
    capsys.readouterr()


def test_submissions_domain_purity_ast() -> None:
    forbidden = ("fastapi", "sqlalchemy", "redis", "secsentinel.core.config")
    archive_forbidden = (*forbidden, "httpx", "secsentinel.scanners.local_scanner")
    for py_file in (REPO_ROOT / "src" / "secsentinel" / "submissions").rglob("*.py"):
        tree = ast.parse(py_file.read_text(encoding="utf-8"))
        rules = archive_forbidden if py_file.name == "archive.py" else forbidden
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert not alias.name.startswith(rules), f"{py_file} importa {alias.name}"
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert not node.module.startswith(rules), f"{py_file} importa {node.module}"
