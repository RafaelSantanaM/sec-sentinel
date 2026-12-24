import getpass
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from secsentinel.cli import main as cli_main
from secsentinel.scanners.local_scanner import (
    MAX_FILE_SIZE_BYTES,
    LocalScanResult,
    format_scan_text,
    scan_directory,
)
from secsentinel.services.risk_engine import SecurityVerdict, calculate_risk_assessment


def _make_fake_aws_key() -> str:
    return "AK" + "IA" + "IOSFODNN7EXAMPLE"


def test_scan_directory_detects_secrets_and_sast_and_skips_unsafe_files(tmp_path: Path) -> None:
    """Valida Secrets + SAST, skip de diretórios ignorados, binários e arquivos > 512 KB."""
    aws_key = _make_fake_aws_key()
    brave_key = "BS" + "A9fK2mP7xQ4vL8nR1wZ6tY3jH5cD0e"

    (tmp_path / "app.py").write_text(
        f'KEY = "{aws_key}"\nresult = eval("1 + 1")\n',
        encoding="utf-8",
    )
    (tmp_path / "mcp.json").write_text(
        f'{{"env": {{"BRAVE_API_KEY": "{brave_key}"}}}}\n',
        encoding="utf-8",
    )
    (tmp_path / "notes.txt").write_text(f'AWS="{aws_key}"\n', encoding="utf-8")
    (tmp_path / "binary.py").write_bytes(b"\x00\x01" + f'KEY="{aws_key}"'.encode())
    (tmp_path / "oversized.py").write_text(
        f'KEY = "{aws_key}"\n' + ("# padding line\n" * ((MAX_FILE_SIZE_BYTES // 10) + 10)),
        encoding="utf-8",
    )

    ignored_dir = tmp_path / "node_modules"
    ignored_dir.mkdir()
    (ignored_dir / "leak.py").write_text(f'KEY = "{aws_key}"\n', encoding="utf-8")

    result = scan_directory(tmp_path)

    assert result.files_scanned == 2
    assert result.assessment.verdict == SecurityVerdict.BLOCK
    paths = {f.file_path for f in result.findings}
    assert paths == {"app.py", "mcp.json"}
    titles = [f.title for f in result.findings]
    assert any("SEC-AWS-001" in t for t in titles)
    assert any("SAST-EXEC-001" in t for t in titles)
    assert any("SEC-ENTROPY-001" in t for t in titles)
    for finding in result.findings:
        assert aws_key not in finding.description
        assert brave_key not in finding.description


def test_scan_directory_never_follows_symlinks(tmp_path: Path) -> None:
    """Garante que symlinks de arquivos e diretórios nunca sejam seguidos durante o walk."""
    target_dir = tmp_path / "project"
    target_dir.mkdir()
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()

    aws_key = _make_fake_aws_key()
    outside_file = outside_dir / "secret.py"
    outside_file.write_text(f'KEY = "{aws_key}"\n', encoding="utf-8")
    (target_dir / "clean.py").write_text("value = 1\n", encoding="utf-8")

    try:
        (target_dir / "link.py").symlink_to(outside_file)
        (target_dir / "link_dir").symlink_to(outside_dir, target_is_directory=True)
    except OSError:
        pytest.skip("Sistema operacional sem permissão para criar symlinks neste ambiente.")

    result = scan_directory(target_dir)

    assert result.files_scanned == 1
    assert result.findings == []
    assert result.assessment.verdict == SecurityVerdict.PASS


def test_cli_scan_dir_formats_exclude_and_fail_on(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Valida --format json/text, --exclude e códigos de saída de --fail-on."""
    aws_key = _make_fake_aws_key()

    # Diretório com achado BLOCK (Secrets CRITICAL) + arquivo excluído
    block_dir = tmp_path / "block"
    block_dir.mkdir()
    (block_dir / "main.py").write_text(f'TOKEN = "{aws_key}"\n', encoding="utf-8")
    (block_dir / "ignored.py").write_text('eval("1")\n', encoding="utf-8")

    code_block_json = cli_main(
        ["scan-dir", str(block_dir), "--format", "json", "--exclude", "ignored.py"]
    )
    out_json = capsys.readouterr().out
    payload = json.loads(out_json)
    assert code_block_json == 1
    assert payload["files_scanned"] == 1
    assert payload["verdict"] == "BLOCK"
    assert payload["total_findings"] == 1
    assert {
        "target",
        "files_scanned",
        "risk_score",
        "verdict",
        "total_findings",
        "severity_breakdown",
        "category_breakdown",
        "findings",
    }.issubset(payload.keys())
    assert aws_key not in out_json
    assert payload["findings"][0]["cwe_id"] == "CWE-798"
    assert payload["findings"][0]["owasp_category"] == "A04:2025"

    assert cli_main(["scan-dir", str(block_dir), "--fail-on", "warn"]) == 1
    _ = capsys.readouterr()
    assert cli_main(["scan-dir", str(block_dir), "--fail-on", "none"]) == 0
    text_out = capsys.readouterr().out
    assert "Risk Score" in text_out
    assert "Veredito" in text_out
    assert "Taxonomia : CWE-798 | OWASP A04:2025" in text_out

    # Diretório com achado WARN (hashlib.md5 -> MEDIUM 5.9)
    warn_dir = tmp_path / "warn"
    warn_dir.mkdir()
    (warn_dir / "crypto.py").write_text(
        'import hashlib\ndigest = hashlib.md5(b"data").hexdigest()\n',
        encoding="utf-8",
    )
    assert cli_main(["scan-dir", str(warn_dir), "--fail-on", "block"]) == 0
    _ = capsys.readouterr()
    assert cli_main(["scan-dir", str(warn_dir), "--fail-on", "warn"]) == 1
    _ = capsys.readouterr()
    assert cli_main(["scan-dir", str(warn_dir), "--fail-on", "none"]) == 0
    _ = capsys.readouterr()

    # Diretório limpo (PASS)
    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    (clean_dir / "ok.py").write_text("x = 42\n", encoding="utf-8")
    assert cli_main(["scan-dir", str(clean_dir), "--fail-on", "warn"]) == 0
    _ = capsys.readouterr()


def test_cli_scan_dir_invalid_directory_returns_error(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Diretório inexistente deve falhar com mensagem em stderr e exit code 1."""
    missing = tmp_path / "does-not-exist"
    with pytest.raises(ValueError):
        scan_directory(missing)

    exit_code = cli_main(["scan-dir", str(missing)])
    captured = capsys.readouterr()
    assert exit_code == 1
    assert "Erro ao executar scan-dir" in captured.err


def test_cli_scan_dir_runs_offline_without_env_or_jwt_secret(tmp_path: Path) -> None:
    """Executa o CLI via subprocess sem .env e sem JWT_SECRET_KEY definidos."""
    repo_src = Path(__file__).resolve().parents[2] / "src"
    clean_dir = tmp_path / "repo"
    clean_dir.mkdir()
    (clean_dir / "sample.py").write_text(
        "def add(a: int, b: int) -> int:\n    return a + b\n",
        encoding="utf-8",
    )

    scrubbed_env = {
        "PATH": os.environ.get("PATH", ""),
        "PYTHONPATH": str(repo_src),
    }
    if "SYSTEMROOT" in os.environ:
        scrubbed_env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]

    proc = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "secsentinel.cli", "scan-dir", str(clean_dir), "--format", "json"],
        cwd=tmp_path,
        env=scrubbed_env,
        capture_output=True,
        text=True,
        check=False,
    )

    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["files_scanned"] == 1
    assert payload["verdict"] == "PASS"
    assert payload["total_findings"] == 0


def test_cli_create_admin_does_not_leak_invalid_password(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """RT-03: ValidationError em create-admin nunca imprime a senha informada."""
    weak_secret = "shortweak"
    monkeypatch.setattr(getpass, "getpass", lambda _prompt="": weak_secret)

    exit_code = cli_main(["create-admin", "--email", "admin@secsentinel.local"])
    captured = capsys.readouterr()

    assert exit_code == 1
    assert "Erro de validação" in captured.err
    assert weak_secret not in captured.err
    assert weak_secret not in captured.out


def test_scan_directory_skips_posix_fifo(tmp_path: Path) -> None:
    """RT-11: arquivos FIFO não travam a leitura graças a O_NONBLOCK e S_ISREG."""
    if not hasattr(os, "mkfifo"):
        pytest.skip("os.mkfifo indisponível neste sistema operacional.")

    fifo_path = tmp_path / "named.py"
    os.mkfifo(fifo_path)

    result = scan_directory(tmp_path)
    assert result.files_scanned == 0
    assert result.findings == []


def test_scan_directory_utf16_invalid_utf8_and_oversized_warning(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """RT-12: suporta BOM UTF-16 LE/BE, UTF-8 inválido e loga warning em >512 KB."""
    aws_key = _make_fake_aws_key()
    (tmp_path / ".env.le").write_bytes(b"\xff\xfe" + f'AWS="{aws_key}"\n'.encode("utf-16-le"))
    (tmp_path / ".env.be").write_bytes(b"\xfe\xff" + f'AWS="{aws_key}"\n'.encode("utf-16-be"))
    (tmp_path / "latin.py").write_bytes(b'AWS = "' + aws_key.encode() + b'"\n\xff\xfe')
    (tmp_path / "huge.py").write_text(
        "# pad line 12345\n" * ((MAX_FILE_SIZE_BYTES // 12) + 10),
        encoding="utf-8",
    )

    with caplog.at_level("WARNING", logger="secsentinel.scanners.local_scanner"):
        result = scan_directory(tmp_path)

    assert result.files_scanned == 3
    assert {f.file_path for f in result.findings} == {".env.le", ".env.be", "latin.py"}
    assert "huge.py" in caplog.text


def test_scan_directory_includes_new_credential_filenames(tmp_path: Path) -> None:
    """RT-13: inclui arquivos sensíveis (.npmrc, .pypirc, .netrc, .pgpass, .pem, etc.)."""
    aws_key = _make_fake_aws_key()
    files = {
        ".npmrc": (
            "//registry.npmjs.org/:_authToken="
            + "123e4567-"
            + "e89b-12d3-a456-426614174000\n"
        ),
        ".pypirc": f'password = "{aws_key}"\n',
        ".netrc": f'password "{aws_key}"\n',
        ".pgpass": f'KEY = "{aws_key}"\n',
        "tls.pem": "-----BEGIN " + "PRIVATE KEY-----\n",
        "server.key": "-----BEGIN " + "RSA PRIVATE KEY-----\n",
        "Dockerfile.prod": f'ENV AWS_KEY="{aws_key}"\n',
        ".ENV.LOCAL": f'AWS_KEY="{aws_key}"\n',
        "app.properties": f'aws_key="{aws_key}"\n',
        "nginx.conf": f'# sample\nkey="{aws_key}"\n',
    }
    for rel_name, content in files.items():
        (tmp_path / rel_name).write_text(content, encoding="utf-8")

    result = scan_directory(tmp_path)

    assert result.files_scanned == len(files)
    assert {f.file_path for f in result.findings} == set(files.keys())


def test_format_scan_text_sanitizes_ansi_and_control_chars() -> None:
    """RT-16: remove ANSI, CRLF e bidi de target e file_path no formato texto."""
    from secsentinel.models.finding import ScannerCategory, SeverityLevel
    from secsentinel.scanners.base import RawFinding

    finding = RawFinding(
        category=ScannerCategory.SECRETS,
        severity=SeverityLevel.HIGH,
        cvss_score=8.0,
        title="[SEC-TEST-001] Sample",
        description="desc",
        remediation="rem",
        file_path="src/\x1b[31mapp.py\r\u202e",
        line_number=1,
    )
    res = LocalScanResult(
        target="/scan/\x1b]0;evil\x07dir\u202e",
        files_scanned=1,
        assessment=calculate_risk_assessment([finding]),
        findings=[finding],
    )
    text = format_scan_text(res)
    for bad in ("\x1b", "\r", "\x07", "\u202e"):
        assert bad not in text


def test_rt15_exclude_semantics_deterministic_and_scoped(tmp_path: Path) -> None:
    """RT-15: --exclude usa fnmatchcase determinístico sem remover subdiretórios homônimos."""
    files = {
        "tests/test_sample.py": 'eval("1")\n',
        "src/config/secrets.py": 'eval("2")\n',
        "config/top.py": 'eval("3")\n',
        "assets/app.min.js": f'KEY = "{_make_fake_aws_key()}"\n',
        "src/generated/out.py": 'eval("4")\n',
        "src/Keep.PY": 'eval("5")\n',
    }
    for rel, content in files.items():
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    result = scan_directory(
        tmp_path,
        exclude_patterns=[
            "tests",
            "config",
            "*.min.js",
            "src/generated/*.py",
            "src/keep.py",
        ],
    )
    scanned_paths = {f.file_path for f in result.findings}
    assert scanned_paths == {"src/config/secrets.py", "src/Keep.PY"}


def test_rt17_cli_handles_interrupt_eof_and_os_errors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """RT-17: CLI encerra com códigos e mensagens sanitizadas em Ctrl+C, EOF e OSError."""
    # KeyboardInterrupt -> 130
    def raise_interrupt(*_args: object, **_kwargs: object) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr("secsentinel.cli.scan_directory", raise_interrupt)
    assert cli_main(["scan-dir", str(tmp_path)]) == 130
    assert "interrompida" in capsys.readouterr().err

    # EOFError -> 1
    def raise_eof(_prompt: str = "") -> str:
        raise EOFError

    monkeypatch.setattr(getpass, "getpass", raise_eof)
    assert cli_main(["create-admin", "--email", "admin@secsentinel.local"]) == 1
    assert "Entrada encerrada" in capsys.readouterr().err

    # PermissionError -> 1 (mensagem estática sem vazar filename/ANSI/CRLF)
    def raise_perm(*_args: object, **_kwargs: object) -> None:
        raise PermissionError(13, "acesso negado\x1b[31m\r\n", "/secret/private.key")

    monkeypatch.setattr("secsentinel.cli.scan_directory", raise_perm)
    assert cli_main(["scan-dir", str(tmp_path)]) == 1
    perm_err = capsys.readouterr().err
    assert "permissão negada" in perm_err
    assert "/secret/private.key" not in perm_err
    assert "\x1b" not in perm_err
    assert "\r" not in perm_err

    # FileNotFoundError -> 1 (estático)
    def raise_fnf(*_args: object, **_kwargs: object) -> None:
        raise FileNotFoundError(2, "missing", "/secret/hidden.py")

    monkeypatch.setattr("secsentinel.cli.scan_directory", raise_fnf)
    assert cli_main(["scan-dir", str(tmp_path)]) == 1
    fnf_err = capsys.readouterr().err
    assert "não encontrado" in fnf_err
    assert "/secret/hidden.py" not in fnf_err

    # OSError -> 1 (estático)
    def raise_os(*_args: object, **_kwargs: object) -> None:
        raise OSError(5, "disco indisponível", "/mnt/secret_disk")

    monkeypatch.setattr("secsentinel.cli.scan_directory", raise_os)
    assert cli_main(["scan-dir", str(tmp_path)]) == 1
    os_err = capsys.readouterr().err
    assert "não foi possível acessar" in os_err
    assert "/mnt/secret_disk" not in os_err

    # RT-P3-14: create-admin inesperado não vaza credenciais nem traceback
    async def raise_unexpected(*_args: object, **_kwargs: object) -> None:
        raise RuntimeError("db leak secret_password_123")

    monkeypatch.setattr(getpass, "getpass", lambda _prompt="": "StrongPass!2026")
    monkeypatch.setattr("secsentinel.cli.create_admin_user", raise_unexpected)
    assert cli_main(["create-admin", "--email", "admin@secsentinel.local"]) == 1
    admin_err = capsys.readouterr().err
    assert "falha ao criar o usuário administrador" in admin_err
    assert "secret_password_123" not in admin_err
    assert "StrongPass!2026" not in admin_err
    assert "Traceback" not in admin_err


def test_rt_p3_12_15_17_glob_pruning_nul_warning_and_text_sanitization(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """RT-P3-12 / RT-P3-15 / RT-P3-17: glob **, não-poda, NUL >8KB, aviso e sanitização."""
    from secsentinel.models.finding import ScannerCategory, SeverityLevel
    from secsentinel.scanners.base import RawFinding

    # tests/sub/keep.json não deve ser podado por tests/*.py (RT-P3-17)
    files = {
        "tests/drop.py": 'eval("1")\n',
        "tests/sub/keep.py": 'eval("2")\n',
        "src/gen/skip.py": 'eval("3")\n',
        "pkg/deep/cache.py": 'eval("4")\n',
        "late_nul.py": None,
    }
    for rel, content in files.items():
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if content is None:
            path.write_bytes(b'eval("5")\n' + (b"# pad\n" * 2000) + b"\x00tail")
        else:
            path.write_text(content, encoding="utf-8")

    result = scan_directory(
        tmp_path,
        exclude_patterns=[
            "./tests//./*.py",
            "src\\gen\\",
            "**/cache.py",
        ],
    )
    assert {f.file_path for f in result.findings} == {"tests/sub/keep.py"}

    # Aviso em stderr quando --exclude zera os arquivos analisados
    code = cli_main(["scan-dir", str(tmp_path), "--exclude", "**/*.py", "--fail-on", "none"])
    captured = capsys.readouterr()
    assert code == 0
    assert "nenhum arquivo analisado" in captured.err

    # RT-P3-15: sanitização de title (single_line), description e remediation + bidi U+200E/F/061C
    dirty = RawFinding(
        category=ScannerCategory.SAST,
        severity=SeverityLevel.HIGH,
        cvss_score=7.5,
        title="Bad\x1b[31m\r\nTitle\u200e\u200f\u061c\u202e",
        description="Desc\x1b]0;pwn\x07\u200eLine",
        remediation="Rem\x1b[32m\u2066Fix",
        file_path="a.py",
        line_number=1,
    )
    rendered = format_scan_text(
        LocalScanResult(
            target=str(tmp_path),
            files_scanned=1,
            assessment=calculate_risk_assessment([dirty]),
            findings=[dirty],
        )
    )
    for bad in ("\x1b", "\x07", "\r", "\u200e", "\u200f", "\u061c", "\u202e", "\u2066"):
        assert bad not in rendered


def test_baseline_auto_load_ignore_file_and_fail_closed_validation(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """RT-10: valida baseline .secsentinel-ignore.json com expiração e fail-closed."""
    from datetime import date, timedelta

    from secsentinel.scanners.baseline import MAX_BASELINE_SIZE_BYTES, load_baseline

    future_date = (date.today() + timedelta(days=30)).isoformat()
    past_date = (date.today() - timedelta(days=1)).isoformat()

    (tmp_path / "legacy.py").write_text(
        'import hashlib\na = hashlib.md5(b"x").hexdigest()\nb = eval("1")\n',
        encoding="utf-8",
    )

    baseline_payload = {
        "entries": [
            {
                "rule_id": "SAST-CRYPTO-001",
                "file_path": "legacy.py",
                "line_number": 2,
                "reason": "Checksum legado não criptográfico.",
                "owner": "appsec@secsentinel.io",
                "expires_at": future_date,
            },
            # Expirada -> ignorada
            {
                "rule_id": "SAST-EXEC-001",
                "file_path": "legacy.py",
                "reason": "Expirado",
                "owner": "dev@secsentinel.io",
                "expires_at": past_date,
            },
            # Wildcard -> ignorada
            {
                "rule_id": "*",
                "file_path": "legacy.py",
                "reason": "Wildcard proibido",
                "owner": "dev@secsentinel.io",
                "expires_at": future_date,
            },
            # Traversal -> ignorada
            {
                "rule_id": "SAST-EXEC-001",
                "file_path": "../legacy.py",
                "reason": "Traversal",
                "owner": "dev@secsentinel.io",
                "expires_at": future_date,
            },
            # Caminho absoluto -> ignorada
            {
                "rule_id": "SAST-EXEC-001",
                "file_path": "/etc/passwd",
                "reason": "Absoluto",
                "owner": "dev@secsentinel.io",
                "expires_at": future_date,
            },
            # line_number bool -> ignorada
            {
                "rule_id": "SAST-EXEC-001",
                "file_path": "legacy.py",
                "line_number": True,
                "reason": "Tipo inválido",
                "owner": "dev@secsentinel.io",
                "expires_at": future_date,
            },
            # Sem owner -> ignorada
            {
                "rule_id": "SAST-EXEC-001",
                "file_path": "legacy.py",
                "reason": "Sem dono",
                "expires_at": future_date,
            },
            # Data inválida -> ignorada
            {
                "rule_id": "SAST-EXEC-001",
                "file_path": "legacy.py",
                "reason": "Data ruim",
                "owner": "dev@secsentinel.io",
                "expires_at": "2026-13-40",
            },
        ]
    }
    baseline_path = tmp_path / ".secsentinel-ignore.json"
    baseline_path.write_text(json.dumps(baseline_payload), encoding="utf-8")

    with caplog.at_level("INFO", logger="secsentinel.scanners.baseline"):
        result = scan_directory(tmp_path)

    titles = [f.title for f in result.findings]
    assert not any("SAST-CRYPTO-001" in t for t in titles)
    assert any("SAST-EXEC-001" in t for t in titles)
    assert "Baseline suppressed finding rule_id=SAST-CRYPTO-001" in caplog.text
    assert "owner=appsec@secsentinel.io" in caplog.text
    assert "expirada e ignorada" in caplog.text

    # CLI --ignore-file com JSON inválido -> fail-closed (nada suprimido)
    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not valid json", encoding="utf-8")
    code = cli_main(
        ["scan-dir", str(tmp_path), "--ignore-file", str(bad_json), "--fail-on", "none"]
    )
    assert code == 0
    out_text = capsys.readouterr().out
    assert "SAST-CRYPTO-001" in out_text
    assert "SAST-EXEC-001" in out_text

    # Arquivo > 256 KB -> fail-closed
    huge_baseline = tmp_path / "huge-ignore.json"
    huge_baseline.write_bytes(b" " * (MAX_BASELINE_SIZE_BYTES + 10))
    assert load_baseline(huge_baseline) == []

    # Symlink -> fail-closed
    link_baseline = tmp_path / "link-ignore.json"
    try:
        link_baseline.symlink_to(baseline_path)
    except OSError:
        pytest.skip("Sem permissão para criar symlinks neste ambiente.")
    assert load_baseline(link_baseline) == []


def test_cli_probe_url_validation_errors_and_happy_path(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    """Valida subcomando offline probe-url (timeout, anti-SSRF, erros sanitizados e formatos)."""
    import httpx

    from secsentinel.models.finding import ScannerCategory, SeverityLevel
    from secsentinel.scanners.base import RawFinding
    from secsentinel.scanners.dast.engine import APIProber, SSRFResolutionError

    # Timeout inválido
    assert cli_main(["probe-url", "https://example.com", "--timeout", "0.1"]) == 1
    assert "--timeout" in capsys.readouterr().err
    assert cli_main(["probe-url", "https://example.com", "--timeout", "31"]) == 1
    _ = capsys.readouterr()

    # SSRF bloqueado localmente antes de qualquer conexão
    for bad_url in (
        "file:///etc/passwd",
        "http://127.0.0.1/admin",
        "http://localhost./health",
        "http://[::ffff:127.0.0.1]/health",
    ):
        assert cli_main(["probe-url", bad_url]) == 1
        err = capsys.readouterr().err
        assert "Erro" in err
        assert "Traceback" not in err

    # Erro SSRF vindo do prober
    async def raise_ssrf(self: object, _target_url: str) -> list[RawFinding]:
        raise SSRFResolutionError("SSRF DNS REBINDING BLOCKED: ip interno\x1b[31m")

    monkeypatch.setattr(
        "secsentinel.scanners.dast.engine.APIProber.probe_endpoint",
        raise_ssrf,
    )
    assert cli_main(["probe-url", "https://rebind.example.com"]) == 1
    ssrf_err = capsys.readouterr().err
    assert "SSRF DNS REBINDING BLOCKED" in ssrf_err
    assert "\x1b" not in ssrf_err

    # Erro de rede httpx -> mensagem estática sem traceback
    async def raise_net(self: object, _target_url: str) -> list[RawFinding]:
        raise httpx.ConnectError("internal socket detail 10.0.0.5")

    monkeypatch.setattr(
        "secsentinel.scanners.dast.engine.APIProber.probe_endpoint",
        raise_net,
    )
    assert cli_main(["probe-url", "https://api.example.com"]) == 1
    net_err = capsys.readouterr().err
    assert "falha de rede" in net_err
    assert "10.0.0.5" not in net_err
    assert "Traceback" not in net_err

    # Caminho feliz com --no-discovery e --format json
    seen_discovery: list[bool] = []

    async def fake_ok_probe(self: APIProber, target_url: str) -> list[RawFinding]:
        seen_discovery.append(bool(self.probe_discovery))
        return [
            RawFinding(
                category=ScannerCategory.DAST,
                severity=SeverityLevel.MEDIUM,
                cvss_score=5.3,
                title="[DAST-HDR-001] Ausência de HSTS",
                description="desc",
                remediation="rem",
                file_path=target_url,
                cwe_id="CWE-319",
                owasp_category="A02:2025",
            )
        ]

    monkeypatch.setattr(
        "secsentinel.scanners.dast.engine.APIProber.probe_endpoint",
        fake_ok_probe,
    )
    assert (
        cli_main(
            [
                "probe-url",
                "https://api.example.com/v1",
                "--format",
                "json",
                "--fail-on",
                "warn",
                "--no-discovery",
            ]
        )
        == 1
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["verdict"] == "WARN"
    assert payload["files_scanned"] == 1
    assert payload["total_findings"] == 1
    assert seen_discovery == [False]

    # Subprocess offline sem .env / JWT_SECRET_KEY
    repo_src = Path(__file__).resolve().parents[2] / "src"
    scrubbed_env = {"PATH": os.environ.get("PATH", ""), "PYTHONPATH": str(repo_src)}
    if "SYSTEMROOT" in os.environ:
        scrubbed_env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
    proc = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "secsentinel.cli", "probe-url", "http://127.0.0.1/health"],
        cwd=tmp_path,
        env=scrubbed_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 1
    assert "SSRF BLOCKED" in proc.stderr


def test_rt05_rt06_baseline_recursion_exact_line_and_long_lived_stderr(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """RT-05/RT-06: RecursionError fail-closed, line_number exato e avisos em stderr."""
    from datetime import UTC, datetime, timedelta

    from secsentinel.scanners.baseline import load_baseline

    (tmp_path / "sample.py").write_text(
        'import hashlib\na = hashlib.md5(b"x").hexdigest()\nb = eval("1")\n',
        encoding="utf-8",
    )

    # RT-05: JSON profundamente aninhado não levanta traceback
    deep_json = tmp_path / "deep.json"
    deep_json.write_text(("[" * 1500) + ("]" * 1500), encoding="utf-8")
    assert load_baseline(deep_json) == []

    # RT-06: line_number None NÃO atua como wildcard sobre achado na linha 2;
    #        validade '9999-12-31' é aceita com aviso em log e stderr (mantendo JSON limpo!).
    today_utc = datetime.now(UTC).date()
    soon = (today_utc + timedelta(days=10)).isoformat()
    baseline_data = {
        "entries": [
            {
                "rule_id": "SAST-CRYPTO-001",
                "file_path": "sample.py",
                "reason": "Sem line_number não deve suprimir linha 2.",
                "owner": "appsec@secsentinel.io",
                "expires_at": soon,
            },
            {
                "rule_id": "SAST-EXEC-001",
                "file_path": "sample.py",
                "line_number": 3,
                "reason": "Exceção de longo prazo para teste.",
                "owner": "appsec@secsentinel.io",
                "expires_at": "9999-12-31",
            },
        ]
    }
    baseline_file = tmp_path / ".secsentinel-ignore.json"
    baseline_file.write_text(json.dumps(baseline_data), encoding="utf-8")

    with caplog.at_level("WARNING", logger="secsentinel.scanners.baseline"):
        code = cli_main(["scan-dir", str(tmp_path), "--format", "json", "--fail-on", "none"])

    captured = capsys.readouterr()
    assert code == 0
    payload = json.loads(captured.out)
    titles = [f["title"] for f in payload["findings"]]
    assert any("SAST-CRYPTO-001" in t for t in titles)
    assert not any("SAST-EXEC-001" in t for t in titles)
    assert "validade superior a 365 dias" in caplog.text
    assert "1 achado(s) suprimido(s)" in captured.err
    assert "1 entrada(s) de baseline com validade superior a 365 dias" in captured.err


def test_rt11_cli_probe_url_handles_invalid_url_and_userinfo_without_leak(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """RT-02/RT-11: userinfo bloqueado sem ecoar segredo e httpx.InvalidURL sem traceback."""
    import httpx

    assert cli_main(["probe-url", "https://admin:TopSecretPW@api.example.com/v1"]) == 1
    err_userinfo = capsys.readouterr().err
    assert "userinfo" in err_userinfo
    assert "TopSecretPW" not in err_userinfo
    assert "Traceback" not in err_userinfo

    async def raise_invalid_url(self: object, _target_url: str) -> list[object]:
        raise httpx.InvalidURL("bad url secret_tok")

    monkeypatch.setattr(
        "secsentinel.scanners.dast.engine.APIProber.probe_endpoint",
        raise_invalid_url,
    )
    assert cli_main(["probe-url", "https://api.example.com/v1?api_key=leakMe123"]) == 1
    err_invalid = capsys.readouterr().err
    assert "URL inválida" in err_invalid
    assert "secret_tok" not in err_invalid
    assert "leakMe123" not in err_invalid
    assert "Traceback" not in err_invalid


def test_scan_directory_runs_supply_chain_and_max_baseline_days(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Valida Motor 4 no scan-dir (requirements*.txt), --max-baseline-days e --check-osv."""
    from datetime import UTC, datetime, timedelta

    from secsentinel.models.finding import ScannerCategory, SeverityLevel
    from secsentinel.scanners.base import RawFinding
    from secsentinel.scanners.supply_chain.osv_client import OSVQueryError, PinnedPackage

    today_utc = datetime.now(UTC).date()
    too_long = (today_utc + timedelta(days=120)).isoformat()

    (tmp_path / "requirements-prod.txt").write_text("httpx==0.27.2\nrequests\n", encoding="utf-8")
    (tmp_path / ".secsentinel-ignore.json").write_text(
        json.dumps(
            {
                "entries": [
                    {
                        "rule_id": "SCA-DEP-001",
                        "file_path": "requirements-prod.txt",
                        "line_number": 2,
                        "reason": "Exceção excedendo TTL máximo.",
                        "owner": "appsec@secsentinel.io",
                        "expires_at": too_long,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    # Sem --max-baseline-days, entrada de 120 dias suprime SCA-DEP-001
    # (files_scanned=2 inclui requirements-prod.txt e .secsentinel-ignore.json)
    res_default = scan_directory(tmp_path)
    assert res_default.files_scanned == 2
    assert not any(f.title.startswith("[SCA-DEP-001]") for f in res_default.findings)

    # Com --max-baseline-days 90, entrada é rejeitada (fail-closed)
    res_strict = scan_directory(tmp_path, max_baseline_days=90)
    assert any(f.title.startswith("[SCA-DEP-001]") for f in res_strict.findings)

    # Validação de flag inválida (< 1)
    assert cli_main(["scan-dir", str(tmp_path), "--max-baseline-days", "0"]) == 1
    assert "--max-baseline-days" in capsys.readouterr().err

    # --check-osv feliz (mockando chamada HTTP externa)
    async def fake_osv(packages: list[PinnedPackage]) -> list[RawFinding]:
        assert any(p.name == "httpx" and p.version == "0.27.2" for p in packages)
        return [
            RawFinding(
                category=ScannerCategory.SUPPLY_CHAIN,
                severity=SeverityLevel.HIGH,
                cvss_score=7.5,
                title="[SCA-OSV-001] Vulnerabilidade Conhecida em Dependência (GHSA-mock)",
                description="mock osv finding",
                remediation="upgrade",
                file_path="requirements-prod.txt",
                line_number=1,
                cwe_id="CWE-1395",
                owasp_category="A03:2025",
            )
        ]

    monkeypatch.setattr(
        "secsentinel.scanners.supply_chain.osv_client.query_osv_vulnerabilities",
        fake_osv,
    )
    assert (
        cli_main(
            [
                "scan-dir",
                str(tmp_path),
                "--check-osv",
                "--max-baseline-days",
                "90",
                "--format",
                "json",
                "--fail-on",
                "block",
            ]
        )
        == 1
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["category_breakdown"]["supply_chain"] >= 2

    # --check-osv com OSVQueryError -> mensagem sanitizada sem traceback
    async def fail_osv(_packages: list[PinnedPackage]) -> list[RawFinding]:
        raise OSVQueryError("Falha simulada\x1b[31m")

    monkeypatch.setattr(
        "secsentinel.scanners.supply_chain.osv_client.query_osv_vulnerabilities",
        fail_osv,
    )
    assert cli_main(["scan-dir", str(tmp_path), "--check-osv"]) == 1
    err = capsys.readouterr().err
    assert "Erro ao consultar OSV" in err
    assert "\x1b" not in err
    assert "Traceback" not in err


def test_rt12_rt13_rt14abd_bounds_no_httpx_json_counts_and_running_loop(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """RT-12/13/14a/b/d: bounds int, modo offline sem httpx, JSON counts e loop ativo."""
    import asyncio
    import sys

    from secsentinel.scanners.baseline import validate_days_bound

    with pytest.raises(ValueError):
        validate_days_bound(True, "--max-baseline-days")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        validate_days_bound(9999999, "--max-baseline-days")
    assert validate_days_bound(90, "--max-baseline-days") == 90
    assert cli_main(["scan-dir", str(tmp_path), "--max-baseline-days", "9999999"]) == 1
    assert "3650" in capsys.readouterr().err

    (tmp_path / "reqs.txt").write_text("httpx==0.27.2\nrequests\n", encoding="utf-8")

    # RT-13: scan-dir offline funciona sem httpx; --check-osv falha com exit 1 limpo
    monkeypatch.setitem(sys.modules, "httpx", None)
    monkeypatch.delitem(sys.modules, "secsentinel.scanners.supply_chain.osv_client", raising=False)
    assert cli_main(["scan-dir", str(tmp_path), "--format", "json", "--fail-on", "none"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["suppressed_count"] == 0
    assert payload["long_lived_baseline_count"] == 0
    assert payload["total_findings"] == 1

    assert cli_main(["scan-dir", str(tmp_path), "--check-osv"]) == 1
    assert "httpx" in capsys.readouterr().err

    # RT-14d: scan_directory(check_osv=True) funciona dentro de event loop já ativo
    from secsentinel.models.finding import ScannerCategory, SeverityLevel
    from secsentinel.scanners.base import RawFinding
    from secsentinel.scanners.supply_chain import engine as sc_engine

    monkeypatch.undo()

    async def fake_osv_async(_pkgs: list[sc_engine.PinnedPackage]) -> list[RawFinding]:
        return [
            RawFinding(
                category=ScannerCategory.SUPPLY_CHAIN,
                severity=SeverityLevel.HIGH,
                cvss_score=7.5,
                title="[SCA-OSV-001] LoopTest",
                description="ok",
                remediation="upgrade",
                file_path="reqs.txt",
                line_number=1,
                cwe_id="CWE-1395",
                owasp_category="A03:2025",
            )
        ]

    monkeypatch.setattr(
        "secsentinel.scanners.supply_chain.osv_client.query_osv_vulnerabilities",
        fake_osv_async,
    )

    async def invoke_in_loop() -> None:
        res = scan_directory(tmp_path, check_osv=True)
        assert any("LoopTest" in f.title for f in res.findings)

    asyncio.run(invoke_in_loop())


def test_rt04_alembic_supply_chain_migration_sqlite_and_downgrade_guard(
    tmp_path: Path,
) -> None:
    """RT-04: valida upgrade SQLite, CHECK constraint e bloqueio fail-closed no downgrade."""
    import importlib.util

    import sqlalchemy as sa
    from alembic.operations import Operations
    from alembic.runtime.migration import MigrationContext

    repo_root = Path(__file__).resolve().parents[2]
    versions_dir = repo_root / "alembic" / "versions"

    def _load_mig(filename: str) -> object:
        spec = importlib.util.spec_from_file_location(filename, versions_dir / filename)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    init_mod = _load_mig("6d8a16076670_initial_schema.py")
    mig_mod = _load_mig("e7f9a1b2c3d5_add_supply_chain_category.py")

    db_path = tmp_path / "migration_test.sqlite3"
    engine = sa.create_engine(f"sqlite:///{db_path}")
    with engine.begin() as conn:
        ctx = MigrationContext.configure(conn)
        with Operations.context(ctx):
            init_mod.upgrade()  # type: ignore[attr-defined]
            mig_mod.upgrade()  # type: ignore[attr-defined]

    with engine.begin() as conn:
        conn.execute(
            sa.text(
                "INSERT INTO users "
                "(id, email, hashed_password, role, is_active, created_at, updated_at) "
                "VALUES ('00000000000000000000000000000001', 'u@t.io', 'h', 'ADMIN', 1, "
                "'2026-12-24T00:00:00Z', '2026-12-24T00:00:00Z')"
            )
        )
        conn.execute(
            sa.text(
                "INSERT INTO scans "
                "(id, target, scan_type, status, triggered_by_id, risk_score, "
                "created_at, updated_at) VALUES ('00000000000000000000000000000002', "
                "'t', 'PR_AUDIT', 'COMPLETED', '00000000000000000000000000000001', 0.0, "
                "'2026-12-24T00:00:00Z', '2026-12-24T00:00:00Z')"
            )
        )
        conn.execute(
            sa.text(
                "INSERT INTO findings (id, scan_id, category, severity, cvss_score, "
                "title, description, remediation, created_at, updated_at) VALUES "
                "('00000000000000000000000000000003', '00000000000000000000000000000002', "
                "'SUPPLY_CHAIN', 'HIGH', 7.5, 't', 'd', 'r', "
                "'2026-12-24T00:00:00Z', '2026-12-24T00:00:00Z')"
            )
        )
        with pytest.raises(sa.exc.IntegrityError):
            conn.execute(
                sa.text(
                    "INSERT INTO findings (id, scan_id, category, severity, cvss_score, "
                    "title, description, remediation, created_at, updated_at) VALUES "
                    "('00000000000000000000000000000004', '00000000000000000000000000000002', "
                    "'INVALID', 'HIGH', 7.5, 't', 'd', 'r', "
                    "'2026-12-24T00:00:00Z', '2026-12-24T00:00:00Z')"
                )
            )

    with engine.begin() as conn:
        ctx = MigrationContext.configure(conn)
        with Operations.context(ctx):
            with pytest.raises(RuntimeError, match="Cannot downgrade"):
                mig_mod.downgrade()  # type: ignore[attr-defined]

    with engine.begin() as conn:
        conn.execute(sa.text("DELETE FROM findings WHERE category = 'SUPPLY_CHAIN'"))
    with engine.begin() as conn:
        ctx = MigrationContext.configure(conn)
        with Operations.context(ctx):
            mig_mod.downgrade()  # type: ignore[attr-defined]

    with engine.begin() as conn:
        with pytest.raises(sa.exc.IntegrityError):
            conn.execute(
                sa.text(
                    "INSERT INTO findings (id, scan_id, category, severity, cvss_score, "
                    "title, description, remediation, created_at, updated_at) VALUES "
                    "('00000000000000000000000000000005', '00000000000000000000000000000002', "
                    "'SUPPLY_CHAIN', 'HIGH', 7.5, 't', 'd', 'r', "
                    "'2026-12-24T00:00:00Z', '2026-12-24T00:00:00Z')"
                )
            )
    engine.dispose()
