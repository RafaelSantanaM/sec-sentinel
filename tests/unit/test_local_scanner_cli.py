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
