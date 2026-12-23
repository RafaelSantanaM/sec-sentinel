import time

import pytest

from secsentinel.models.finding import ScannerCategory, SeverityLevel
from secsentinel.scanners.secrets.engine import (
    SecretScanner,
    calculate_shannon_entropy,
    redact_secret,
)


def test_shannon_entropy_math_accuracy() -> None:
    """
    Valida a matemática da Entropia de Shannon:
    - String com 1 único caractere repetido ('aaaaaaaa') tem entropia 0.0.
    - String com 2 chars igualmente distribuídos ('abababab') tem entropia exata de 1.0 bit/char.
    - Chave criptográfica aleatória tem entropia > 4.2 bits/char.
    """
    assert calculate_shannon_entropy("") == 0.0
    assert calculate_shannon_entropy("aaaaaaaaaa") == 0.0
    assert calculate_shannon_entropy("abababab") == 1.0

    high_entropy_key = "k9#mP2$vL8@qR5!xZ1&wN4^tY7*uJ0(eB3"
    assert calculate_shannon_entropy(high_entropy_key) > 4.5


def test_secret_redaction_never_exposes_plaintext() -> None:
    """Garante que o mascaramento oculte o meio da credencial."""
    raw_aws = "AKIAIOSFODNN7EXAMPLE"
    redacted = redact_secret(raw_aws)
    assert redacted == "AKIA************MPLE"
    assert "IOSFODNN7EXA" not in redacted
    assert redact_secret("curto") == "*****"


def test_detects_aws_github_and_private_keys() -> None:
    """Comprova a detecção determinística de chaves AWS, GitHub e RSA Private Key."""
    vulnerable_pr_code = '''
    # Config de deploy
    AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"
    GH_TOKEN = "ghp_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
    PRIVATE_KEY = """-----BEGIN RSA PRIVATE KEY-----"""
    '''
    scanner = SecretScanner()
    findings = scanner.scan_text(vulnerable_pr_code, file_path="deploy.py")

    assert len(findings) == 3
    titles = [f.title for f in findings]
    assert any("SEC-AWS-001" in t for t in titles)
    assert any("SEC-GH-001" in t for t in titles)
    assert any("SEC-PEM-001" in t for t in titles)

    # Verifica que NENHUM finding vazou o segredo completo na descrição!
    for f in findings:
        assert f.category == ScannerCategory.SECRETS
        assert f.severity == SeverityLevel.CRITICAL
        assert f.cwe_id == "CWE-798"
        assert f.owasp_category == "A04:2025"
        assert "AKIAIOSFODNN7EXAMPLE" not in f.description
        assert "ghp_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8" not in f.description


def test_detects_generic_high_entropy_secret_and_ignores_low_entropy() -> None:
    """
    Comprova o diferencial da Entropia de Shannon:
    - Ignora palavras comuns ou placeholders ('bearer', 'your_api_key_here_placeholder')
    - Detecta uma chave real de alta entropia atribuída a uma variável 'api_key'.
    """
    code_sample = """
    token_type = "bearer"
    password = "aaaaaaaaaa"
    api_key = "your_api_key_here_placeholder"
    client_secret = "9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1f0e"
    """
    scanner = SecretScanner()
    findings = scanner.scan_text(code_sample, file_path="settings.py")

    # Apenas a linha 5 (client_secret hexadecimal de alta entropia) deve ser reportada!
    assert len(findings) == 1
    finding = findings[0]
    assert "SEC-ENTROPY-001" in finding.title
    assert finding.line_number == 5
    assert "9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1f0e" not in finding.description
    assert "9f8e************1f0e" in finding.description


def test_detects_2026_ai_vcs_and_package_registry_secrets() -> None:
    """Detecta segredos de 2026 (GitHub fine-grained, IA, PyPI e npm) com redação obrigatória."""
    gh_fine = "github_pat_" + "11ABCDEFG0" + "a1B2c3D4e5F6g7H8i9J0k1L2m3"
    openai_proj = "sk-" + "proj-" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4"
    openai_legacy = "sk-" + "1234567890abcdefGHIJ" + "T3BlbkFJ" + "KLMNOPQRST0987654321"
    anthropic = "sk-ant-" + "api03-" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4"
    gemini = "AI" + "za" + "SyA1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q"
    huggingface = "hf" + "_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7"
    pypi = "pypi-" + "AgEIcHlwaS5vcmc" + "Ck1234567890abcdefghijklmnopqrstuvwxyzABCD1234"
    npm = "npm" + "_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"

    snippet = "\n".join(
        [
            f'GH_FINE = "{gh_fine}"',
            f'OPENAI_API_KEY = "{openai_proj}"',
            f'OPENAI_LEGACY = "{openai_legacy}"',
            f'ANTHROPIC_API_KEY = "{anthropic}"',
            f'GEMINI_API_KEY = "{gemini}"',
            f'HF_TOKEN = "{huggingface}"',
            f'PYPI_TOKEN = "{pypi}"',
            f'NPM_TOKEN = "{npm}"',
        ]
    )
    findings = SecretScanner().scan_text(snippet, file_path="providers.env")

    expected_rules = [
        "SEC-GH-002",
        "SEC-OPENAI-001",
        "SEC-ANTHROPIC-001",
        "SEC-GCP-001",
        "SEC-HF-001",
        "SEC-PYPI-001",
        "SEC-NPM-001",
    ]
    titles = [f.title for f in findings]
    assert len(findings) == 8
    assert sum("SEC-OPENAI-001" in t for t in titles) == 2
    for rule_id in expected_rules:
        assert any(rule_id in t for t in titles)

    raw_secrets = [gh_fine, openai_proj, openai_legacy, anthropic, gemini, huggingface, pypi, npm]
    for finding in findings:
        assert "SEC-ENTROPY-001" not in finding.title
        assert finding.cwe_id == "CWE-798"
        if "SEC-PYPI-001" in finding.title or "SEC-NPM-001" in finding.title:
            assert finding.owasp_category == "A03:2025"
        else:
            assert finding.owasp_category == "A04:2025"
        for secret in raw_secrets:
            assert secret not in finding.description


def test_detects_db_uris_with_real_passwords_and_skips_placeholders() -> None:
    """Detecta e mascara senhas reais em DB URIs, ignorando placeholders conhecidos."""
    pg_pass = "Sup3rR3alDbK9zQ2mX"
    mysql_pass = "MySqlRealKey7788"
    mongo_pass = "M0ngoProdPass!94"
    redis_pass = "R3disAuthT0k3n99"
    rediss_pass = "RedissTlsAuth88x"
    inline_pass = "RealProdKey8899"

    snippet = "\n".join(
        [
            f'PG = "postgresql+asyncpg://appuser:{pg_pass}@prod-db.internal:5432/app"',
            f'MYSQL = "mysql+pymysql://svc:{mysql_pass}@db.prod:3306/orders"',
            f'MONGO = "mongodb+srv://writer:{mongo_pass}@cluster0.internal/events"',
            f'REDIS = "redis://:{redis_pass}@cache.prod:6379/0"',
            f'REDISS = "rediss://default:{rediss_pass}@cache-tls.prod:6380/0"',
            'SAFE_ENV = "postgresql://user:${DB_PASSWORD}@localhost:5432/db"',
            'SAFE_ANGLE = "postgresql://user:<password>@db.internal:5432/app"',
            'SAFE_CHANGE = "postgresql://user:changeme@db.internal:5432/app"',
            'SAFE_PASSWORD = "postgresql://user:password@db.internal:5432/app"',
            'SAFE_EXAMPLE = "postgresql://user:example@db.internal:5432/app"',
            'SAFE_YOUR = "postgresql://user:your_db_secret@db.internal:5432/app"',
            'SAFE_PLACEHOLDER = "postgresql://user:placeholder@db.internal:5432/app"',
            'SAFE_TEMPLATE = "postgresql://user:{{DB_PASS}}@db.internal:5432/app"',
            'SAFE_WIN_ENV = "postgresql://user:%DB_PASS%@db.internal:5432/app"',
            'SAFE_SHELL_ENV = "postgresql://user:$DB_PASS@db.internal:5432/app"',
            'SAFE_MASK = "postgresql://user:********@db.internal:5432/app"',
            'SAFE_REDIS = "redis://127.0.0.1:6379/0"',
            (
                'MIXED = "postgresql://u:${DB_PASS}@h/d" '
                f'REAL = "postgresql://u:{inline_pass}@h/d"'
            ),
        ]
    )
    findings = SecretScanner().scan_text(snippet, file_path="database.py")

    assert len(findings) == 6
    all_passwords = [pg_pass, mysql_pass, mongo_pass, redis_pass, rediss_pass, inline_pass]
    for finding in findings:
        assert "SEC-DBURI-001" in finding.title
        assert finding.severity == SeverityLevel.CRITICAL
        for pwd in all_passwords:
            assert pwd not in finding.description

    assert redact_secret(pg_pass) in findings[0].description
    assert findings[-1].line_number == 18
    assert redact_secret(inline_pass) == "*" * len(inline_pass)
    assert redact_secret(inline_pass) in findings[-1].description


def test_detects_mcp_json_high_entropy_secrets_without_duplicates() -> None:
    """Detecta segredos em pares JSON (mcp.json) e evita duplicidade quando Camada 1 casa."""
    brave_secret = "BS" + "A9fK2mP7xQ4vL8nR1wZ6tY3jH5cD0e"
    auth_secret = "x9" + "K2mP7qR4vL8nZ1wY6tJ3hC5bG0d"
    db_secret = "v7" + "Q2nM9kR4xL8pZ1wY6tJ3hF5cB0"
    openai_proj = "sk-" + "proj-" + "z9Y8x7W6v5U4t3S2r1Q0p9O8n7M6"

    mcp_json = (
        "{\n"
        '  "mcpServers": {\n'
        '    "brave-search": {\n'
        '      "env": {\n'
        f'        "BRAVE_API_KEY": "{brave_secret}",\n'
        f'        "AUTH_TOKEN": "{auth_secret}",\n'
        f'        "DATABASE_PASSWORD": "{db_secret}",\n'
        f'        "OPENAI_API_KEY": "{openai_proj}",\n'
        '        "FALLBACK_API_KEY": "your_openai_key_placeholder"\n'
        "      }\n"
        "    }\n"
        "  }\n"
        "}\n"
    )
    findings = SecretScanner().scan_text(mcp_json, file_path="mcp.json")

    assert len(findings) == 4
    entropy_findings = [f for f in findings if "SEC-ENTROPY-001" in f.title]
    openai_findings = [f for f in findings if "SEC-OPENAI-001" in f.title]
    assert len(entropy_findings) == 3
    assert len(openai_findings) == 1

    for finding in findings:
        for secret in (brave_secret, auth_secret, db_secret, openai_proj):
            assert secret not in finding.description


def test_rt02_tiered_secret_redaction() -> None:
    """RT-02: redação em faixas evita vazar parte significativa de segredos curtos."""
    assert redact_secret("") == ""
    assert redact_secret("12345678") == "********"
    assert redact_secret("123456789012345") == "*" * 15
    assert redact_secret("MySqlRealKey7788") == "My************88"
    assert redact_secret("Sup3rR3alDbK9zQ2mX") == "Su************mX"
    assert redact_secret("AKIAIOSFODNN7EXAMPLE") == "AKIA************MPLE"


def test_rt04_minified_json_layer1_and_layer2_no_suppression() -> None:
    """RT-04: Camada 1 não silencia Camada 2 em outro campo na mesma linha."""
    openai_proj = "sk-" + "proj-" + "z9Y8x7W6v5U4t3S2r1Q0p9O8n7M6"
    auth_secret = "x9" + "K2mP7qR4vL8nZ1wY6tJ3hC5bG0d"
    line = f'{{"OPENAI_API_KEY":"{openai_proj}","AUTH_TOKEN":"{auth_secret}"}}'

    findings = SecretScanner().scan_text(line, file_path="minified.json")

    assert len(findings) == 2
    titles = [f.title for f in findings]
    assert any("SEC-OPENAI-001" in t for t in titles)
    assert any("SEC-ENTROPY-001" in t for t in titles)
    for finding in findings:
        assert openai_proj not in finding.description
        assert auth_secret not in finding.description


def test_rt05_real_passwords_containing_placeholder_substrings_are_flagged() -> None:
    """RT-05: senhas reais contendo <, ${, ***, password ou example não são ignoradas."""
    passwords = [
        "p@ss<word>99!",
        "pre${real}secret",
        "abc***def123",
        "real_password_9xK2",
        "example_Prod!9xK2",
    ]
    snippet = "\n".join(
        f'URI_{idx} = "postgresql://app:{pwd}@db.internal:5432/app"'
        for idx, pwd in enumerate(passwords)
    )
    findings = SecretScanner().scan_text(snippet, file_path="db.py")

    assert len(findings) == len(passwords)
    for finding in findings:
        assert "SEC-DBURI-001" in finding.title
        for pwd in passwords:
            assert pwd not in finding.description


def test_rt06_unquoted_suffix_bearer_cli_and_http_userinfo() -> None:
    """RT-06: cobre env/YAML sem aspas, sufixos, Bearer, flags CLI e HTTP(S) userinfo."""
    gh_prod = "Ab9cD8eF7gH6iJ5kL4mN3oP2"
    api_v2 = "x9" + "K2mP7qR4vL8nZ1wY6tJ3hC"
    bearer = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." + "eyJzdWIiOiIxMjM0NSJ9.SflKxwRJSMeK"
    cli_key = "m8" + "N7bV6cX5zA4sD3fG2hJ1kL0p"
    http_pass = "Sup3rHttpPass99"

    snippet = "\n".join(
        [
            f"GITHUB_TOKEN_PROD={gh_prod} # inline comment",
            f"API_KEY_V2: {api_v2}",
            f"Authorization: Bearer {bearer}",
            f"mcp-server --api-key={cli_key}",
            f'ENDPOINT = "https://svc:{http_pass}@api.internal.example/v1/data"',
            "API_KEY=$ENV_VAR_LONG_NAME",
            'API_KEY=os.getenv("MY_KEY")',
            "Authorization: Bearer your_bearer_token_here",
            'CLEAN_URL = "https://api.example.com/v1/data"',
        ]
    )
    findings = SecretScanner().scan_text(snippet, file_path="runtime.env")

    assert len(findings) == 5
    titles = [f.title for f in findings]
    assert sum("SEC-ENTROPY-001" in t for t in titles) == 2
    assert any("SEC-BEARER-001" in t for t in titles)
    assert any("SEC-CLI-001" in t for t in titles)
    assert any("SEC-URL-001" in t for t in titles)
    for finding in findings:
        for secret in (gh_prod, api_v2, bearer, cli_key, http_pass):
            assert secret not in finding.description


def test_rt07_entropy_calibration_short_mixed_and_0x_hex() -> None:
    """RT-07: detecta segredos de 16-19 chars multi-classe e hex prefixado com 0x."""
    short_16 = "MyP4ss!9xK2mZ7qR"
    short_18 = "Ab9!Cd8@Ef7#Gh6$Ij"
    hex_0x = "0x" + "00112233445566778899aabb" + "00001111"

    snippet = "\n".join(
        [
            f'password = "{short_16}"',
            f'token = "{short_18}"',
            f'private_key = "{hex_0x}"',
            'low_class = "Abcd1234Abcd1234"',
        ]
    )
    findings = SecretScanner().scan_text(snippet, file_path="keys.py")

    assert len(findings) == 3
    for finding in findings:
        assert "SEC-ENTROPY-001" in finding.title
        for secret in (short_16, short_18, hex_0x):
            assert secret not in finding.description


def test_rt08_db_uri_edge_cases_and_linear_perf() -> None:
    """RT-08: suporta @ não codificado, senhas 4..7 e >128 chars, novos esquemas e O(n)."""
    at_pass = "p@ss@word99"
    short_pass = "ab12"
    long_pass = "A1b2C3d4" * 18  # 144 chars

    snippet = "\n".join(
        [
            f'AT = "postgresql://app:{at_pass}@db.internal:5432/app"',
            f'SHORT = "postgresql://app:{short_pass}@db.internal:5432/app"',
            f'LONG = "postgresql://app:{long_pass}@db.internal:5432/app"',
            'MARIADB = "mariadb://svc:MariaReal99@db.internal:3306/app"',
            'MSSQL = "mssql://sa:MsSqlReal99@db.internal:1433/master"',
            'AMQP = "amqp://mq:AmqpReal99@broker.internal:5672/"',
            'PSYCOPG = "postgresql+psycopg-binary://u:PsyReal99@db.internal:5432/app"',
        ]
    )
    findings = SecretScanner().scan_text(snippet, file_path="uris.py")

    assert len(findings) == 7
    assert all("SEC-DBURI-001" in f.title for f in findings)
    assert "****" in findings[1].description
    for finding in findings:
        for secret in (at_pass, short_pass, long_pass):
            assert secret not in finding.description

    adversarial = "postgresql://u:" + ("@" * 500) + "db.internal/x"
    start = time.perf_counter()
    SecretScanner().scan_text(adversarial, file_path="dos.py")
    elapsed_ms = (time.perf_counter() - start) * 1000
    assert elapsed_ms < 50.0


def test_rt09_provider_boundary_anthropic_testpypi_and_npmrc() -> None:
    """RT-09: fronteiras de prefixo, novos prefixos Anthropic, TestPyPI/>250 e .npmrc."""
    ant_admin = "sk-ant-" + "admin01-" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4"
    ant_oat = "sk-ant-" + "oat01-" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4"
    ant_ort = "sk-ant-" + "ort01-" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4"
    ant_api04 = "sk-ant-" + "api04-" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4"
    prefixed_openai = "KEY_" + "sk-" + "proj-" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4"
    testpypi = "pypi-" + "AgENdGVzdC5weXBpLm9yZw" + ("Ab12" * 16)
    long_pypi = "pypi-" + "AgEIcHlwaS5vcmc" + ("Xy98" * 70)
    npmrc_uuid = "123e4567-e89b-12d3-a456-426614174000"

    snippet = "\n".join(
        [
            ant_admin,
            ant_oat,
            ant_ort,
            ant_api04,
            prefixed_openai,
            testpypi,
            long_pypi,
            f"//registry.npmjs.org/:_authToken={npmrc_uuid}",
            "//registry.npmjs.org/:_authToken=${NPM_TOKEN}",
        ]
    )
    findings = SecretScanner().scan_text(snippet, file_path=".npmrc")

    assert len(findings) == 8
    titles = [f.title for f in findings]
    assert sum("SEC-ANTHROPIC-001" in t for t in titles) == 4
    assert sum("SEC-OPENAI-001" in t for t in titles) == 1
    assert sum("SEC-PYPI-001" in t for t in titles) == 2
    assert sum("SEC-NPM-002" in t for t in titles) == 1
    for finding in findings:
        assert finding.cwe_id == "CWE-798"
        if "SEC-PYPI-001" in finding.title or "SEC-NPM-002" in finding.title:
            assert finding.owasp_category == "A03:2025"
        else:
            assert finding.owasp_category == "A04:2025"
        assert npmrc_uuid not in finding.description


def test_rt10_inline_suppression_outside_quotes_and_scoped(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """RT-10: ignora # nosec em strings, respeita escopo por rule ID e audita sem vazar."""
    aws_key = "AK" + "IA" + "IOSFODNN7EXAMPLE"
    snippet = "\n".join(
        [
            f'IN_STRING = "{aws_key} # nosec"',
            f'WRONG_SCOPE = "{aws_key}"  # nosec: SEC-DBURI-001',
            f'RIGHT_SCOPE = "{aws_key}"  # nosec: SEC-AWS-001',
            f'BLANKET = "{aws_key}"  # secsentinel:ignore',
        ]
    )
    with caplog.at_level("INFO", logger="secsentinel.scanners.secrets.engine"):
        findings = SecretScanner().scan_text(snippet, file_path="suppressed.py")

    assert [f.line_number for f in findings] == [1, 2]
    assert "SEC-AWS-001" in caplog.text
    assert aws_key not in caplog.text


def test_rt18_long_minified_line_chunking_performance() -> None:
    """RT-18: detecta segredo além de 4096 chars e na fronteira de chunk em <500ms."""
    openai_proj = "sk-" + "proj-" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4"
    boundary_line = ("a" * 4088) + " " + openai_proj + " " + ("b" * 1000)
    boundary_findings = SecretScanner().scan_text(boundary_line, file_path="bundle.js")
    assert len(boundary_findings) == 1
    assert openai_proj not in boundary_findings[0].description

    huge_line = ("x" * 400_000) + " " + openai_proj + " " + ("y" * 110_000)
    start = time.perf_counter()
    findings = SecretScanner().scan_text(huge_line, file_path="huge.js")
    elapsed_ms = (time.perf_counter() - start) * 1000

    assert len(findings) == 1
    assert "SEC-OPENAI-001" in findings[0].title
    assert openai_proj not in findings[0].description
    assert elapsed_ms < 500.0
