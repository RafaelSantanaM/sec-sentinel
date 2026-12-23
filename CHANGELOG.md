# Changelog

Todas as mudanças relevantes do **SecSentinel** são documentadas neste arquivo.

O formato segue [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/) e
[Semantic Versioning](https://semver.org/lang/pt-BR/).

## [Unreleased]

### Adicionado
- **DAST ASVS 5.0, Anti-DNS Rebinding (IP Pinning), `probe-url` e Baseline — PR #4 (Onda 3):**
  - Validador SSRF compartilhado (`src/secsentinel/scanners/network.py`, puro stdlib):
    bloqueia CGNAT (`100.64.0.0/10`), sufixos `.internal`/`.localhost`/`.local`, `metadata.goog`,
    trailing dot (`localhost.`) e recursivamente IPv6 embutidos (`ipv4_mapped`, `sixtofour`,
    `teredo`). Reutilizado em `schemas/scan.py`, `scanners/dast/engine.py` e `cli.py`.
  - Anti-DNS Rebinding TOCTOU (`resolve_and_validate_target_dns` + `_PinnedHostTransport`):
    resolução DNS única, validação de todos os IPs, IP pinning com `Host` preservado,
    `trust_env=False` e `extensions["sni_hostname"]` como `str` ASCII (verificado em runtime
    com `httpx 0.29.0` + `httpcore 1.0.9` + `anyio 4.16.0`).
  - Corpo de resposta limitado via `_read_bounded_body()` (`64 KB`) em todas as sondas DAST.
  - 5 novas sondas ASVS 5.0 / OWASP A02:2025: `DAST-CORS-003` (`Origin: null` + credenciais),
    `DAST-COOKIE-001` (flags `Set-Cookie` sem jamais emitir valores), `DAST-CACHE-001`
    (`Cache-Control: no-store` em `2xx` com sessão/auth), `DAST-DISC-001` (OpenAPI/Swagger
    expostos) e `DAST-DISC-002` (introspecção GraphQL habilitada).
  - Subcomando CLI offline `probe-url` (`--format`, `--fail-on`, `--timeout`, `--no-discovery`)
    com validação prévia anti-SSRF e erros sanitizados.
  - Baseline auditável `.secsentinel-ignore.json` (`src/secsentinel/scanners/baseline.py`,
    `RT-10`) *fail-closed* com expiração obrigatória, dono, motivo, rejeição de wildcards e
    paths relativos, integrado a `scan_directory()` e `scan-dir --ignore-file`.
  - Alinhamento de persistência (`RT-P3-16`): `Finding.file_path` ampliado para `String(2048)`
    com migração `d4e8f1a2b3c4_widen_finding_file_path.py` e truncamento seguro em
    `ScanRepository.complete_scan_with_findings()`.
  - Documentação: ADR `docs/adr/0003-dast-asvs5-dns-pinning-and-baseline.md`.
  - Hardening Red Team → Blue Team PR #4 (`RT-01`..`RT-13`): `Accept-Encoding: identity` +
    `aiter_raw()` com bloqueio de respostas comprimidas (`RT-01`, `RT-13`),
    `sanitize_url_for_output()` (`RT-02`), gate pré-parse anti-bypass + IPv4 não canônico +
    NAT64/site-local/IDNA (`RT-03`, `RT-07`, `RT-10`, `RT-11`), `safe_json_loads()` (`RT-05`),
    parser de cookies `last-wins` + prefixos `__Secure-`/`__Host-` (`RT-04`, `RT-12`),
    `DAST-CACHE-001` em `2xx`/`3xx`/`4xx` com token exato (`RT-08`), CORS multi-header
    (`RT-09`), validação estrita de OpenAPI/Swagger/GraphQL (`RT-13`) e baseline com UTC,
    `line_number` exato e avisos em `stderr` (`RT-06`). (`RT-14` → PR #5; `RT-15` → PR #6.)
- **Taxonomia Estruturada de Achados (`cwe_id` e `owasp_category`) — PR #3 (Onda 2):**
  - Novos campos opcionais em `RawFinding`, `Finding` (`String(32)`/`String(64)` nullable) e
    `FindingRead`, com migração Alembic `9c4f2a7b1e30_add_finding_taxonomy_fields.py`.
  - Propagação ponta a ponta em `ScanRepository`, `ScanService`, `worker/tasks.py` e no CLI
    (`format_scan_json()` e linha `Taxonomia :` em `format_scan_text()`).
  - Mapeamento CWE/OWASP 2025 em todas as regras existentes de `SecretScanner` (`CWE-798`,
    `A04:2025` / `A03:2025` para PyPI e npm), `APIProber` (DAST) e `SASTEngine`.
- **`SASTEngine` 2026 (`src/secsentinel/scanners/sast/engine.py`):**
  - Resolução de aliases de import (`import X as Y`, `from X import Y as Z`), isolamento de
    escopo por função/classe e rastreamento de handles (`tarfile`, `zipfile`, `requests.Session`,
    `httpx.*Client`) e taint de saídas de LLMs.
  - `SAST-XSS-001` (`CWE-79`, `A05:2025`, HIGH `7.5`): `jinja2.Environment` sem/com
    `autoescape=False` e `markupsafe.Markup`/`flask.Markup` dinâmico.
  - `SAST-SSTI-001` (`CWE-1336`, `A05:2025`, CRITICAL `9.1`): `jinja2.Template` /
    `flask.render_template_string` com entrada não constante.
  - `SAST-ERR-001` (`CWE-755`, `A10:2025`, MEDIUM `5.3`): `except:` nu ou amplo contendo
    apenas `pass` e/ou `...`.
  - `SAST-PATH-001` (`CWE-22`, `A01:2025`, HIGH `8.1`): extração `tarfile` sem
    `filter="data"`/`tarfile.data_filter` e `zipfile.ZipFile.extractall()`.
  - `SAST-TLS-001` (`CWE-295`, `A04:2025`, HIGH `7.4`): `verify=False` em `requests`/`httpx`/
    clientes rastreados, `ssl._create_unverified_context()`, `check_hostname = False` e
    `verify_mode = ssl.CERT_NONE`.
  - `SAST-LLM-001` (`CWE-94`, `LLM10:2026 / ASI05:2026`, CRITICAL `9.6`): saída de LLM fluindo
    para `eval`, `exec`, `os.system`, `os.popen`, `subprocess.*` (mesmo `shell=False`) ou
    `.execute`/`.executemany`/`.raw`.
  - Supressão inline `# nosec` / `# secsentinel:ignore` via `tokenize.COMMENT` com escopo
    opcional por rule ID e log `INFO` auditável (paridade RT-10).
- **Higiene de CLI (RT-15 e RT-17):**
  - `local_scanner._is_excluded()` (RT-15): `fnmatch.fnmatchcase` determinístico em POSIX;
    padrões sem `/` não removem mais subdiretórios aninhados homônimos.
  - `cli.main()` (RT-17): tratamento limpo e sanitizado de `KeyboardInterrupt` (exit `130`),
    `EOFError` (exit `1`) e `PermissionError`/`OSError` (exit `1`).
- **`SecretScanner` 2026 (`src/secsentinel/scanners/secrets/engine.py`):**
  - `SEC-GH-002`: detecção de GitHub Fine-Grained PAT (`github_pat_...`).
  - `SEC-OPENAI-001`: chaves OpenAI (`sk-proj-`, `sk-svcacct-`, `sk-admin-` e legado `T3BlbkFJ`).
  - `SEC-ANTHROPIC-001`: chaves Anthropic (`sk-ant-api03-...`).
  - `SEC-GCP-001`: chaves Google / Gemini (`AIza...`).
  - `SEC-HF-001`: tokens Hugging Face (`hf_...`).
  - `SEC-PYPI-001`: tokens de publicação PyPI (`pypi-AgEIcHlwaS5vcmc...`).
  - `SEC-NPM-001`: tokens npm (`npm_...`).
  - `SEC-DBURI-001`: URIs PostgreSQL, MySQL, MongoDB e Redis/Rediss com senha embutida,
    redação obrigatória da senha e filtragem de placeholders conhecidos.
  - Suporte a atribuições JSON / `mcp.json` em `GENERIC_SECRET_ASSIGNMENT_RE` com
    quantificadores estritamente limitados (anti-ReDoS).
- **DAST (`src/secsentinel/scanners/dast/engine.py`):**
  - `DAST-HDR-005`: detecção de vazamento de tecnologia via header `X-Powered-By` (INFO, CVSS 2.0).
- **CLI offline (`src/secsentinel/scanners/local_scanner.py` e `src/secsentinel/cli.py`):**
  - Subcomando `scan-dir` executando Secrets + SAST Python AST localmente sem `.env`, banco ou Redis.
  - Suporte a `--format text|json`, `--exclude` e `--fail-on block|warn|none`.
  - Proteção anti-symlink, verificação de contenção de path, filtro de binários e limite de 512 KB.
- **Hardening Red Team → Blue Team (RT-01..RT-14, RT-16, RT-18):**
  - `scanners/sanitize.py`: sanitização compartilhada contra ANSI, caracteres de controle e bidi.
  - `seed.py` (RT-01): exige `ENVIRONMENT` explícito em `os.environ` e executa `engine.dispose()`
    apenas quando `session_factory is None`.
  - `cli.py` (RT-03): erros Pydantic em `create-admin` formatados com `include_input=False` e
    `include_url=False`.
  - `SecretScanner` (RT-02, RT-04..RT-10, RT-18): redação em faixas, janelas sobrepostas para
    linhas `>4096`, supressão Camada 2 por sobreposição de span, placeholders exatos/ancorados,
    parser O(n) via `rsplit("@", 1)` para DB/HTTP URIs, suporte unquoted/`Bearer`/CLI flags,
    calibração de entropia (`16..19` chars e hex `0x`), fronteiras `(?<![A-Za-z0-9])`,
    `SEC-NPM-002` (`.npmrc`), Anthropic `api|admin|oat|ort`, PyPI `pypi-AgE{50,1024}` e
    parsing seguro de `# nosec` / `// nosec` fora de strings com escopo opcional e log.
  - `local_scanner.py` (RT-11..RT-13, RT-16): `O_NOFOLLOW`/`O_NONBLOCK`, BOM UTF-16/UTF-8,
    warning para arquivos `>512 KB`, arquivos adicionais (`.npmrc`, `.pypirc`, `.netrc`, `.pgpass`,
    `.pem`, `.key`, `.properties`, `.conf`, `Dockerfile.*`, `Containerfile.*`) e saída sanitizada.
  - `dast/engine.py` (RT-14): sanitização ANSI/bidi e redação de segredos em `Server` e
    `X-Powered-By`.
- **Hardening Red Team → Blue Team PR #3 (`RT-P3-01`..`RT-P3-15`, `RT-P3-17`):**
  - `SASTEngine`: `# nosec` *fail-closed* ancorado em `tokenize.COMMENT`, `_eval_const_bool`,
    allowlist estática de `import *`, `self_types` por classe, `:=`/tuple unpack,
    `env.from_string`, `requests.api.*`/`httpx.stream`/`VerifyMode.CERT_NONE`,
    `TarFile.{gzopen,bz2open,xzopen,taropen}`/unbound/`shutil.unpack_archive`, `select_autoescape`/
    `lambda`/`Markup(base=...)`, taint LLM (`json.loads`, `.json()`, `dict`, mutação de lista,
    LCEL `|`, `.beta.chat.completions.create`) com isenção de queries parametrizadas e gating SQL,
    `SAST-ERR-001` ampliado e matching SQL O(N) em slice de 4096 chars.
  - `local_scanner.py` e `sanitize.py`: walk POSIX via `dir_fd`/`O_NOFOLLOW`/`O_DIRECTORY` e
    guard de reparse points no Windows, glob consciente de segmentos (`**`) com poda segura,
    checagem `\x00` no buffer limitado inteiro, aviso quando `--exclude` zera arquivos e
    sanitização `single_line=True` + bidi (`\u200e`, `\u200f`, `\u061c`).
  - `cli.py`: mensagens estáticas em `PermissionError`/`FileNotFoundError`/`OSError` (sem
    vazar paths) e captura genérica sanitizada em `create-admin`. (`RT-P3-16` adiado para PR #4.)
- **Documentação:** ADRs `docs/adr/0001-secrets-2026-and-local-cli.md` e
  `docs/adr/0002-sast-2026-and-finding-taxonomy.md`, além deste `CHANGELOG.md`.

### Segurança
- Guard *fail-fast* em `seed_demo_data()` (`src/secsentinel/seed.py`) restringindo a execução
  exclusivamente a `development` e `testing` (CWE-1392 / OWASP A07:2025).
- Imports *lazy* de banco/segurança/settings em `src/secsentinel/cli.py` para manter o
  modo offline completamente desacoplado de credenciais de runtime.
- Remoção de prefixos `postgres://`, `postgresql://` e `postgresql+asyncpg://` de
  `SAFE_PLACEHOLDER_PREFIXES`.
- Alinhamento da documentação de tratamento de exceções (`main.py` e `README.md`) ao
  **OWASP Top 10:2025** (`A02:2025` / `A07:2025` / `A10:2025`).

## [0.1.0] - 2026-01-01

### Adicionado
- Plataforma DevSecOps assíncrona com FastAPI, PostgreSQL 16 (SQLAlchemy 2.0 Async), Redis 7 e
  Celery Worker (JSON-only, container non-root `UID 10001`).
- Motores iniciais: `SecretScanner` (AWS, GitHub clássico, PEM, Stripe, Slack + entropia de
  Shannon), `SASTEngine` (Python AST) e `APIProber` (anti-SSRF DNS, headers, CORS, JWT `alg: none`).
- Motor de cálculo de risco (`PASS` / `WARN` / `BLOCK`) baseado no Princípio do Elo Mais Fraco.
- Autenticação Argon2id + JWT estrito, RBAC, proteção Anti-BOLA/IDOR, rate limiting e handlers
  anti-CWE-209.
- Probes `/health`, `/healthz` e `/ready`, CLI `create-admin`, manifests Kubernetes em `/k8s`,
  Docker Compose e esteira CI (`Ruff` + `Bandit` + `MyPy` + `Pytest >= 85%`).
