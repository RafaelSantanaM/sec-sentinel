# Changelog

Todas as mudanças relevantes do **SecSentinel** são documentadas neste arquivo.

O formato segue [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/) e
[Semantic Versioning](https://semver.org/lang/pt-BR/).

## [Unreleased]

### Adicionado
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
- **Documentação:** ADR `docs/adr/0001-secrets-2026-and-local-cli.md` e este `CHANGELOG.md`.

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
