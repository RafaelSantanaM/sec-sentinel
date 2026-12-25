# Changelog

Todas as mudanças relevantes do **SecSentinel** são documentadas neste arquivo.

O formato segue [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/) e
[Semantic Versioning](https://semver.org/lang/pt-BR/).

## [0.3.0] - 2026-12-25

### Adicionado
- **Camada de IA Plugável (Ollama Local + Gemini + OpenAI-compatible BYOK) — Onda 8:**
  - Novo pacote de domínio puro `src/secsentinel/ai/` (`__init__.py`, `models.py`, `redactor.py`,
    `prompt.py` em stdlib pura e `providers.py` exportado *lazy* usando apenas `httpx`, sem
    novas dependências de runtime e sem migrações de banco).
  - Redação integral de segredos (`redact_for_ai`) mascarando 100% de cada span detectado pelo
    `SecretScanner` e blocos PEM completos ou truncados (`[REDACTED:SEC-PRIVKEY-001]`), além
    de sanitização ANSI/controle/bidi preservando quebras de linha e heurísticas lineares de
    prompt injection (`detect_prompt_injection_markers`).
  - Construção de prompts defensivos (`UNTRUSTED_SCAN_DATA_{nonce}`), teto de `25` achados /
    `8.000` chars de snippet / `24.000` chars totais e parsing JSON estrito (rejeita
    `NaN`/`Infinity`, índices inválidos e `"critical"` em hipóteses; força
    `source="ai_assisted"` e `advisory_only=True`).
  - Adaptadores `OllamaProvider` (loopback-only), `GeminiProvider` (header `x-goog-api-key`,
    nunca `?key=`) e `OpenAICompatibleProvider` (HTTPS + `Bearer` + Anti-SSRF + DNS pinning
    via `_PinnedHostTransport` + allowlist `allowed_hosts`).
  - Endpoint stateless `POST /api/v1/ai/analyze/{scan_id}` (opt-in via
    `SECSENTINEL_AI_ENABLED`, rate limit `10/minute`, enforcement BOLA, BYOK via
    `X-AI-Api-Key` sem persistência ou log, `release_connection()` antes da chamada HTTP).
  - Flags opt-in `--ai-provider`, `--ai-model`, `--ai-base-url` e `--ai-timeout` em `scan-dir`
    e `submit` (chave exclusivamente via env vars, sem alterar `verdict` ou `exit_code`).
  - ADR `docs/adr/0008-pluggable-ai-copilot-owasp-llm-defenses.md` e suíte offline
    `tests/unit/test_ai_copilot.py`.
- **Portal "VirusTotal" Submission Engine (API + CLI) — Onda 7:**
  - Novo pacote de domínio puro `src/secsentinel/submissions/` (`__init__.py`, `archive.py`,
    `engine.py`) com detecção por *magic bytes*, zero escrita em disco (`io.BytesIO` + chunks
    de `64 KiB`), limites anti-bomba (`10 MiB` upload, `50 MiB` extraído, `512 KiB`/arquivo,
    `1.000` membros, razão `50:1`), bloqueio de Zip-Slip/symlinks/hardlinks/FIFOs/dispositivos/
    duplicatas/ZIP criptografado e descarte seguro de compactados aninhados.
  - Helpers compartilhados `is_eligible_artifact_file()` e `decode_text_bytes()` expostos em
    `scanners/local_scanner.py` sem alterar o comportamento do `scan-dir`.
  - Migração Alembic `f8a2b3c4d5e6_add_artifact_submission_fields.py` adicionando
    `ScanType.ARTIFACT_AUDIT`, colunas nulas `artifact_sha256` (indexada), `artifact_kind` e
    `ruleset_version` em `scans`, com `downgrade()` *fail-closed* online e PostgreSQL `--sql`.
  - Endpoints `/api/v1/submissions/file` (streaming `application/octet-stream` + `X-Filename`,
    sem `python-multipart`), `/api/v1/submissions/url` (Anti-SSRF + `dast_prober` injetável) e
    `/api/v1/submissions/hash/{sha256}` com deduplicação SHA-256 isolada por usuário (BOLA) e
    `ruleset_version`.
  - Novo subcomando CLI `submit` (arquivos/compactados locais offline e URLs HTTP/HTTPS).
  - ADR `docs/adr/0007-virustotal-submission-engine-and-safe-archives.md` e suíte
    `tests/unit/test_submissions.py`.
- **Threat Intelligence Auto-Sync Oficial (CISA KEV & FIRST EPSS) — Onda 6:**
  - Novo pacote de domínio puro `src/secsentinel/intel/` (`__init__.py`, `store.py`, `feeds.py`,
    `enricher.py`), com `store.py` e `enricher.py` em stdlib pura e importação *lazy* de
    `feeds.py` (`httpx`) para preservar execução offline.
  - Persistência atômica (`0o700`, `tempfile` + `fsync` + `os.replace`) em
    `threat-intel-snapshot.json` com proteção anti-symlink (`O_NOFOLLOW`), teto de `16 MiB`,
    validação estrita de esquema v1/CVEs/EPSS e integridade SHA-256 canônica verificada via
    `hmac.compare_digest`.
  - Sincronização oficial (`https://www.cisa.gov/...` e `https://api.first.org/data/v1/epss`)
    com allowlist estrita de hosts, `follow_redirects=False`, `trust_env=False`,
    `Accept-Encoding: identity`, leitura limitada `aiter_raw()`, lotes de `100` CVEs
    (`Semaphore(4)`), *fail-closed* para CISA KEV e fallback com preservação de cache EPSS.
  - Campo aditivo `cve_ids: tuple[str, ...] = ()` em `RawFinding`, populado em `SCA-COMP-001`
    (`supply_chain/engine.py`) e `SCA-OSV-001` (`osv_client.py`), enriquecendo achados sem
    rebaixamento em `local_scanner.py` e `ScanService` antes do `RiskEngine` v2.
  - Subcomandos CLI `sync-intel` e `intel-status` (offline) e flags `--intel-dir`/`--no-intel`
    em `scan-dir`.
  - Endpoints `GET /api/v1/intel/status` (autenticado, sem paths locais — `CWE-209`) e
    `POST /api/v1/intel/sync` (RBAC `ADMIN`, HTTP `202 Accepted`, dispatcher injetável).
  - Agendamento periódico via Celery Beat (`secsentinel.sync_threat_intel`, JSON-only),
    configurações `THREAT_INTEL_*` em `core/config.py`, diretório `/var/lib/secsentinel/intel`
    no `Dockerfile` e serviço `beat` + volume `inteldata` (`api:ro`, `worker:rw`) no
    `docker-compose.yml`.
  - ADR `docs/adr/0006-threat-intel-auto-sync-cisa-kev-epss.md` e suíte
    `tests/unit/test_threat_intel.py`.

## [0.2.0] - 2026-12-24

### Adicionado
- **RiskEngine v2 (CVSS v4.0, EPSS, CISA KEV), `RT-14e`, `RT-15`, K8s Zero-Trust e Kit OSS — PR #6 (Onda 5):**
  - Nova calculadora pura em stdlib `src/secsentinel/services/cvss.py` compartilhando
    `calculate_cvss_v3_base_score()`, implementando `calculate_cvss_v4_base_score()` (validação
    estrita das 11 métricas obrigatórias, rejeição de duplicatas/tokens inválidos/entradas `> 512`
    chars, tolerância a métricas opcionais Threat/Env/Supplemental e grupos EQ1–EQ4 ancorados nos
    vetores canônicos FIRST v4.0) e `parse_cvss_vector_score()`.
  - `osv_client.py` reutiliza `services/cvss.py` (sem duplicar v3), aceita `CVSS_V4` e propaga
    `cvss_vector` em `RawFinding`.
  - Campos aditivos em `RawFinding` (`epss_score`, `in_cisa_kev`, `cvss_vector`) e marcação
    `in_cisa_kev=True` para advisories CISA KEV confirmados (`react-server-dom-*` /
    `CVE-2025-55182`, `next` / `CVE-2025-66478`, `langflow` / `CVE-2026-9202`).
  - `RiskEngine` v2 com `PriorityTier` (`immediate_kev`, `fix_first`, `fix_next`, `monitor`,
    `schedule`), `kev_findings_count`, `max_epss_score`, sanitização estrita de EPSS
    (rejeita `bool`, `NaN`, `Inf`, `-Inf`, `< 0` e `> 1`) e compatibilidade retroativa 100%
    quando não há sinais KEV/EPSS.
  - Propagação aditiva em `ScanExecutiveReport`, `ScanService` e CLI `local_scanner.py`
    (JSON e texto com `Prioridade`, `[CISA KEV]` e `EPSS: X.XX`).
  - `RT-14e`: substituição de `_find_literal_line()` (`O(D × L)`) por índices lineares de
    passagem única (`_build_toml_line_index` e `_build_json_key_line_index`, `O(L + D)`) em
    `scanners/supply_chain/engine.py`.
  - `RT-15`: helper `_clean_db_text()` em `ScanRepository` removendo bytes `\x00` antes do
    truncamento de persistência, além de `batch_alter_table(..., recreate="always")` em SQLite
    e guarda *fail-closed* no `downgrade()` de `d4e8f1a2b3c4_widen_finding_file_path.py`.
  - `k8s/networkpolicy.yaml` (default-deny, `api` ingress `8000` + egress DNS/DB/Redis,
    `worker` sem ingress + egress HTTP/HTTPS público bloqueando faixas privadas/metadata/CGNAT)
    e comentário em `k8s/deployment.yaml` orientando pinagem por `@sha256:...`.
  - Alvo `make self-scan` (`scan-dir src --format text --fail-on warn`) integrado a `make ci`.
  - Kit Open Source: `LICENSE` (MIT), `SECURITY.md`, `CONTRIBUTING.md`,
    `docs/adr/0005-risk-engine-v2-k8s-netpol-and-oss-release.md` e `README.md` atualizado.
  - Suíte `tests/unit/test_cvss_and_risk_v2.py` cobrindo CVSS v3/v4, `RiskEngine` v2, KEV,
    `local_scanner`, `RT-14e`, `RT-15` e `k8s/networkpolicy.yaml`.
  - Nota: `.github/workflows/ci.yml` mantido inalterado neste PR por restrição de escopo
    `workflow` do token GitHub (patch separado).
- **Supply Chain / SCA (Motor 4), `ENVIRONMENT` Fail-Closed e Baseline `RT-14` — PR #5 (Onda 4):**
  - `ScannerCategory.SUPPLY_CHAIN = "supply_chain"` em `src/secsentinel/models/finding.py` com
    migração Alembic reversível `alembic/versions/e7f9a1b2c3d5_add_supply_chain_category.py`.
  - Novo pacote de domínio puro `src/secsentinel/scanners/supply_chain/` (`__init__.py`,
    `engine.py`, `osv_client.py`), sem dependências de `pyyaml`, FastAPI, SQLAlchemy, Redis ou
    `core.config.settings`:
    - GitHub Actions: `SCA-GHA-001` (actions sem SHA-1 de 40 hex; ignora `./` e `docker://`
      salvo `:latest`), `SCA-GHA-002` (injeção de contextos `github.event.*` / `github.head_ref`
      em `run:` inline ou bloco `|`/`>`) e `SCA-GHA-003` (`permissions: write-all`).
    - Python (`requirements*.txt` e `pyproject.toml` via stdlib `tomllib`) e Node
      (`package.json` via `safe_json_loads`): `SCA-DEP-001` (pacotes não fixados, curingas `*`,
      `latest`, `http://`, `git+http://` e VCS `@main`/`@master`, preservando limites `>=`
      válidos em `pyproject.toml`), `SCA-COMP-001` (base curada 2025–2026 com normalização
      PEP 503, remoção de extras e comparação semver por intervalos) e `SCA-NPM-001`
      (lifecycle hooks npm suspeitos).
    - Enriquecimento online *opt-in* via `https://api.osv.dev/v1/querybatch` (`--check-osv` /
      `check_osv=True`), em lotes de até `100` (teto `500`), `follow_redirects=False`,
      `trust_env=False`, `Accept-Encoding: identity`, bloqueio de respostas comprimidas e
      leitura bruta `aiter_raw()` limitada a `512 KiB` (`SCA-OSV-001`).
  - Integração em `local_scanner.py` (incl. elegibilidade para `requirements*.txt`) e CLI
    `scan-dir` (`--check-osv`, `--max-baseline-days` com tratamento sanitizado de
    `OSVQueryError`).
  - Dogfooding em `.github/workflows/ci.yml`: pinagem de `actions/checkout` e
    `actions/setup-python` em SHAs completos de 40 caracteres.
  - `RT-14` em `scanners/baseline.py`: índice `(rule_id, file_path)` tornando
    `apply_baseline_with_stats()` `O(F + E)` e política `max_ttl_days` *fail-closed* em
    `load_baseline()`.
  - Hardening Red Team → Blue Team PR #5 (`RT-01`..`RT-13`, `RT-14a..d`, `RT-14f`, `RT-14g`):
    `redact_and_sanitize()` compartilhado (`sanitize.py`), `validate_days_bound()` (`1..3650`,
    sem `bool`), migração `e7f9a1b2c3d5` endurecida (SQLite batch + PostgreSQL CHECK explícito
    + guarda *fail-closed* em `downgrade()`), `osv_client.py` com deduplicação pré-teto,
    validação de tamanho de lote, enriquecimento `GET /v1/vulns/{id}` (`Semaphore(5)`,
    `max_enrich=100`) e calculadora CVSS v3.0/v3.1 pura em stdlib; `engine.py` com `docker://`
    `@sha256:<64hex>`, extrator linear `extract_gha_expressions()`, `.github/actions/*/action.yml`,
    âncoras YAML de salto único, `iter_logical_lines()`, `--trusted-host`/índices pip,
    PEP 735/Poetry/`TOMLDecodeError` logado, aliases `npm:`, ranges `N.x`, anti-ofuscação em
    hooks npm, imports *lazy* sem `httpx` offline, `suppressed_count`/`long_lived_baseline_count`
    no JSON e suporte a event loop ativo em `_run_osv_sync()`. (`RT-14e` e CVSS v4.0 → PR #6.)
  - Documentação: ADR `docs/adr/0004-supply-chain-sca-and-fail-closed-env.md`.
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
- `Settings.ENVIRONMENT` (`src/secsentinel/core/config.py`) tornou-se obrigatório (*fail-closed*,
  sem default `"development"`), impedindo inicialização acidental em modo permissivo.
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
