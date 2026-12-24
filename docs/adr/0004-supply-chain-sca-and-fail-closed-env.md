# ADR 0004 — Motor Supply Chain / SCA, `ENVIRONMENT` Fail-Closed e Hardening de Baseline (`RT-14`)

- **Status:** Aceito
- **Data:** 2026-12-24
- **Contexto Relacionado:** PR #5 (Onda 4) — `ScannerCategory.SUPPLY_CHAIN`, Motor 4 (`scanners/supply_chain/`), enriquecimento OSV opt-in, pinagem SHA no CI, `Settings.ENVIRONMENT` *fail-closed* e baseline `O(F + E)` / `--max-baseline-days` (`RT-14`)

## Contexto

Com os motores de Secrets, SAST e DAST concluídos nas Ondas 1–3 (`ADR 0001`–`0003`),
três riscos prioritários de cadeia de suprimentos e operação permaneciam abertos:

1. **Ausência de auditoria Supply Chain / SCA (OWASP A03:2025):** Workflows GitHub Actions
   não eram verificados quanto a tags mutáveis, injeção de expressões em `run:` ou
   `permissions: write-all`. Manifestos Python (`requirements*.txt`, `pyproject.toml`) e
   Node (`package.json`) não eram inspecionados para pacotes não fixados, origens inseguras,
   hooks npm maliciosos ou pacotes comprometidos/críticos de 2025–2026.
2. **Default inseguro de `Settings.ENVIRONMENT`:** O campo possuía default `"development"`,
   permitindo inicialização acidental em modo permissivo (Swagger exposto, `seed.py`
   elegível) quando a variável fosse omitida em produção.
3. **Escalabilidade e TTL máximo do baseline (`RT-14`):** `apply_baseline_with_stats()`
   fazia busca linear `O(F × E)` sobre as entradas carregadas, e não havia flag de política
   para impor um TTL máximo (`--max-baseline-days`) em CI.

## Decisões

1. **`ScannerCategory.SUPPLY_CHAIN` e Migração Alembic:**
   - Adicionado `SUPPLY_CHAIN = "supply_chain"` em `secsentinel.models.finding.ScannerCategory`.
   - Criada migração reversível `alembic/versions/e7f9a1b2c3d5_add_supply_chain_category.py`
     (`down_revision = "d4e8f1a2b3c4"`) atualizando `scanner_category_enum` (`native_enum=False`).
   - `calculate_risk_assessment()` inclui `"supply_chain"` automaticamente em
     `category_breakdown` por iterar sobre `ScannerCategory`.

2. **Motor 4 Puro — Supply Chain / SCA (`src/secsentinel/scanners/supply_chain/`):**
   - Implementado exclusivamente com stdlib (`re`, `tomllib`) e helpers compartilhados
     (`safe_json_loads`, `sanitize_terminal_text`), sem depender de `pyyaml`, FastAPI,
     SQLAlchemy, Redis ou `core.config.settings`.
   - **GitHub Actions (`.github/workflows/*.yml|.yaml`):**
     - `SCA-GHA-001` (`CWE-829`, `A03:2025`, HIGH `7.5`): `uses:` fora de SHA-1 completo de
       40 hex (ignora `./...` e `docker://...` exceto `:latest`).
     - `SCA-GHA-002` (`CWE-78`, `A03:2025`, CRITICAL `9.0`): interpolação de contextos
       externos (`github.event.issue.*`, `pull_request.*`, `comment.body`, `head_ref`,
       `commits.*.message`, etc.) em `run:` (single-line e blocos `|` / `>`).
     - `SCA-GHA-003` (`CWE-250`, `A03:2025`, MEDIUM `5.5`): `permissions: write-all`.
   - **Manifestos Python (`requirements*.txt`, `pyproject.toml`) e Node (`package.json`):**
     - `SCA-DEP-001` (`CWE-1104`, `A03:2025`, MEDIUM `5.3`): pacotes sem versão, curingas
       `*`, `latest`, origens `http://`/`git+http://` ou VCS `@main`/`@master`. Em
       `pyproject.toml`, limites inferiores válidos de biblioteca (`fastapi>=0.115.0`) são
       preservados sem falsos positivos.
     - `SCA-COMP-001` (`CWE-1357`, `A03:2025`, CRITICAL `9.8`–`10.0`): base offline curada
       2025–2026 com normalização PEP 503, remoção de extras (`[proxy]`) e comparação
       semver por intervalos (`==`, `^`, `~`, `~=`, `>=`, `<=`, `<`, `>`, `||`, `-`).
     - `SCA-NPM-001` (`CWE-506`, `A03:2025`, HIGH `8.8`): lifecycle hooks npm
       (`preinstall`, `install`, `postinstall`, `prepare`) com indicadores de download ou
       execução shell remota (`curl`, `wget`, `powershell`, `iwr`, `bash -c`, `sh -c`,
       `node -e`, `base64 -d`, `/dev/tcp`, `nc `).

3. **Enriquecimento Online Opt-In via OSV (`osv_client.py`):**
   - `query_osv_vulnerabilities()` consulta `https://api.osv.dev/v1/querybatch` apenas quando
     `--check-osv` (`check_osv=True`) é passado explicitamente.
   - Defesa em profundidade: lotes de até `100` pacotes, teto total de `500`,
     `follow_redirects=False`, `trust_env=False`, `Accept-Encoding: identity`, rejeição de
     qualquer `Content-Encoding` não-identity e leitura bruta `aiter_raw()` limitada a
     `512 KiB`. Erros são normalizados em `OSVQueryError` sem vazar tracebacks.

4. **Dogfooding no CI e Endurecimento de Runtime (`ENVIRONMENT` + `RT-14`):**
   - `.github/workflows/ci.yml` passa a fixar `actions/checkout` e `actions/setup-python` em
     SHAs completos de 40 caracteres verificados.
   - `Settings.ENVIRONMENT` perde o default `"development"` e passa a falhar *fail-closed*
     na inicialização quando omitido.
   - `baseline.apply_baseline_with_stats()` indexa entradas por `(rule_id, file_path)` para
     complexidade `O(F + E)`, e `load_baseline(..., max_ttl_days=...)` +
     `scan-dir --max-baseline-days` rejeitam entradas com validade acima da política.

## Alternativas Consideradas

- **Adicionar `pyyaml` como dependência direta para ler workflows:** Rejeitado para evitar
  expandir a árvore de dependências e superfície de parsing; parsing linear com regex
  limitada (anti-ReDoS) cobre exatamente as construções de risco sem instanciar objetos YAML.
- **Consultar `api.osv.dev` por padrão em `scan-dir`:** Rejeitado para preservar a garantia
  100% offline/air-gapped por padrão da CLI.
- **Rejeitar `>=` em `pyproject.toml`:** Rejeitado por gerar falsos positivos sistemáticos em
  bibliotecas Python idiomáticas que especificam limites mínimos em vez de lockfile exato.

## Consequências

- **Positivos:** Cobertura dos 4 pilares clássicos (Secrets, SAST, DAST e Supply Chain/SCA),
  pipeline CI do próprio repositório aderente à política `SCA-GHA-001`, menor risco de
  configuração silenciosa em produção e escalabilidade linear no baseline.
- **Trade-offs:** A base offline `SCA-COMP-001` requer atualização periódica para novos
  incidentes; para cobertura contínua de CVEs recomenda-se habilitar `--check-osv` em
  ambientes CI com saída controlada para `api.osv.dev`.

## Hardening Pós-Auditoria (Red Team → Blue Team)

Foram aplicados no PR #5 os ajustes aceitos/modificados (`RT-01`..`RT-13`, `RT-14a..d`,
`RT-14f`, `RT-14g`):

- **Redação e sanitização compartilhada (`RT-03`, `sanitize.py`):** `redact_and_sanitize()`
  redige credenciais em URLs (`urlsplit` + fallback `://user:pass@` para `git+https://`,
  `git+ssh://`, `http://`, `https://`, `ftp://`, `git://`, `ssh://`), parâmetros sensíveis
  em query/fragment (`token`, `private_token`, `api_key`, `password`, `sig`, `x-amz-*`,
  `gitlab-ci-token`, etc.) e remove ANSI/C0/C1/bidi convertendo `\r`/`\n`/`\t` em espaço.
- **Validação estrita de TTL (`RT-12`, `RT-14a`, `baseline.py`):** `validate_days_bound()`
  bloqueia `bool`, tipos não inteiros e valores fora de `1..3650` (impedindo `OverflowError`).
- **Migração Alembic endurecida (`RT-04`, `e7f9a1b2c3d5`):** tuplas estáticas, inspeção de
  check constraints com fallback seguro em modo `--sql`, `batch_alter_table(..., recreate="always")`
  em SQLite, `CHECK` explícito em PostgreSQL/SQLite (`VARCHAR(12)`) e guarda *fail-closed*
  em `downgrade()` bloqueando reversão quando há linhas `SUPPLY_CHAIN`.
- **OSV client endurecido (`RT-02`, `RT-11`, `RT-14c`):** deduplicação determinística por
  `(ecosystem, name, version)` antes do teto `500`, validação estrita `len(results) == len(batch)`
  com `zip(..., strict=True)`, enriquecimento `GET /v1/vulns/{id}` (IDs validados por regex,
  `Semaphore(5)`, teto `max_enrich=100`, degradação graciosa para `HIGH`/`7.5`) e calculadora
  CVSS v3.0/v3.1 pura em stdlib (aritmética inteira FIRST.org `Roundup`) com fallback de
  severidade textual (`database_specific` / `ecosystem_specific`).
- **Regras SCA ampliadas (`RT-01`, `RT-05`..`RT-10`, `RT-14f`, `RT-14g`):**
  - `SCA-GHA-001`: `docker://` exige digest `@sha256:<64hex>`; strip apenas de `#` precedido
    por whitespace; suporte a `.github/actions/*/action.yml|.yaml` (`SCA-GHA-001`/`002`
    apenas; `003` exclusivo de workflows).
  - `SCA-GHA-002`: extrator linear `O(n)` `extract_gha_expressions()` (aspas simples com `''`,
    `}` em strings, multiline), blocos/quoted/plain/flow mappings, normalização de colchetes
    e tiers (`github.event.*`/`head_ref` → `CRITICAL 9.0`; `inputs.*`/`ref_name` → `MEDIUM 5.5`).
  - `SCA-GHA-003`: indentação dinâmica, blocos multiline, flow mappings e âncoras/alias YAML
    de salto único (imune a alias bombs).
  - `requirements*.txt`: `iter_logical_lines()` (continuação `\` ímpar, teto `64 KiB`),
    elegibilidade para `reqs.txt`/`*.requirements.txt`/`requirements/*.txt`, flags
    `--trusted-host` e `--index-url`/`-i`/`--extra-index-url` (allowlist oficial PyPI),
    esquemas `git://`/`ftp://`/`git+http://`/`git+git://`, `--editable=`, PEP 508 e SCP.
  - `pyproject.toml`: `[build-system].requires`, `[dependency-groups]` (PEP 735),
    `[tool.poetry.*]` e log sanitizado explícito de `tomllib.TOMLDecodeError` (`RT-14f`).
  - `package.json`: aliases `npm:<pkg>@<spec>`, ranges `N.x`/`N.M.x`, tags mutáveis,
    shorthands `github:/gitlab:/bitbucket:/gist:` sem SHA-40, protocolos seguros
    `workspace:/file:/catalog:/patch:`, hooks extras e shadow copy anti-ofuscação
    (`c'u'rl`, `c\url`) com tiers `HIGH`/`8.8` e `MEDIUM`/`5.5` (`fetch(`, `cmd /c`).
- **CLI e execução offline (`RT-13`, `RT-14b`, `RT-14d`):** `PinnedPackage` movido para
  `engine.py` e `__getattr__` lazy em `supply_chain/__init__.py` + import tardio de
  `osv_client` em `cli.py` (funciona sem `httpx` offline); `suppressed_count` e
  `long_lived_baseline_count` adicionados ao JSON; `_run_osv_sync()` seguro sob event loop ativo.

### Backlog Adiado
- `RT-14e` → adiado para **PR #6**.
- Motor completo de macro-vetores CVSS v4.0 → adiado para **PR #6** (`CVSS:4.0` sem
  `database_specific.severity` usa fallback conservador `HIGH`/`7.5`).
