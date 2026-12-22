# ADR 0001 — Expansão do SecretScanner (2026), Guard de Seed e CLI Offline `scan-dir`

- **Status:** Aceito
- **Data:** 2026-12-21
- **Contexto Relacionado:** PR #2 (Onda 1) — Hardening de Detecção e Dogfooding

## Contexto

Com a publicação do **OWASP Top 10:2025** (`A02:2025 Security Misconfiguration`,
`A07:2025 Authentication Failures` e `A10:2025 Mishandling of Exceptional Conditions`) e os
relatórios de vazamento de credenciais de **2026** (como o *State of Secrets Sprawl* da
GitGuardian), três lacunas foram identificadas no SecSentinel:

1. **Novos formatos de segredos de IA, ecossistemas de pacotes e MCP:** O `SecretScanner`
   cobria AWS, GitHub clássico (`ghp_`, etc.), PEM, Stripe e Slack, mas não detectava
   GitHub Fine-Grained PATs (`github_pat_`), chaves de provedores de IA (OpenAI `sk-proj-` /
   legado `T3BlbkFJ`, Anthropic `sk-ant-api03-`, Google/Gemini `AIza`, Hugging Face `hf_`),
   tokens de publicação (`pypi-`, `npm_`), URIs de banco/cache com senha embutida nem pares
   chave-valor JSON típicos de arquivos `mcp.json`.
2. **Risco CWE-1392 no `seed.py`:** `seed_demo_data()` cria credenciais demonstrativas e um
   token JWT de 24 horas sem verificar `settings.ENVIRONMENT`. Uma execução acidental em
   `staging` ou `production` violaria o princípio *fail-fast* e OWASP `A07:2025`.
3. **Lacuna de header no DAST e ausência de CLI offline:** O `APIProber` não reportava o
   header `X-Powered-By`, e não havia um comando local offline capaz de executar *dogfooding*
   (Secrets + SAST) no próprio repositório sem `.env`, PostgreSQL, Redis ou `JWT_SECRET_KEY`.

## Decisões

1. **Guard *fail-fast* em `seed_demo_data()` (`src/secsentinel/seed.py`):**
   Recusar imediatamente com `RuntimeError` sempre que `settings.ENVIRONMENT` não for
   `"development"` ou `"testing"`.
2. **Regras 2026 *ReDoS-safe* no `SecretScanner` (`src/secsentinel/scanners/secrets/engine.py`):**
   - Adicionar `SEC-GH-002`, `SEC-OPENAI-001`, `SEC-ANTHROPIC-001`, `SEC-GCP-001`,
     `SEC-HF-001`, `SEC-PYPI-001`, `SEC-NPM-001` e `SEC-DBURI-001` com quantificadores
     estritamente limitados e sem quantificadores aninhados abertos.
   - Iterar via `finditer()` na Camada 1 para não mascarar uma credencial real após um
     placeholder na mesma linha, mantendo supressão da Camada 2 quando a Camada 1 já emitiu
     um achado.
   - Filtrar placeholders conhecidos em `SEC-DBURI-001` e remover prefixos de banco de
     `SAFE_PLACEHOLDER_PREFIXES`.
   - Sempre aplicar `redact_secret()` no valor capturado (incluindo `match.group(1)` de URIs
     de banco) antes de compor `RawFinding.description`.
   - Expandir `GENERIC_SECRET_ASSIGNMENT_RE` com chaves opcionais entre aspas, prefixo
     limitado e quantificadores de espaço limitados para cobrir Python, YAML, `.env` e JSON
     (`mcp.json`).
3. **Detecção de `X-Powered-By` (`DAST-HDR-005`):**
   Adicionar verificação no `_inspect_security_headers()` em
   `src/secsentinel/scanners/dast/engine.py` com severidade `INFO` (CVSS `2.0`), sanitizando
   e truncando o valor do cabeçalho antes de gravá-lo na descrição.
4. **CLI offline `scan-dir` (`src/secsentinel/scanners/local_scanner.py` e `cli.py`):**
   - Isolar a varredura de diretório em módulo de domínio puro (`local_scanner.py`), sem
     importar FastAPI, SQLAlchemy, Redis ou `core.config.settings`.
   - Percorrer arquivos com `os.walk(..., followlinks=False)`, ignorar diretórios/arquivos
     symlink, validar contenção via `resolve(strict=True).relative_to(root_resolved)`,
     ignorar arquivos binários (byte `\x00` nos primeiros 1024 bytes) e impor limite de
     `512 KB` com verificação pós-leitura (anti-TOCTOU).
   - Tornar *lazy* os imports de banco/segurança/settings em `secsentinel.cli` para permitir
     execução de `python -m secsentinel.cli scan-dir .` sem `.env` nem `JWT_SECRET_KEY`.

## Alternativas Consideradas

- **Integrar `gitleaks` ou `detect-secrets` como binário externo:** Rejeitado para manter o
  motor de domínio 100% Python, determinístico, sem dependências externas no container e
  aderente ao objetivo educacional/arquitetural do SecSentinel.
- **Bloquear `seed.py` apenas via Makefile/documentação:** Rejeitado por ser frágil; a defesa
  precisa existir no próprio código executável (*fail-fast*).
- **Exigir `.env` mínimo também no CLI:** Rejeitado por inviabilizar *dogfooding* rápido e
  uso seguro em pipelines de CI sem provisionamento de segredos.

## Trade-offs e Consequências

- **Positivos:**
  - Maior cobertura contra credenciais reais de IA, pacotes e bancos em código e `mcp.json`.
  - Proteção garantida contra execução acidental de seed em produção/staging.
  - Auditoria local reprodutível em formato texto e JSON com exit codes prontos para CI.
  - Garantia estrutural contra ReDoS, vazamento em relatórios e symlink traversal.
- **Trade-offs:**
  - `scan-dir` cobre apenas Secrets e SAST; DAST continua exigindo endpoint HTTP ativo.
  - Heurística de `SEC-DBURI-001` e Camada 2 podem gerar alertas em fixtures de teste que
    simulem credenciais realistas, exigindo placeholders explícitos ou `# secsentinel:ignore`
    auditável quando justificado.
  - A regra de placeholders exatos/ancorados evita falsos negativos em senhas reais contendo
    palavras comuns (`password`, `example`, `<`, `${`, `***`), com eventual ruído menor em
    valores sintéticos não padronizados.

## Hardening Pós-Auditoria (Red Team → Blue Team)

Foram incorporados no PR #2 os seguintes ajustes de segurança e robustez:

- **RT-01 (`seed.py`):** Exigência explícita de `ENVIRONMENT` em `os.environ` (`development`,
  `dev`, `test`, `testing`) e descarte do `engine` global apenas quando `session_factory is None`.
- **RT-02 (`redact_secret`):** Mascaramento em faixas (`<=15`: 100%, `16..19`: máx. 2 chars/ponta,
  `>=20`: 4 chars/ponta).
- **RT-03 (`cli.py`):** Formatação de `ValidationError` com `include_input=False` e
  `include_url=False` + sanitização de saída.
- **RT-04 / RT-18 (`SecretScanner`):** Supressão da Camada 2 por sobreposição de span (não mais
  por linha inteira) e janelamento sobreposto (`4096/512`) com deduplicação para linhas longas.
- **RT-05 / RT-08 (`SEC-DBURI-001`):** Placeholders exatos/ancorados (sem lista de senhas do repo)
  e parsing O(n) via `rsplit("@", 1)` suportando `@` não codificado, senhas `4..512` chars e
  esquemas `mariadb`/`mssql`/`sqlserver`/`amqp`/`oracle`/drivers com `-`.
- **RT-06 / RT-07 / RT-09:** Atribuições sem aspas e chaves com sufixo, `Authorization: Bearer`,
  flags CLI/MCP, URLs HTTP(S) com userinfo, calibração de entropia (`16..19` chars multi-classe e
  hex `0x`), fronteiras `(?<![A-Za-z0-9])`, Anthropic `api|admin|oat|ort`, PyPI `pypi-AgE{50,1024}`
  e `.npmrc` `_authToken` (`SEC-NPM-002`).
- **RT-10:** Supressão inline `# nosec` / `// nosec` / `# secsentinel:ignore` somente fora de
  strings literais, com escopo opcional por rule ID e log de auditoria sem vazar o segredo.
- **RT-11 / RT-12 / RT-13 / RT-16 (`local_scanner.py`):** Abertura segura com `O_NOFOLLOW` e
  `O_NONBLOCK`, detecção de BOM UTF-16/UTF-8 antes da checagem de byte nulo (`8192`), warning para
  arquivos `>512 KB`, inclusão de `.npmrc`/`.pypirc`/`.netrc`/`.pgpass`/`.pem`/`.key`/
  `.properties`/`.conf`/`Dockerfile.*`/`Containerfile.*` e sanitização ANSI/bidi em texto.
- **RT-14 (`dast/engine.py`):** Sanitização ANSI/controle/bidi + redação de segredos nos headers
  `Server` e `X-Powered-By` via `scanners/sanitize.py` e `redact_secrets_in_text()`.

### Backlog Adiado
- **PR #3:** RT-06 (multiline), RT-11 (`dir_fd`/`openat` traversal em POSIX), RT-12 (streaming de
  arquivos grandes), RT-15 (unificação de regras de exclusão) e RT-17 (contrato de exceções no CLI).
- **PR #4:** Baseline `.secsentinel-ignore`.
- **PR #5:** Remoção do default de `Settings.ENVIRONMENT`.
