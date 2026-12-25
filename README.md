# 🛡️ SecSentinel — Plataforma DevSecOps de Auditoria de Pull Requests e APIs

[![CI Pipeline](https://img.shields.io/badge/CI%20Gate-Ruff%20%2B%20Bandit%20%2B%20MyPy%20%2B%20Pytest%20%3E%3D%2085%25-brightgreen?logo=githubactions&logoColor=white)](.github/workflows/ci.yml)
[![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![SQLAlchemy 2.0](https://img.shields.io/badge/SQLAlchemy-2.0%20Async-D71F00)](https://www.sqlalchemy.org/)
[![Docker & K8s Ready](https://img.shields.io/badge/Cloud%20Native-Docker%20%2B%20Kubernetes-2496ED?logo=kubernetes&logoColor=white)](k8s/)

**SecSentinel** é uma plataforma assíncrona Open Source (`v0.3.0`, licença MIT) de automação de segurança (**AppSec / DevSecOps**) projetada para auditar Pull Requests, APIs REST, artefatos compactados e cadeias de suprimentos. Combina quatro motores independentes de análise (**Secret Scanning por Entropia de Shannon**, **SAST via Python AST**, **Mini-DAST API Prober** e **Supply Chain / SCA**) com **Threat Intelligence oficial (CISA KEV & FIRST EPSS)**, o **Portal de Submissão por SHA-256**, o **RiskEngine v2 (CVSS v3.1 / v4.0 + EPSS + CISA KEV)** baseado no **Princípio do Elo Mais Fraco** e uma **Camada de IA Plugável opcional (advisory-only: Ollama local, Gemini e OpenAI-compatible BYOK)** para atuar como **Quality Gate automatizado (`PASS` / `WARN` / `BLOCK`)** em esteiras de CI/CD.

---

## ⚡ Quickstart "Zero Friction" para Recrutadores (2 Comandos)

Suba toda a infraestrutura (PostgreSQL 16, Redis 7, Migrations Alembic, API FastAPI, Celery Worker e **Seed automático com Token JWT pré-gerado**) em apenas **2 comandos**:

```bash
make setup
make up
```

Ao final do `make up`, o terminal exibirá automaticamente:
- 🌐 **Swagger UI Interativo:** [`http://localhost:8000/docs`](http://localhost:8000/docs)
- 🩺 **Readiness & Deep Health Check:** [`http://localhost:8000/healthz`](http://localhost:8000/healthz)
- 👤 **Usuário de Teste Pré-Cadastrado:** `admin@secsentinel.local` / `senha123` (Role: `ADMIN`)
- 📊 **Scan Demonstrativo Pré-Populado:** `00000000-0000-0000-0000-000000000001` (Veredito: `BLOCK`, Risk Score: `10.0`)
- 🔑 **Token JWT Válido (24h):** Pronto para copiar e colar no botão **Authorize** do Swagger ou usar via [`requests.http`](requests.http) no VS Code / Cursor!

### Comandos Úteis do `Makefile`
| Comando | O que faz |
| :--- | :--- |
| `make setup` | Cria o `.env` a partir do `.env.example` e gera uma `JWT_SECRET_KEY` criptográfica de 256 bits automaticamente |
| `make up` | Constrói a imagem multi-stage non-root, sobe os containers, aguarda healthchecks, roda migrações e executa o Seed |
| `make seed` | Reexecuta o Seed idempotente e imprime novamente o painel com a URL do Swagger e um Token JWT válido |
| `make test` | Executa a suíte de testes automatizados com relatório de cobertura no terminal (`>= 85%`) |
| `make self-scan` | Executa dogfooding offline do SecSentinel sobre o próprio diretório `src/` (`--fail-on warn`) |
| `make ci` | Roda localmente toda a esteira DevSecOps (`ruff check`, `Bandit`, `mypy src`, `pytest --cov` e `self-scan`) |
| `make down` | Para e remove todos os containers e redes de forma limpa |

---

## 🏗️ Arquitetura do Sistema (Clean Architecture + Processamento Assíncrono)

O projeto segue rigorosamente a **Regra da Dependência** da Clean Architecture combinada com o padrão **Service-Repository**: os motores de segurança (`src/secsentinel/scanners/`) são pacotes de domínio puros e determinísticos, 100% desacoplados de frameworks web (FastAPI) e de ORM (SQLAlchemy).

```mermaid
flowchart LR
    Client["Dev / GitHub Webhook"] -->|"POST /api/v1/scans (JWT + Rate Limit)"| API["FastAPI Gateway"]
    API -->|"1. Valida SSRF & Persiste PENDING"| DB[("PostgreSQL 16 (Async)")]
    API -->|"2. Enfileira Job (JSON-only)"| Redis[("Redis 7 Broker")]
    Redis -->|"3. Consome Task"| Worker["Celery Worker (Non-Root)"]

    subgraph Motores de Seguranca Puros
        Worker --> Secrets["Scanner 1: Secret & Shannon Entropy"]
        Worker --> SAST["Scanner 2: Python AST SAST"]
        Worker --> DAST["Scanner 3: Mini-DAST API Prober"]
        CLI["CLI Offline (scan-dir / probe-url)"] --> SCA["Scanner 4: Supply Chain / SCA"]
    end

    Secrets --> Risk["RiskEngine v2 (CVSS v3.1/v4.0 + EPSS + KEV)"]
    SAST --> Risk
    DAST --> Risk
    SCA --> Risk
    Risk -->|"4. Salva Findings & Score"| DB
    Client -->|"GET /api/v1/scans/{id}/report (BOLA Check)"| API
```

---

## 🔬 Os 4 Motores de Segurança e o Motor de Risco

### 1. Motor de Detecção de Credenciais (`scanners/secrets/engine.py`)
- **Assinaturas Determinísticas 2026 (Regex *ReDoS-safe*):** Detecta AWS Access Keys (`AKIA...`), GitHub Classic e Fine-Grained Tokens (`ghp_...`, `github_pat_...`), chaves de IA (**OpenAI** `sk-proj-`/`sk-svcacct-`/`sk-admin-`/legado `T3BlbkFJ`, **Anthropic** `sk-ant-api03-`, **Google/Gemini** `AIza...`, **Hugging Face** `hf_...`), tokens de pacotes (**PyPI** `pypi-...`, **npm** `npm_...`), **URIs de Banco/Cache** com senha embutida (`postgres`, `mysql`, `mongodb`, `redis`/`rediss`, ignorando placeholders conhecidos), Slack Tokens, Stripe Live Keys e blocos de chaves privadas (`RSA`/`OPENSSH`/`EC`).
- **Análise Matemática de Entropia de Shannon ($H(X)$):** Calcula a incerteza informacional em bits por caractere para identificar segredos genéricos de alta aleatoriedade em atribuições Python/YAML/`.env` e pares chave-valor **JSON / `mcp.json`** (ex: `"BRAVE_API_KEY"`, `"AUTH_TOKEN"`, `"DATABASE_PASSWORD"`):
  $$H(X) = -\sum P(x_i) \log_2 P(x_i)$$
- **Zero-Trust Redaction (`redact_secret`):** O segredo capturado (incluindo senhas embutidas em URIs de banco) é mascarado imediatamente em memória (`AKIA****MPLE`) antes de instanciar o objeto `RawFinding`, garantindo que o banco de dados, o CLI e os logs jamais se tornem um repositório de credenciais vazadas.

### 2. Motor SAST via Abstract Syntax Tree (`scanners/sast/engine.py`)
- Analisa código Python convertendo-o em uma **Árvore Sintática Abstrata (`ast.parse`)** sem jamais executar o código não confiável, com resolução de aliases de import, isolamento de escopo por função/classe, rastreamento de handles/taint de LLMs e supressão `# nosec` / `# secsentinel:ignore` baseada em `tokenize.COMMENT` (imune a strings literais):
  - **`SAST-EXEC-001` (`CWE-95` / `A05:2025`):** Uso de `eval()` ou `exec()`.
  - **`SAST-CMD-001` / `SAST-CMD-002` (`CWE-78` / `A05:2025`):** Execução de comandos via `os.system()`, `os.popen()` ou `subprocess.*(..., shell=True)`.
  - **`SAST-SQLI-001` (`CWE-89` / `A05:2025`):** Construção dinâmica de queries SQL via `f-strings` (`ast.JoinedStr`), concatenação (`+`/`%`) ou `.format()` em atribuições ou `.execute()`/`.executemany()`/`.raw()`.
  - **`SAST-DESER-001` / `SAST-DESER-002` (`CWE-502` / `A08:2025`):** Deserialização arbitrária via `pickle`/`marshal` ou `yaml.load()` sem `SafeLoader`.
  - **`SAST-CRYPTO-001` (`CWE-328` / `A04:2025`):** Uso de algoritmos de hash criptograficamente quebrados (`hashlib.md5`, `hashlib.sha1`).
  - **`SAST-XSS-001` (`CWE-79` / `A05:2025`):** `jinja2.Environment()` sem `autoescape` ou com `autoescape=False`; `markupsafe.Markup()` / `flask.Markup()` com expressão dinâmica.
  - **`SAST-SSTI-001` (`CWE-1336` / `A05:2025`):** `jinja2.Template()` ou `flask.render_template_string()` com entrada não constante.
  - **`SAST-ERR-001` (`CWE-755` / `A10:2025`):** `except:` nu ou amplo (`Exception`/`BaseException`) contendo apenas `pass` e/ou `...`.
  - **`SAST-PATH-001` (`CWE-22` / `A01:2025`):** Extração `tarfile` sem `filter="data"`/`tarfile.data_filter` (TarSlip) e `zipfile.ZipFile.extractall()` (ZipSlip).
  - **`SAST-TLS-001` (`CWE-295` / `A04:2025`):** `verify=False` em `requests`/`httpx`/sessões rastreadas, `ssl._create_unverified_context()`, `.check_hostname = False` e `.verify_mode = ssl.CERT_NONE`.
  - **`SAST-LLM-001` (`CWE-94` / `LLM10:2026 / ASI05:2026`):** Saída não confiável de LLMs (`openai`, `anthropic`, `google.genai`, `langchain_*`, `litellm`) fluindo para `eval`/`exec`, `os.system`/`os.popen`, `subprocess.*` (inclusive `shell=False`) ou `.execute`/`.executemany`/`.raw`.
- **Taxonomia Estruturada:** Todos os achados de Secrets, SAST e DAST expõem os campos opcionais `cwe_id` e `owasp_category` em `RawFinding`, no banco PostgreSQL (`findings`), nos endpoints REST (`FindingRead` / `ScanExecutiveReport`) e na CLI offline (`--format json` e linha `Taxonomia :` no formato texto).

### 3. Motor Mini-DAST / API Prober (`scanners/dast/engine.py`)
- Audita endpoints HTTP/HTTPS em execução usando `httpx.AsyncClient` com `follow_redirects=False`, `trust_env=False` e leitura de corpo limitada (`64 KB`) via streaming:
  - **Prevenção de DNS Rebinding Anti-SSRF com IP Pinning (`resolve_and_validate_target_dns` + `_PinnedHostTransport`):** Reutiliza `scanners/network.py` (CGNAT `100.64.0.0/10`, `.internal`/`.localhost`/`.local`, trailing dots e IPv6 embutidos `::ffff:*`/`6to4`/`Teredo`), resolve o DNS uma única vez, valida todos os IPs e fixa a conexão ao IP validado preservando `Host` e `sni_hostname` TLS.
  - **Auditoria de Security Headers:** Verifica `Strict-Transport-Security` (HSTS), `Content-Security-Policy` (CSP), `X-Content-Type-Options: nosniff`, vazamento de versões no banner `Server` (`DAST-HDR-004`) e vazamento de tecnologia no header `X-Powered-By` (`DAST-HDR-005`).
  - **Auditoria Ativa de CORS:** Detecta reflexão de origem arbitrária com credenciais (`DAST-CORS-001`, CVSS `9.1`) e `Origin: null` com credenciais (`DAST-CORS-003`, CVSS `8.1`).
  - **Higiene de Sessão e Cache (ASVS 5.0 V7):** Inspeciona flags `Secure`, `HttpOnly` e `SameSite` em `Set-Cookie` sem jamais registrar valores (`DAST-COOKIE-001`, CVSS `5.4`) e exige `Cache-Control: no-store` sem `public` em respostas `2xx` com sessão/auth (`DAST-CACHE-001`, CVSS `4.3`).
  - **Sonda de Bypass JWT `alg: none` e Descoberta:** Testa rejeição de JWT sem assinatura (`DAST-JWT-001`, CVSS `9.8`), exposição de `/openapi.json`, `/swagger.json` e `/docs` (`DAST-DISC-001`, CVSS `5.3`) e introspecção GraphQL em `/graphql` (`DAST-DISC-002`, CVSS `5.3`).

### 4. Motor Supply Chain / SCA (`scanners/supply_chain/`)
- **Auditoria Offline (`engine.py` — puro stdlib, sem `pyyaml`):**
  - **GitHub Actions (`.github/workflows/*.yml|.yaml`):** detecta actions sem pinagem por commit SHA-1 de 40 caracteres (`SCA-GHA-001`), interpolação de contextos externos em `run:` (`SCA-GHA-002`) e `permissions: write-all` (`SCA-GHA-003`).
  - **Manifestos Python (`requirements*.txt`, `pyproject.toml`) e Node (`package.json`):** detecta pacotes sem versão, curingas `*`, `latest`, origens `http://`/`git+http://` ou VCS `@main`/`@master` (`SCA-DEP-001`), preservando limites mínimos válidos (`>=`) em `pyproject.toml`.
  - **Pacotes Comprometidos/Críticos 2025–2026 (`SCA-COMP-001`, `CWE-1357`):** base offline com normalização PEP 503 e comparação semver por intervalos cobrindo React2Shell (`CVE-2025-55182`), Next.js RSC (`CVE-2025-66478`), `pgserve`, `plain-crypto-js`, `litellm` e `langflow`.
  - **Lifecycle Hooks npm (`SCA-NPM-001`, `CWE-506`):** identifica `preinstall`/`install`/`postinstall`/`prepare` com indicadores de download ou execução remota/shell.
- **Enriquecimento Online Opt-In (`osv_client.py`):** consulta `https://api.osv.dev/v1/querybatch` apenas com `--check-osv` (`follow_redirects=False`, `trust_env=False`, `Accept-Encoding: identity`, bloqueio de compressão e teto bruto de `512 KiB`, mapeado como `SCA-OSV-001`).

### 5. RiskEngine v2 & Calculadora CVSS (`services/risk_engine.py`, `services/cvss.py`)
- Calculadora pura em stdlib para **CVSS v3.0/v3.1** e **CVSS v4.0** (Base Score com grupos EQ1–EQ4, rejeição de duplicatas/entradas malformadas e tolerância a métricas opcionais Threat/Env/Supplemental).
- Aplica o **Princípio do Elo Mais Fraco (*Worst-Case Base + Cumulative Penalty*)** enriquecido com sinais threat-aware (**CISA KEV** e **EPSS**), mantendo 100% de compatibilidade retroativa quando não há dados de exploração.
- Emite veredito de esteira (`SecurityVerdict`: **`PASS`**, **`WARN`** ou **`BLOCK`**) e faixa de priorização (`PriorityTier`: **`immediate_kev`**, **`fix_first`**, **`fix_next`**, **`monitor`**, **`schedule`**).
- **Advisories CISA KEV confirmados** (`react-server-dom-*` / `CVE-2025-55182`, `next` / `CVE-2025-66478`, `langflow` / `CVE-2026-9202`) escalam automaticamente para `BLOCK`, `risk_score >= 9.0` e `immediate_kev`.

---

## 💻 CLI Offline (`scan-dir`, `probe-url`, `submit`, `sync-intel` e `intel-status`)

O módulo `secsentinel.scanners.local_scanner`, o pacote `secsentinel.submissions` e os subcomandos `scan-dir`, `probe-url`, `submit` e `intel-status` em `secsentinel.cli` executam auditoria local (**Secrets + SAST Python AST + Supply Chain/SCA**), análise segura em memória de arquivos/`.zip`/`.tar`/`.tar.gz` com digest SHA-256, sondagem ativa Mini-DAST e inspeção de snapshot CISA KEV/EPSS sem exigir `.env`, `JWT_SECRET_KEY`, PostgreSQL ou Redis. O subcomando explícito `sync-intel` baixa e verifica os feeds oficiais (`www.cisa.gov` e `api.first.org`) gravando um snapshot atômico com integridade SHA-256. A travessia não segue symlinks (`followlinks=False`), valida contenção no diretório alvo, ignora arquivos binários, aplica limite de **512 KB** por arquivo e suporta baseline auditável `.secsentinel-ignore.json` (*fail-closed*, lookup `O(F + E)` e política opcional `--max-baseline-days`).

### Copiloto de IA Plugável (Opcional / Advisory-Only — `src/secsentinel/ai/`)
- **Zero novas dependências e stateless:** utiliza apenas `httpx` para **Ollama** (restrito a loopback), **Gemini** (`x-goog-api-key`, nunca query string) e **OpenAI / OpenAI-compatible** (HTTPS + `Bearer` + allowlist + DNS pinning). Chaves BYOK (`X-AI-Api-Key` ou env vars) e respostas nunca são gravadas no banco ou em logs.
- **Invariante anti-prompt injection e anti-downgrade:** todo segredo é 100% redigido antes do envio, dados não confiáveis são isolados em delimitadores com nonce criptográfico (`UNTRUSTED_SCAN_DATA_{nonce}`) e a IA **jamais** altera ou rebaixa `RawFinding`, `risk_score`, `verdict` ou `priority_tier`.
- **CLI opt-in:** `scan-dir` e `submit` aceitam `--ai-provider`, `--ai-model`, `--ai-base-url` e `--ai-timeout` (chaves apenas via `SECSENTINEL_AI_API_KEY`, `GEMINI_API_KEY` ou `OPENAI_API_KEY`).

### Endpoints de Submissão (`/api/v1/submissions/*`)
- `POST /api/v1/submissions/file`: recebe stream binário bruto (`application/octet-stream` + header opcional `X-Filename`, sem `python-multipart`, limite de `10 MiB`), extrai compactados exclusivamente em memória e deduplica por SHA-256/usuário/ruleset (`200` cache hit / `201` novo scan).
- `POST /api/v1/submissions/url`: executa auditoria síncrona Mini-DAST com proteção Anti-SSRF e cache por hash canônico da URL.
- `GET /api/v1/submissions/hash/{sha256}`: consulta resultado concluído por hash SHA-256 (64 hex) com isolamento BOLA.
- Decisão arquitetural completa em [`docs/adr/0007-virustotal-submission-engine-and-safe-archives.md`](docs/adr/0007-virustotal-submission-engine-and-safe-archives.md).

```bash
# Varredura legível no terminal (retorna exit code 1 se veredito == BLOCK)
python -m secsentinel.cli scan-dir .

# Saída estruturada em JSON ignorando testes, baseline com TTL máximo e falhando em WARN
python -m secsentinel.cli scan-dir . --format json --exclude tests --ignore-file .secsentinel-ignore.json --max-baseline-days 90 --fail-on warn

# Enriquecimento online opt-in de dependências fixadas via api.osv.dev
python -m secsentinel.cli scan-dir . --check-osv --fail-on block

# Sincronização oficial de Threat Intelligence (CISA KEV + FIRST EPSS)
python -m secsentinel.cli sync-intel --format json

# Inspeção 100% offline do snapshot local (falha se MISSING/STALE/CORRUPTED)
python -m secsentinel.cli intel-status --max-age-hours 48 --fail-if-stale

# Varredura offline usando snapshot específico (ou desabilitando enriquecimento com --no-intel)
python -m secsentinel.cli scan-dir . --intel-dir /var/lib/secsentinel/intel

# Modo apenas relatório (sempre exit code 0 quando o diretório é válido)
python -m secsentinel.cli scan-dir ./src --fail-on none

# Varredura offline com triagem consultiva opcional (Ollama local ou BYOK via env var)
python -m secsentinel.cli scan-dir . --ai-provider ollama --ai-model llama3.2
GEMINI_API_KEY="<sua-chave>" python -m secsentinel.cli submit ./artefato.zip --ai-provider gemini --format json

# Sondagem DAST offline com anti-SSRF e IP pinning (sem sondas de descoberta)
python -m secsentinel.cli probe-url https://api.exemplo.com/v1/health --timeout 5 --no-discovery --format json
```

---

## 🔒 Defesa em Profundidade da Própria Plataforma (Self-Hardening)

| Camada | Ameaça Mitigada (OWASP / CWE) | Implementação no SecSentinel |
| :--- | :--- | :--- |
| **Configuração** | Fail-Open / Vazamento de Secrets em Logs (`OWASP A02:2025`) | `pydantic-settings` com `SecretStr` e validação *Fail-Fast* (recusa chaves JWT < 32 bytes ou `DEBUG=True` em produção). |
| **Seed Demonstrativo** | Credenciais Padrão em Produção (`CWE-1392` / `OWASP A07:2025`) | `seed_demo_data()` aborta com `RuntimeError` fora de `development` ou `testing`. |
| **Autenticação** | Brute-Force, GPU Cracking & JWT Forgery (`OWASP A07:2025`) | Hashing **Argon2id** (`pwdlib`), JWT com claims `jti`/`type`/`role` estritos, bloqueio de `alg: none` e proteção contra *Token Type Confusion*. |
| **Autorização** | BOLA / IDOR (OWASP API1:2023) | Chaves primárias `UUIDv4` + validação de propriedade no `ScanService` (`DEVELOPER` só acessa seus próprios scans; `AUDITOR`/`ADMIN` possuem visão global). |
| **Fila & Workers** | Pickle Deserialization RCE & Container Breakout | Celery travado exclusivamente em `accept_content=["json"]` e Dockerfile multi-stage rodando sob usuário Linux sem privilégios (`UID 10001`). |
| **Rede & Entrada** | Server-Side Request Forgery (SSRF - API7:2023) | Dupla camada Anti-SSRF: validação de URL/IP no schema Pydantic + validação de resolução DNS anti-rebinding no DAST. |
| **Observabilidade** | Falsos Positivos em Load Balancers | Separação entre Liveness (`/health`) e Readiness ativa (`/healthz` e `/ready`) que testa `SELECT 1` no PostgreSQL e `PING` no Redis com medição de latência. |
| **Tratamento de Erros** | Stack Trace Disclosure (`CWE-209` / `OWASP A02:2025` / `A10:2025`) | `unhandled_exception_handler` global que registra o traceback apenas nos logs internos e retorna resposta HTTP 500 sanitizada. |

---

## ☸️ Orquestração Cloud-Native (Kubernetes em `/k8s`)

Embora a avaliação local seja feita com **Zero Friction via Docker Compose** (`make setup && make up`), a pasta [`/k8s`](k8s/) demonstra a arquitetura declarativa pronta para clusters de produção (EKS / GKE / AKS):

- [`k8s/configmap.yaml`](k8s/configmap.yaml): Separação 12-Factor App entre configurações de ambiente (`ConfigMap`) e credenciais (`Secret` integrado via External Secrets Operator).
- [`k8s/deployment.yaml`](k8s/deployment.yaml): Deployments da API e do Celery Worker com **Pod Security Standards (Restricted)**: `runAsNonRoot: true`, `runAsUser: 10001`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, perfil `seccomp: RuntimeDefault`, `livenessProbe` (`/health`) e `readinessProbe` (`/healthz`).
- [`k8s/service.yaml`](k8s/service.yaml): Exposição interna via `ClusterIP` desacoplada dos Pods.
- [`k8s/hpa.yaml`](k8s/hpa.yaml): `HorizontalPodAutoscaler` (`autoscaling/v2`) escalando de 2 a 10 réplicas por CPU (70%) e Memória (80%) com janela de estabilização anti-flapping (`300s`).
- [`k8s/networkpolicy.yaml`](k8s/networkpolicy.yaml): Políticas **Zero-Trust** (`default-deny` para Ingress/Egress, `api` restrita a Ingress TCP `8000` e Egress DNS/PostgreSQL/Redis, e `worker` sem Ingress com Egress HTTP/HTTPS restrito a IPs públicos — bloqueando RFC1918, loopback, link-local/metadata e CGNAT).

---

## 📚 Documentação, ADRs e Open Source

- **Decisões Arquiteturais (ADRs):**
  - [`0001-secrets-2026-and-local-cli.md`](docs/adr/0001-secrets-2026-and-local-cli.md)
  - [`0002-sast-2026-and-finding-taxonomy.md`](docs/adr/0002-sast-2026-and-finding-taxonomy.md)
  - [`0003-dast-asvs5-dns-pinning-and-baseline.md`](docs/adr/0003-dast-asvs5-dns-pinning-and-baseline.md)
  - [`0004-supply-chain-sca-and-fail-closed-env.md`](docs/adr/0004-supply-chain-sca-and-fail-closed-env.md)
  - [`0005-risk-engine-v2-k8s-netpol-and-oss-release.md`](docs/adr/0005-risk-engine-v2-k8s-netpol-and-oss-release.md)
  - [`0006-threat-intel-auto-sync-cisa-kev-epss.md`](docs/adr/0006-threat-intel-auto-sync-cisa-kev-epss.md)
  - [`0007-virustotal-submission-engine-and-safe-archives.md`](docs/adr/0007-virustotal-submission-engine-and-safe-archives.md)
  - [`0008-pluggable-ai-copilot-owasp-llm-defenses.md`](docs/adr/0008-pluggable-ai-copilot-owasp-llm-defenses.md)
- **Comunidade & Governança:** [`LICENSE`](LICENSE) (MIT), [`SECURITY.md`](SECURITY.md), [`CONTRIBUTING.md`](CONTRIBUTING.md) e [`CHANGELOG.md`](CHANGELOG.md).

---

## 📡 Principais Endpoints da API

| Método | Rota | Descrição | Controle de Acesso |
| :--- | :--- | :--- | :--- |
| `GET` | `/health` | **Liveness Probe** leve do processo FastAPI/ASGI | Público |
| `GET` | `/healthz` ou `/ready` | **Readiness Probe Realista** (testa ativamente PostgreSQL `SELECT 1` + Redis `PING` com latência) | Público (`200 OK` / `503 Service Unavailable`) |
| `POST` | `/api/v1/auth/register` | Registro de usuário (`DEVELOPER`) com política estrita de senha, `extra="forbid"` e hash Argon2id | Público (Rate Limited `10/minute`) |
| `POST` | `/api/v1/auth/login` | Autenticação e emissão de par `access_token` + `refresh_token` | Público (Rate Limited `5/minute`) |
| `POST` | `/api/v1/auth/refresh` | Rotação de par JWT usando um `refresh_token` válido | Público (Rate Limited `10/minute`) |
| `GET` | `/api/v1/auth/me` | Retorna os dados do usuário autenticado pelo JWT | Autenticado |
| `GET` | `/api/v1/auth/admin-audit-check` | Rota administrativa de verificação de privilégios | RBAC: `ADMIN` / `AUDITOR` |
| `PATCH` | `/api/v1/auth/users/{user_id}/role` | Promoção/alteração de papel RBAC (bloqueia auto-alteração) | RBAC: `ADMIN` |
| `POST` | `/api/v1/scans` | Enfileira uma auditoria assíncrona (`pr_audit`, `api_audit`, `full_audit`) | Autenticado (`202 Accepted`, Rate Limited `20/minute`) |
| `GET` | `/api/v1/scans/{scan_id}` | Consulta o status e achados brutos do Scan | Autenticado + Anti-BOLA |
| `GET` | `/api/v1/scans/{scan_id}/report` | Gera o **Relatório Executivo** com `risk_score` e veredito (`PASS`/`WARN`/`BLOCK`) | Autenticado + Anti-BOLA |
| `POST` | `/api/v1/submissions/file` | Submissão streaming (`application/octet-stream`) de arquivo/compactado em memória com cache SHA-256 | Autenticado (`200`/`201`, Rate Limited `10/minute`) |
| `POST` | `/api/v1/submissions/url` | Submissão síncrona Mini-DAST de URL com Anti-SSRF e cache SHA-256 | Autenticado (`200`/`201`, Rate Limited `10/minute`) |
| `GET` | `/api/v1/submissions/hash/{sha256}` | Consulta resultado concluído por hash SHA-256 (64 hex) | Autenticado + Anti-BOLA |
| `POST` | `/api/v1/ai/analyze/{scan_id}` | Triagem consultiva stateless de IA (BYOK via `X-AI-Api-Key`, opt-in via `SECSENTINEL_AI_ENABLED`) | Autenticado + Anti-BOLA (Rate Limited `10/minute`) |
| `GET` | `/api/v1/intel/status` | Exibe status e métricas do snapshot CISA KEV / FIRST EPSS (sem paths locais) | Autenticado |
| `POST` | `/api/v1/intel/sync` | Enfileira sincronização imediata dos feeds oficiais (também agendada via Celery Beat) | RBAC: `ADMIN` (`202 Accepted`, Rate Limited `5/minute`) |
