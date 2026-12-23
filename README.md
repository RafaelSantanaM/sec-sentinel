# 🛡️ SecSentinel — Plataforma DevSecOps de Auditoria de Pull Requests e APIs

[![CI Pipeline](https://img.shields.io/badge/CI%20Gate-Ruff%20%2B%20Bandit%20%2B%20MyPy%20%2B%20Pytest%20%3E%3D%2085%25-brightgreen?logo=githubactions&logoColor=white)](.github/workflows/ci.yml)
[![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![SQLAlchemy 2.0](https://img.shields.io/badge/SQLAlchemy-2.0%20Async-D71F00)](https://www.sqlalchemy.org/)
[![Docker & K8s Ready](https://img.shields.io/badge/Cloud%20Native-Docker%20%2B%20Kubernetes-2496ED?logo=kubernetes&logoColor=white)](k8s/)

**SecSentinel** é uma plataforma assíncrona de automação de segurança (**AppSec / DevSecOps**) projetada para auditar Pull Requests e APIs REST em tempo real. Combina três motores independentes de análise (**Secret Scanning por Entropia de Shannon**, **SAST via Python AST** e **Mini-DAST API Prober**) com um motor de cálculo de risco baseado no **Princípio do Elo Mais Fraco (CVSS v3.1)** para atuar como **Quality Gate automatizado (`PASS` / `WARN` / `BLOCK`)** em esteiras de CI/CD.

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
| `make ci` | Roda localmente toda a esteira DevSecOps (`ruff check`, `Bandit`, `mypy src` e `pytest --cov`) |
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
    end

    Secrets --> Risk["Risk Scoring Engine (CVSS + Gate Verdict)"]
    SAST --> Risk
    DAST --> Risk
    Risk -->|"4. Salva Findings & Score"| DB
    Client -->|"GET /api/v1/scans/{id}/report (BOLA Check)"| API
```

---

## 🔬 Os 3 Motores de Segurança e o Motor de Risco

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
- Audita endpoints HTTP/HTTPS em execução usando `httpx.AsyncClient` com `follow_redirects=False`:
  - **Prevenção de DNS Rebinding Anti-SSRF (`validate_target_dns_against_ssrf`):** Resolve o DNS via `socket.getaddrinfo()` antes da conexão HTTP e bloqueia qualquer domínio que resolva para IPs privados (RFC 1918), loopback (`127.0.0.1`, `::1`) ou Cloud Metadata (`169.254.169.254`).
  - **Auditoria de Security Headers:** Verifica `Strict-Transport-Security` (HSTS), `Content-Security-Policy` (CSP), `X-Content-Type-Options: nosniff`, vazamento de versões no banner `Server` (`DAST-HDR-004`) e vazamento de tecnologia no header `X-Powered-By` (`DAST-HDR-005`).
  - **Auditoria Ativa de CORS:** Envia cabeçalho `Origin` controlado para detectar reflexão arbitrária combinada com `Access-Control-Allow-Credentials: true` (**CVSS 9.1 - CRITICAL**).
  - **Sonda de Bypass JWT `alg: none`:** Testa se endpoints protegidos (`401/403`) aceitam tokens JWT forjados sem assinatura criptográfica (**CVSS 9.8 - CRITICAL**).

### 4. Motor de Cálculo de Risco e CI/CD Gate (`services/risk_engine.py`)
- Aplica o **Princípio do Elo Mais Fraco (*Worst-Case Base + Cumulative Penalty*)**: parte do maior CVSS detectado e soma penalidades cumulativas ponderadas por severidade (teto `10.0`), evitando que falhas informativas diluam falhas críticas.
- Emite o veredito de esteira (`SecurityVerdict`): **`PASS`**, **`WARN`** ou **`BLOCK`**.

---

## 💻 CLI Offline (`scan-dir` — Dogfooding sem `.env`)

O módulo `secsentinel.scanners.local_scanner` e o subcomando `scan-dir` em `secsentinel.cli` executam varredura local (**Secrets + SAST Python AST**) sem exigir `.env`, `JWT_SECRET_KEY`, PostgreSQL ou Redis. A travessia não segue symlinks (`followlinks=False`), valida contenção no diretório alvo, ignora arquivos binários e aplica limite de **512 KB** por arquivo.

```bash
# Varredura legível no terminal (retorna exit code 1 se veredito == BLOCK)
python -m secsentinel.cli scan-dir .

# Saída estruturada em JSON ignorando testes e falhando a partir de WARN
python -m secsentinel.cli scan-dir . --format json --exclude tests --fail-on warn

# Modo apenas relatório (sempre exit code 0 quando o diretório é válido)
python -m secsentinel.cli scan-dir ./src --fail-on none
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
