# ADR 0005 — RiskEngine v2 (CVSS v4.0 / EPSS / CISA KEV), `RT-14e`, `RT-15`, K8s Zero-Trust e Release Open Source

- **Status:** Aceito
- **Data:** 2026-12-24
- **Contexto Relacionado:** PR #6 (Onda 5 — Final Wave) — `services/cvss.py`, `RiskEngine` v2, `RT-14e`, `RT-15`, `k8s/networkpolicy.yaml`, `make self-scan` e kit Open Source (`v0.2.0`)

## Contexto

Com os quatro motores de análise estática, dinâmica e supply chain concluídos nas Ondas 1–4 (`ADR 0001`–`0004`), cinco frentes finais foram priorizadas para fechar o ciclo `v0.2.0` e preparar o repositório para uso Open Source:

1. **Suporte a CVSS v4.0 e reutilização da calculadora v3.x:** `osv_client.py` mantinha a lógica CVSS v3.0/v3.1 acoplada localmente e caía no fallback genérico `HIGH / 7.5` para vetores `CVSS:4.0/...`.
2. **Priorização threat-aware no `RiskEngine`:** O cálculo baseado apenas em CVSS não diferenciava falhas com exploração ativa confirmada (CISA KEV) ou alta probabilidade de exploração (EPSS) de falhas teóricas com baixa probabilidade.
3. **Desempenho em manifestos grandes (`RT-14e`):** `_find_literal_line()` em `supply_chain/engine.py` executava rescan linear `O(D × L)` por dependência em `pyproject.toml` e `package.json`.
4. **Sanitização de NUL bytes e segurança de downgrade (`RT-15`):** Drivers PostgreSQL rejeitam `\x00` em campos de texto, e a migração `d4e8f1a2b3c4` precisava de suporte `batch_alter_table` em SQLite e guarda *fail-closed* no `downgrade()`.
5. **Isolamento de rede Kubernetes e prontidão OSS:** Faltavam `NetworkPolicy` zero-trust em `/k8s`, alvo `make self-scan` para dogfooding contínuo e arquivos comunitários (`LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`).

## Decisões

1. **Calculadora CVSS compartilhada e pura (`src/secsentinel/services/cvss.py`):**
   - Módulo 100% stdlib (`math`, `re`), sem FastAPI, SQLAlchemy, Redis ou `core.config.settings`.
   - Move `calculate_cvss_v3_base_score()` de `osv_client.py` preservando exatamente o algoritmo FIRST v3.0/v3.1 e `Roundup` inteiro (com teto de 512 chars e rejeição de chaves duplicadas/segmentos vazios).
   - Implementa `calculate_cvss_v4_base_score()` com validação estrita do prefixo `CVSS:4.0/`, das 11 métricas base obrigatórias (`AV, AC, AT, PR, UI, VC, VI, VA, SC, SI, SA`), verificação de comprimento (`<= 512`) antes do `strip(" ")`, rejeição de duplicatas/tokens inválidos e tolerância a métricas opcionais Threat/Environmental/Supplemental (ignoradas no Base Score). Utiliza a **tabela oficial completa de 270 MacroVetores FIRST.org** (`EQ1`–`EQ6`, `max_composed`, `max_severity` e interpolação de distância portados de `FIRSTdotorg/cvss-v4-calculator`, BSD-2-Clause), atingindo paridade exata com todos os vetores canônicos FIRST v4.0.
   - `calculate_cvss_v3_base_score()` também aplica validação estrita de tokens e comprimento pré-`strip(" ")`.
   - Exporta `parse_cvss_vector_score()` e é reutilizado por `osv_client.py` (que reexporta `calculate_cvss_v3_base_score` para compatibilidade retroativa e preenche `RawFinding.cvss_vector`).

2. **Campos Threat-Aware aditivos e `RiskEngine` v2:**
   - `RawFinding` ganha campos opcionais: `epss_score: float | None = None`, `in_cisa_kev: bool = False` e `cvss_vector: str | None = None`.
   - Advisories CISA KEV confirmados em `supply_chain/engine.py` (`react-server-dom-*` / `CVE-2025-55182`, `next` / `CVE-2025-66478`, `langflow` / `CVE-2026-9202`) passam a emitir `in_cisa_kev=True`.
   - `RiskAssessment` recebe `kev_findings_count=0`, `max_epss_score=None` e `priority_tier=PriorityTier.SCHEDULE`.
   - **Compatibilidade retroativa garantida:** quando nenhum achado traz `in_cisa_kev=True` ou `epss_score` finito em `[0.0, 1.0]` (rejeitando `bool`, `NaN`, `Inf`, `-Inf`, negativos e `> 1.0`), `risk_score` e `verdict` permanecem 100% idênticos à v1.
   - Regras de priorização v2:
     - `kev_findings_count > 0` → `BLOCK`, `risk_score = max(risk_score, 9.0)`, `PriorityTier.IMMEDIATE_KEV`.
     - `max_epss_score >= 0.5` → bônus `+0.50` (teto `10.0`); se `final_score >= 7.0` (pós-boost) ou houver `HIGH`/`CRITICAL`, `FIX_FIRST` + `BLOCK`; caso contrário, `FIX_NEXT` e veredito mínimo `WARN`.
     - Todos os achados `HIGH`/`CRITICAL` ou `CVSS >= 7.0` com `EPSS < 0.1` → `MONITOR` (mantém veredito/score; achados sem EPSS impedem rebaixamento para `MONITOR`).
     - Demais cenários → `SCHEDULE`.
   - Propagação aditiva em `ScanExecutiveReport`, `ScanService` e `local_scanner.py` (JSON e texto). **Trade-off deliberado:** nenhuma nova migração de banco foi criada para persistir `in_cisa_kev`/`epss_score`/`cvss_vector` na tabela `findings`; por isso, `get_executive_report_for_user()` reconstrói `RawFinding` com os defaults seguros (`0`, `None`, `"schedule"`) ao ler scans já persistidos.

3. **Correção `RT-14e` (Índice linear `O(L + D)`):**
   - `_find_literal_line()` foi substituído por índices lineares de passagem única sem regex backtracking: `_build_toml_line_index()` (literais entre aspas e chaves TOML) para `pyproject.toml` e `_build_json_key_line_index()` (chaves `"chave":`) para `package.json`.

4. **Correção `RT-15` (Higiene de persistência e migração `d4e8f1a2b3c4`):**
   - `_clean_db_text()` em `ScanRepository` remove bytes `\x00`, substitui surrogates UTF-16 isolados por `\ufffd` e trunca aos limites das colunas em `create()`, `update_task_id()`, `complete_scan_with_findings()` e `mark_failed()`.
   - `alembic/versions/d4e8f1a2b3c4_widen_finding_file_path.py` adota `op.batch_alter_table("findings", recreate="always")` no SQLite e guarda *fail-closed* em `downgrade()` abortando com `RuntimeError` em modo online ou emitindo bloco `DO $$ ... RAISE EXCEPTION` em modo offline `--sql` PostgreSQL caso existam linhas com `LENGTH(file_path) > 1024`.

5. **Kubernetes Zero-Trust, `make self-scan` e Kit OSS:**
   - Criado `k8s/networkpolicy.yaml` com `secsentinel-default-deny`, `secsentinel-api-netpol` (Ingress TCP `8000` com `from:` combinando `namespaceSelector` + `podSelector` do Ingress Controller; Egress com `to:` explícito para CoreDNS `53`, PostgreSQL `5432` e Redis `6379`) e `secsentinel-worker-netpol` (sem Ingress; Egress com `to:` explícito para CoreDNS/Postgres/Redis + HTTP/HTTPS `80/443` restrito a IPs IPv4 públicos, bloqueando todos os 16 CIDRs reservados/privados/metadata/CGNAT).
   - Adicionado aviso em `k8s/deployment.yaml` para pinagem de imagens por `@sha256:...` em produção CD.
   - Adicionado alvo `self-scan` ao `Makefile` (`ci: lint test self-scan`).
   - `.github/workflows/ci.yml` não foi alterado neste PR porque o token GitHub atual não possui escopo `workflow`; o patch de pinagem SHA/self-scan no CI será aplicado separadamente.
   - Adicionados `LICENSE` (MIT), `SECURITY.md` e `CONTRIBUTING.md`, além da atualização de `CHANGELOG.md` e `README.md`.

## Alternativas Consideradas

- **Escopo CVSS v4.0:** A calculadora implementa integralmente os dados oficiais FIRST.org (270 MacroVetores) apenas para Base Score (`CVSS-B`, `E="A"`, `CR=IR=AR="H"`), tolerando mas ignorando métricas opcionais Threat/Environmental/Supplemental.
- **Adicionar colunas `in_cisa_kev`/`epss_score`/`cvss_vector` na tabela `findings` agora:** Rejeitado para evitar churn de schema/migração fora do escopo; o contrato de relatório já nasceu aditivo e pronto para persistência futura quando houver enriquecimento online contínuo de EPSS/KEV.
- **Permitir egress irrestrito no `worker`:** Rejeitado; embora o Mini-DAST precise alcançar APIs públicas e `osv.dev`, bloquear faixas privadas/metadata diretamente no `NetworkPolicy` cria defesa em profundidade contra bypass SSRF.

## Consequências

- **Positivos:** Suporte a CVSS v4.0 e priorização KEV/EPSS sem quebrar compatibilidade da v1, eliminação de latência quadrática em manifestos grandes (`RT-14e`), proteção contra `\x00` e downgrades destrutivos (`RT-15`), isolamento zero-trust em Kubernetes, dogfooding automatizado no `Makefile` e documentação comunitária completa para release Open Source.
- **Trade-offs / Próximos passos:** Relatórios reconstruídos apenas a partir do PostgreSQL exibem `priority_tier="schedule"` até que exista persistência dedicada de threat intel na tabela `findings`; o enriquecimento online de EPSS (ex.: `api.first.org`) e a aplicação de métricas Threat/Environmental no score CVSS v4.0 (`CVSS-BT`/`CVSS-BE`) podem evoluir como PRs futuros; o ajuste de `.github/workflows/ci.yml` segue em patch separado por restrição de escopo de token.
