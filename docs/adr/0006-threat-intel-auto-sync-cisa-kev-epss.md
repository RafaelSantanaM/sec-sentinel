# ADR 0006 — Threat Intelligence Auto-Sync Oficial (CISA KEV & FIRST EPSS)

- **Status:** Aceito
- **Data:** 2026-12-24
- **Contexto Relacionado:** PR #8 (Onda 6) — `src/secsentinel/intel/`, `sync-intel`, `intel-status`, `/api/v1/intel/*`, Celery Beat e volume `inteldata`

## Contexto

O `RiskEngine` v2 (`ADR 0005`) passou a suportar priorização threat-aware baseada em `in_cisa_kev` e `epss_score`, mas dependia apenas de uma lista estática reduzida em `supply_chain/engine.py` e não possuía ingestão contínua nem persistência verificada dos feeds oficiais de exploração ativa (**CISA KEV**) e probabilidade de exploração (**FIRST EPSS**).

Os requisitos de segurança e arquitetura para fechar essa lacuna foram:

1. **Pureza de domínio e operação offline:** `scan-dir` e `intel-status` devem continuar operando offline sem `.env`, banco, Redis ou rede; `intel/store.py` e `intel/enricher.py` devem depender apenas da stdlib Python.
2. **Defesa contra supply chain poisoning / SSRF / zip-bomb:** downloads limitados estritamente aos hosts oficiais HTTPS (`www.cisa.gov` e `api.first.org`), sem redirects, sem proxies de ambiente, sem compressão HTTP (`Accept-Encoding: identity`), com limites rígidos de bytes, entradas e timeout.
3. **Integridade local:** snapshot persistido atomicamente com hash SHA-256 canônico, proteção contra symlinks/reparse points e validação estrita de esquema e valores numéricos.
4. **Menor privilégio em runtime:** apenas `worker` escreve no snapshot; `api` monta o volume em modo somente leitura (`:ro`) e não expõe caminhos internos de filesystem (`CWE-209`).

## Decisões

1. **Novo pacote de domínio puro `src/secsentinel/intel/`:**
   - `store.py` (stdlib pura): modelo imutável (`KEVEntry`, `EPSSEntry`, `SnapshotMetadata`, `ThreatIntelSnapshot`), validação estrita de CVEs (`^CVE-\d{4}-\d{4,7}$`), limites (`MAX_SNAPSHOT_BYTES=16 MiB`, `MAX_KEV_ENTRIES=25_000`, `MAX_EPSS_ENTRIES=50_000`), rejeição de symlinks (`O_NOFOLLOW`), escrita atômica (`tempfile` + `fsync` + `os.replace`, `0o700`), verificação SHA-256 canônica com `hmac.compare_digest` e `is_stale()` conservador (UTC; timestamps inválidos, naive ou futuros retornam `True`).
   - `feeds.py` (`httpx` + importação lazy em `intel/__init__.py`): clientes oficiais para `CISA_KEV_URL` e `FIRST_EPSS_API_URL` com allowlist estrita de hosts, `follow_redirects=False`, `trust_env=False`, `Accept-Encoding: identity`, leitura bruta `aiter_raw()`, lotes de `100` CVEs (`Semaphore(4)`, teto `5_000`), filtro `cve_id in batch_set` e política *fail-closed* para CISA KEV. Falhas no FIRST EPSS preservam o cache anterior com aviso sanitizado por padrão (`strict_epss=False`) ou abortam quando `strict_epss=True`.
   - `enricher.py` (stdlib pura): extrai CVEs normalizados de `RawFinding.cve_ids`, `title` e `description`, enriquecendo achados sem jamais rebaixar `in_cisa_kev=True` ou um `epss_score` maior já presente.

2. **Propagação de `cve_ids` e integração nos pipelines:**
   - `RawFinding` recebe `cve_ids: tuple[str, ...] = ()`.
   - `supply_chain/engine.py` popula `cve_ids` em `SCA-COMP-001` e expõe `get_known_advisory_cve_ids()`.
   - `osv_client.py` extrai CVEs válidos de `id` e dos primeiros `20` itens de `aliases`.
   - `local_scanner.py` enriquece achados com `load_snapshot_safe()` antes da ordenação e do `RiskEngine` v2 (`--intel-dir` / `--no-intel`), expondo `"cve_ids"` no JSON.
   - `ScanService` aceita `intel_dir: Path | None = None` opcional (sem importar `core.config.settings`) e enriquece achados antes de `calculate_risk_assessment()`.

3. **CLI, API, Celery Beat e Infraestrutura:**
   - Novos subcomandos CLI: `sync-intel` (online, explícito) e `intel-status` (100% offline, exit `0`/`1` conforme `FRESH`, `STALE`, `MISSING`, `CORRUPTED` e `--fail-if-stale`).
   - Novos endpoints REST: `GET /api/v1/intel/status` (autenticado, sem paths locais) e `POST /api/v1/intel/sync` (RBAC `ADMIN`, HTTP `202 Accepted`, rate-limited, dispatcher injetável).
   - `celery_app.py` agenda `secsentinel.sync_threat_intel` periodicamente via Beat (`THREAT_INTEL_SYNC_ENABLED` / `THREAT_INTEL_SYNC_INTERVAL_HOURS`), mantendo serialização estritamente JSON.
   - `Dockerfile` cria `/var/lib/secsentinel/intel` pertencente a `10001:10001`.
   - `docker-compose.yml` adiciona o volume `inteldata` (`:ro` em `api`, leitura/escrita em `worker`) e o serviço `beat` endurecido (`read_only: true`, `tmpfs: [/tmp]`, `cap_drop: [ALL]`, `no-new-privileges:true`).

## Consequências

- **Positivos:** A priorização CISA KEV + FIRST EPSS passa a refletir inteligência oficial atualizada automaticamente em produção e reproduzível offline em CI/CD, mantendo integridade criptográfica local e nenhuma nova dependência de runtime.
- **Trade-offs:** Relatórios históricos lidos do PostgreSQL seguem dependendo dos campos já persistidos na tabela `findings`; a sincronização inicial requer conectividade de saída HTTPS no `worker` (ou execução prévia de `sync-intel`).

## Limitações Conhecidas / Deferrals

- **Consumo de `extra_cves` / persistência em banco:** Nenhuma nova migração foi adicionada para armazenar `cve_ids`/`epss_score`/`in_cisa_kev` na tabela `findings`, portanto relatórios históricos reconstruídos via PostgreSQL continuam refletindo os campos já persistidos.
- **Escrita concorrente multi-nó:** O lock local via `flock` e a deduplicação via Redis (`SET NX EX`) protegem contra sobreposição em um único host e entre chamadas da API; implantações multi-pod devem usar volume RWX ou armazenamento de objetos assinado.
- **Assinatura assimétrica e Egress Allowlist em K8s:** A integridade atual é garantida por SHA-256 canônico e validação de permissões/dir_fd locais (`0o700`/`0o600`), não por assinatura assimétrica (Cosign/Sigstore). O egress restritivo em `k8s/networkpolicy.yaml` permanece genérico HTTPS público.
- **Validade de `SECSENTINEL_INTEL_DIR`:** Exige caminho absoluto e diretório não gravável por grupo/outros em POSIX (`(mode & 0o022) == 0`). Em ambientes `env -i` sem `HOME`/`XDG_CACHE_HOME`/`SECSENTINEL_INTEL_DIR`, `get_default_intel_dir()` retorna `None` (status `MISSING`, sem tocar no CWD).
