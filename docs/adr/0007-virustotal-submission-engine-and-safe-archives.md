# ADR 0007 — Portal "VirusTotal" Submission Engine e Extração Segura em Memória

- **Status:** Aceito
- **Data:** 2026-12-25
- **Contexto Relacionado:** PR #9 (Onda 7) — `src/secsentinel/submissions/`, `/api/v1/submissions/*`, `cli.py submit`, migração `f8a2b3c4d5e6`

## Contexto

Até a Onda 6, o SecSentinel analisava diretórios locais (`scan-dir`), endpoints HTTP (`probe-url`) e snippets via fila assíncrona (`/api/v1/scans`), mas não oferecia um fluxo unificado estilo "VirusTotal" para submissão direta de arquivos individuais, compactados (`.zip`, `.tar`, `.tar.gz`) ou URLs com deduplicação por **SHA-256**, consulta posterior por hash e execução 100% em memória.

Os requisitos de segurança e arquitetura para essa capacidade foram:

1. **Zero novas dependências de runtime:** não adicionar `python-multipart`; uploads devem usar streaming bruto `application/octet-stream` com header opcional `X-Filename`.
2. **Zero-Disk In-Memory Scanning:** jamais extrair arquivos compactados não confiáveis para o disco (`io.BytesIO` e leitura em chunks limitados de `64 KiB`).
3. **Pureza de domínio:** `src/secsentinel/submissions/` não pode importar FastAPI, SQLAlchemy, Redis ou `core.config.settings`; `submissions/archive.py` permanece puro stdlib (reusando apenas `scanners/network.py` e `scanners/sanitize.py`, ambos stdlib).
4. **Compatibilidade offline / K8s zero-trust:** a API executa análise estática + enriquecimento KEV/EPSS local sem consulta OSV online (`check_osv=False`).

## Decisões

1. **Novo pacote de domínio puro `src/secsentinel/submissions/`:**
   - `archive.py`: enum `ArtifactKind` (`file`, `zip`, `tar_gz`, `tar`, `url`), detecção por *magic bytes* antes de qualquer extensão, `compute_sha256_bytes()`, `compute_url_sha256()` (URL canônica via `parse_http_target`, sem fragment e com porta padrão removida), `sanitize_artifact_name()`, `sanitize_member_path()` (bloqueia NUL, controles, `\`, drive Windows, caminhos absolutos, `..`, tamanho `> 512`, profundidade `> 20`), e `iter_safe_archive_members()` totalmente em memória.
   - Limites anti-DoS e anti-bomba: `MAX_UPLOAD_BYTES = 10 MiB`, `MAX_EXTRACTED_BYTES = 50 MiB`, `MAX_SINGLE_FILE_BYTES = 512 KiB`, `MAX_ARCHIVE_FILES = 1_000`, `MAX_COMPRESSION_RATIO = 50.0` (aplicada acima de `1 MiB`), `ARCHIVE_STREAM_CHUNK = 64 KiB`. Arquivos compactados aninhados (`.zip`, `.tar`, `.gz`, `.tgz`, `.bz2`, `.xz`, `.7z`, `.rar`) são ignorados com incremento de `files_skipped`.
   - Bloqueio explícito de entradas ZIP criptografadas (`flag_bits & 0x1`), symlinks/hardlinks/FIFOs/dispositivos (`S_ISLNK`, `S_ISFIFO`, `S_ISBLK`, `S_ISCHR`, `S_ISSOCK`, `issym`, `islnk`, `isdev`, `isfifo`) e caminhos duplicados após normalização (*path shadowing*).
   - `engine.py` (`RULESET_VERSION = "0.3.0-o7"`): reutiliza `is_eligible_artifact_file` e `decode_text_bytes` de `scanners/local_scanner.py`, rejeita executáveis/binários (`ELF`, `MZ`, Mach-O, NUL, decodificação inválida) em uploads de arquivo único, orquestra `SecretScanner`, `SASTEngine`, `SupplyChainScanner` (e `--check-osv` opt-in apenas na CLI), enriquece via `load_snapshot_safe()` e expõe `scan_url_submission()` com `APIProber` carregado de forma *lazy* e validação Anti-SSRF.

2. **Modelo de dados, migração endurecida e deduplicação BOLA-safe:**
   - `ScanType.ARTIFACT_AUDIT = "artifact_audit"` e colunas nulas `artifact_sha256` (`String(64)`, indexada), `artifact_kind` (`String(32)`) e `ruleset_version` (`String(64)`) em `scans`.
   - Migração `f8a2b3c4d5e6_add_artifact_submission_fields.py` suporta SQLite (`batch_alter_table(..., recreate="always")`) e PostgreSQL, com guarda *fail-closed* no `downgrade()` (online `RuntimeError` e offline PostgreSQL `DO $$ ... RAISE EXCEPTION ... END $$` sem `;;`).
   - `ScanRepository.get_latest_completed_by_sha256()` filtra `status=COMPLETED`, `artifact_sha256` (lowercase), `triggered_by_id` opcional (para `DEVELOPER` ver apenas seus próprios scans) e `ruleset_version` opcional.

3. **API REST (`/api/v1/submissions/*`) e CLI (`submit`):**
   - `POST /api/v1/submissions/file`: `10/min`, streaming real via `request.stream()`, aborta com `413` antes/durante exceder `10 MiB`, rejeita corpo vazio (`400`) e `multipart/*` (`415`), deduplica (`200` com `cache_hit=True`) ou analisa em `run_in_threadpool` (`201` com `cache_hit=False`), mapeia `ArtifactValidationError` para `422`.
   - `POST /api/v1/submissions/url`: `10/min`, `UrlSubmissionCreate` com Anti-SSRF, deduplicação por `compute_url_sha256`, `dast_prober` injetável, erros de rede/TLS sanitizados para `502` (`CWE-209`).
   - `GET /api/v1/submissions/hash/{sha256}`: `30/min`, validação estrita de 64 hex (`422`), lookup BOLA-scoped (`404`/`200`).
   - Subcomando CLI `submit`: analisa arquivo/compactado local totalmente offline (sem `.env`, DB ou Redis) ou URL pública HTTP/HTTPS.

## Consequências

- **Positivos:** Fluxo unificado de submissão e deduplicação SHA-256 na API e CLI sem novas dependências, sem risco de escrita em disco para artefatos não confiáveis e alinhado à Clean Architecture.
- **Trade-offs:** A API não suporta `multipart/form-data` (decisão deliberada para evitar `python-multipart` e parsing de boundary em memória); uploads de arquivo único exigem conteúdo textual (arquivos compactados continuam aceitando e pulando membros binários internos).

## Atualizações Pós-Auditoria (Red Team → Blue Team → Dev)

Todas as 11 recomendações (`RT-01` a `RT-11`) foram incorporadas antes do merge na própria migração `f8a2b3c4d5e6`:

- **Persistência completa de Threat Intel e cobertura (`RT-03`, `RT-07`):**
  - `findings`: adicionadas colunas `in_cisa_kev` (`Boolean`, default `false`), `epss_score` (`Float`), `cve_ids` (`Text` JSON) e `cvss_vector` (`String(512)`), hidratadas em `submissions.py`, `ScanService.get_executive_report_for_user` e `worker/tasks.py`.
  - `scans`: adicionadas `dedup_key` (`String(64)`, indexada), `intel_sha256`, `files_scanned`, `files_skipped` e `size_bytes`. `SubmissionReportResponse` expõe `coverage_warning` quando `files_scanned == 0 and files_skipped > 0`.
- **Isolamento de cache e `X-Filename` (`RT-01`, `RT-02`):** `compute_file_dedup_key` e `compute_url_dedup_key` separam domínio (`file`/`url`), `ruleset_version`, tipo e contexto (`safe_name.lower()` ou `discovery=0|1`); `POST /file` e `POST /url` sempre escopam hits ao `current_user.id` (inclusive `ADMIN`/`AUDITOR`), enquanto `GET /hash/{sha256}` mantém leitura global para papéis privilegiados. `sanitize_artifact_name()` preserva extensões no truncamento e sufixos seguros `.github/workflows/` / `.github/actions/*/action.ya?ml`.
- **Hardening de archives em memória (`RT-04`, `RT-09`, `RT-10`):** ZIP restrito a `STORED`/`DEFLATED` com `flag_bits & 0x41`, `external_attr & 0x0400`, captura de `lzma.LZMAError` e razão por membro (`>100:1` acima de `65_536`); TAR com pré-validação zero-copy de headers (rejeita `b"S"` sparse, limita `b"g"`/`b"x"`/`b"L"`/`b"K"` antes do `tarfile.open()`); gzip em streaming `zlib.decompressobj` (`<=16` membros concatenados, rejeita lixo residual); `seen_paths` com `NFC + casefold()`; `CONTROL_AND_BIDI_RE`, bloqueio de `:` e trailing `" ."` em membros; callback streaming `consume_safe_archive_members()`.
- **Resiliência HTTP, CLI e SQLite (`RT-05`, `RT-06`, `RT-08`, `RT-11`):** `release_connection()` antes de streams/CPU/rede, `asyncio.timeout` (`30s` upload → `408`, `15s` CPU → `504`, `20s` URL → `504`), `BoundedSemaphore(2)` (`503`), rejeição de `Content-Length` duplicado/não-ASCII, erro SSRF genérico sem IP literal (`CWE-200`), rejeição de `\x00` e esquemas não-HTTP(S) no CLI `submit`, sanitização de campos em `format_submission_json()` e guarda `_sqlite_fk_guard()` (`PRAGMA foreign_keys=OFF` + `PRAGMA foreign_key_check`) na migração `f8a2b3c4d5e6`.

## Limitações Conhecidas / Deferrals

- **Deduplicação em concorrência:** Duas submissões simultâneas idênticas ainda podem executar dois scans em paralelo (sem lock distribuído por `dedup_key`); consultas retornam o mais recente por `created_at`.
- **Inspeção recursiva de arquivos aninhados:** Compactados dentro de compactados são intencionalmente ignorados (`files_skipped += 1`) para eliminar bombas recursivas.
- **`intel_sha256` fora da `dedup_key`:** Mantido propositalmente para evitar I/O de disco em hits de cache; o chamador pode inspecionar `intel_sha256` e acionar `force_rescan=true` após atualização de Threat Intel.
