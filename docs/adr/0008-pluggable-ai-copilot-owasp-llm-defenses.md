# ADR 0008 — Copiloto de IA Plugável (Ollama, Gemini, OpenAI-compatible) e Defesas OWASP LLM

- **Status:** Aceito
- **Data:** 2026-12-25
- **Contexto Relacionado:** PR #10 (Onda 8) — `src/secsentinel/ai/`, `/api/v1/ai/analyze/{scan_id}`, `cli.py scan-dir|submit --ai-provider`

## Contexto

Com a conclusão dos motores determinísticos (Onda 1–5), Threat Intelligence oficial CISA KEV/EPSS (Onda 6) e o motor unificado de submissão (Onda 7), faltava uma camada opcional de triagem assistida por IA para explicar achados, sugerir patches de remediação e levantar hipóteses complementares — sem violar o caráter determinístico e auditável do SecSentinel nem adicionar SDKs pesados.

Os requisitos e ameaças centrais (OWASP Top 10 for LLM Applications) foram:

1. **Zero novas dependências de runtime:** utilizar apenas `httpx` já presente no `pyproject.toml` (sem `openai` ou `google-genai`).
2. **Stateless e sem persistência de segredos BYOK:** nenhuma migração de banco; chaves de API (`X-AI-Api-Key` ou env vars) e respostas LLM jamais são salvas no PostgreSQL ou registradas em logs/exceções.
3. **Invariante anti-prompt injection e anti-downgrade:** nenhum modelo de IA pode alterar, remover ou rebaixar `RawFinding`, `risk_score`, `verdict` ou `priority_tier`.
4. **Zero vazamento de segredos no prompt:** credenciais e chaves privadas devem ser 100% redigidas (zero prefixo/sufixo) antes do envio a qualquer provedor externo ou local.
5. **Anti-SSRF e isolamento de egress:** URLs de provedores são estritamente validadas, com pinning DNS para hosts públicos e restrição a loopback para Ollama.

## Decisões

1. **Novo pacote de domínio puro `src/secsentinel/ai/`:**
   - `models.py` (puro stdlib): `AIProviderKind` (`ollama`, `gemini`, `openai`, `openai_compatible`), `AIConfig` imutável (`api_key` com `repr=False`, validação de `MODEL_NAME_RE` e bloqueio de `..`, timeout finito `1.0..60.0s`, rejeição de caracteres de controle em `api_key`), exceções sanitizadas (`AIProviderError`, `AIConfigurationError`, `AIPolicyError`, `AIResponseValidationError`) e DTOs congelados (`AIFindingTriage`, `AIAssistedHypothesis`, `AIAnalysisResult` com `advisory_only=True`).
   - `redactor.py` (puro stdlib + `SecretScanner`/`sanitize`): `redact_for_ai()` remove ANSI antes da varredura, substitui blocos PEM completos ou truncados em passagem única `O(n)` (`[REDACTED:SEC-PRIVKEY-001]`), mascara 100% de cada span detectado por `SecretScanner._detect_on_line()` (`[REDACTED:<RULE_ID>]`, sem prefixo/sufixo) e aplica `sanitize_terminal_text()` preservando quebras de linha. `detect_prompt_injection_markers()` usa regex lineares com quantificadores limitados.
   - `prompt.py` (puro stdlib): envolve todo dado não confiável em delimitador com nonce criptográfico (`<UNTRUSTED_SCAN_DATA_{nonce}>...</UNTRUSTED_SCAN_DATA_{nonce}>`), neutraliza ocorrências da tag no payload, respeita orçamentos (`AI_MAX_FINDINGS = 25`, `AI_MAX_SNIPPET_CHARS = 8_000`, `AI_MAX_TOTAL_PROMPT_CHARS = 24_000`) sem truncar o fechamento da tag e executa parsing JSON estrito (rejeita `NaN`/`Infinity`, índices fora do intervalo, `bool` como `int`, `"critical"` em hipóteses e `cwe_id` malformado), forçando `source="ai_assisted"` e `advisory_only=True`.
   - `providers.py` (exportado *lazy* via `ai/__init__.py`): adaptadores HTTP diretos com `httpx`, `follow_redirects=False`, `trust_env=False`, `Accept-Encoding: identity`, rejeição de respostas comprimidas, limite de `256 KiB` via `aiter_raw()`, mapeamento sanitizado de erros (`401`/`403`, `429`, HTTP `!= 200`, timeouts) e reuso de `resolve_and_validate_target_dns` + `_PinnedHostTransport`.
     - **Ollama:** restrito a `127.0.0.1`, `localhost` e `::1` (sem subcaminho, query ou fragment).
     - **Gemini:** host oficial fixo (`https://generativelanguage.googleapis.com`), autenticação exclusivamente via header `x-goog-api-key` (nunca `?key=`) e bloqueio de `/` e `:` no nome do modelo.
     - **OpenAI / OpenAI-compatible:** `Authorization: Bearer <key>`, host oficial fixo para `openai`, HTTPS obrigatório + validação anti-SSRF + allowlist `allowed_hosts` para `openai_compatible`, evitando duplicação `/v1/v1`.

2. **Configuração, API stateless e CLI offline-first:**
   - `core/config.py`: variáveis `SECSENTINEL_AI_*` e `SECSENTINEL_OLLAMA_BASE_URL` (padrão `SECSENTINEL_AI_ENABLED=False`, loopback-only validado, timeout `1.0..60.0s`).
   - `POST /api/v1/ai/analyze/{scan_id}`: rate limit `10/minute`, `503` quando desabilitado, enforcement BOLA via `ScanService.get_scan_for_user()`, BYOK via header `X-AI-Api-Key` (sem armazenamento/log), exigência *fail-closed* de `SECSENTINEL_AI_ALLOWED_HOSTS` para `openai_compatible`, `release_connection()` antes da chamada HTTP e mapeamento `422` (política/config) / `502` (falha upstream).
   - CLI `scan-dir` e `submit`: flags `--ai-provider`, `--ai-model`, `--ai-base-url` e `--ai-timeout`; chave lida exclusivamente de variáveis de ambiente (`SECSENTINEL_AI_API_KEY`, `GEMINI_API_KEY`, `OPENAI_API_KEY`); import *lazy* apenas quando `--ai-provider` é informado; saída consultiva sem alterar o `verdict` ou `exit_code`.

## Atualizações Pós-Auditoria (Red Team → Blue Team → Dev)

Todas as 11 recomendações (`RT-AI-01` a `RT-AI-11`) foram incorporadas antes do merge:

- **Isolamento de credenciais (`RT-AI-01`, `RT-AI-02`, `RT-AI-11`):** `SECSENTINEL_AI_API_KEY` na API nunca é enviada para `base_url` do cliente ou provedor diferente do default (header `X-AI-Api-Key` explícito em branco falha fechado sem fallback); na CLI, `openai_compatible` jamais reutiliza `OPENAI_API_KEY` (aceita `OPENAI_COMPATIBLE_API_KEY` dedicada ou `SECSENTINEL_AI_API_KEY` com `SECSENTINEL_AI_ALLOWED_HOSTS` obrigatório). `AIConfig` exige `api_key.isascii()`, sem C0/C1 e `<= 512` chars; `X-AI-Api-Key` valida tamanho manualmente dentro do handler para impedir eco do segredo em `422` do Pydantic.
- **Pipeline de redação endurecido (`RT-AI-03`, `RT-AI-04`, `RT-AI-05`, `RT-AI-09`):** teto bruto (`200_000` chars) → normalização pré-varredura (ANSI, `\r\n`/`\r`/`\u2028`/`\u2029` → `\n`, `\t` → `" "`, C0/C1, `INVISIBLE_AND_LINE_SEP_RE`) → blocos PEM **e PGP** `PRIVATE KEY BLOCK` → `SecretScanner._detect_on_line` → redatores extras exclusivos de IA (`SEC-AI-URI-001`, `SEC-AI-BASIC-001`, `SEC-AI-QUERY-001`, `SEC-AI-JSON-001`) → truncamento **pós-redação** via `truncate_preserving_redaction_markers()`.
- **Resiliência, SSRF e schema estrito (`RT-AI-06`, `RT-AI-07`, `RT-AI-08`, `RT-AI-10`):** semáforo global por event loop (`_AI_MAX_CONCURRENT_CALLS = 4`, fail-fast `429`), DNS assíncrono (`asyncio.to_thread`) dentro de `asyncio.timeout`, branch OSC de `ANSI_ESCAPE_RE` limitado a `{0,512}`, enforcement de `allow_custom_base_url=True`, allowlist `host:port` (default `443`) e `_COMPAT_SAFE_PATH_RE` em `openai_compatible`, allowlists estritas de chaves em JSON LLM (`_ALLOWED_ROOT_KEYS`/`_ALLOWED_TRIAGE_KEYS`/`_ALLOWED_HYPOTHESIS_KEYS`), e CLI sempre imprimindo o relatório determinístico em `stdout` (novo flag opcional `--ai-strict`).

## Consequências

- **Positivos:** Triagem assistida por IA plugável e auditável (local ou nuvem BYOK) com zero novas dependências, zero migrações e conformidade estrita com Clean Architecture e defesas OWASP LLM (LLM01, LLM02, LLM06, LLM07, LLM10).
- **Trade-offs:** Como a análise é stateless e sob demanda, chamadas repetidas para o mesmo scan consultam novamente o provedor configurado (mitigado por rate limit `10/minute` e opt-in explícito).
