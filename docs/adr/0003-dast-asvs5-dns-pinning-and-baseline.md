# ADR 0003 — DAST ASVS 5.0, Anti-DNS Rebinding (IP Pinning), `probe-url` e Baseline Auditável

- **Status:** Aceito
- **Data:** 2026-12-23
- **Contexto Relacionado:** PR #4 (Onda 3) — Validação SSRF compartilhada, DAST ASVS 5.0, CLI `probe-url`, Baseline `.secsentinel-ignore.json` (`RT-10`) e alinhamento de persistência (`RT-P3-16`)

## Contexto

Após as Ondas 1 e 2 (`ADR 0001` e `ADR 0002`), cinco lacunas de segurança e operação
permaneciam abertas:

1. **Validação SSRF duplicada e incompleta:** `schemas/scan.py` e `scanners/dast/engine.py`
   mantinham listas e checagens separadas, sem bloqueio explícito de CGNAT
   (`100.64.0.0/10`, RFC 6598), sufixos `.localhost`/`.local`, `metadata.goog`, trailing dot
   (`localhost.`), nem inspeção recursiva de endereços IPv6 embutidos (`::ffff:127.0.0.1`,
   `6to4`, `Teredo`).
2. **Janela TOCTOU de DNS Rebinding:** `validate_target_dns_against_ssrf()` resolvia o DNS
   antes do `httpx.AsyncClient` abrir a conexão, permitindo uma segunda resolução DNS
   maliciosa no momento do socket connect.
3. **Cobertura DAST limitada frente ao ASVS 5.0 / OWASP A02:2025:** Faltavam sondas para
   `Origin: null` com credenciais, flags de `Set-Cookie`, `Cache-Control: no-store`,
   exposição de OpenAPI/Swagger (`/openapi.json`, `/swagger.json`, `/docs`), introspecção
   GraphQL (`/graphql`) e leitura de corpo limitada contra DoS de memória.
4. **Falta de baseline auditável e sondagem DAST offline:** Não existia um mecanismo
   *fail-closed* para supressões temporárias com dono e vencimento (`RT-10`), nem um
   subcomando CLI offline para testar endpoints públicos (`probe-url`).
5. **Desalinhamento de comprimento no banco (`RT-P3-16`):** `Finding.file_path` tinha
   `String(1024)` enquanto `ScanCreate.target_url` aceita até `2048` caracteres, e
   `ScanRepository` não truncava campos antes da persistência.

## Decisões

1. **Validador de Rede Compartilhado (`src/secsentinel/scanners/network.py`):**
   - Módulo de domínio puro (apenas stdlib: `ipaddress` e `urllib.parse`), sem dependências de
     FastAPI, SQLAlchemy, Redis ou `settings`.
   - Bloqueia `BLOCKED_HOSTNAMES` (`localhost`, `localhost.localdomain`,
     `metadata.google.internal`, `metadata.goog`), sufixos `.internal`/`.localhost`/`.local`,
     trailing dots, CGNAT (`100.64.0.0/10`), `not is_global`, `is_multicast` e recursivamente
     IPv6 embutidos (`ipv4_mapped`, `sixtofour`, `teredo`).
   - Reutilizado por `ScanCreate.prevent_ssrf_on_target_url` (mantendo prefixos
     `"SSRF BLOCKED:"`), `dast/engine.py` e `cli.py probe-url`.

2. **Anti-DNS Rebinding via IP Pinning (`_PinnedHostTransport`):**
   - `resolve_and_validate_target_dns()` valida esquema, hostname e IPs literais antes de
     chamar `socket.getaddrinfo()` uma única vez, valida todos os IPs retornados e devolve a
     lista deduplicada de IPs públicos seguros. `validate_target_dns_against_ssrf()` foi
     mantido como wrapper retrocompatível.
   - `_PinnedHostTransport(httpx.AsyncBaseTransport)` reescreve a URL para o IP validado
     (com colchetes para IPv6), preserva `Host` original, recusa qualquer requisição cujo
     `(scheme, host, port)` divirja do alvo validado e define `trust_env=False` no cliente.
   - **Nota de compatibilidade verificada em runtime (WSL2 Kali):** No ambiente
     `httpx 0.29.0` + `httpcore 1.0.9` + `anyio 4.16.0`, `httpcore` repassa
     `request.extensions["sni_hostname"]` diretamente para `anyio.streams.tls.TLSStream.wrap()`
     → `idna2008_resolve(hostname: str)`. Passar `bytes` levanta
     `AttributeError: 'bytes' object has no attribute 'encode'`. Por isso o transporte envia
     `sni_hostname` como `str` ASCII (IDNA punycode) para domínios HTTPS (omitido quando o
     alvo já é um IP literal).

3. **5 Novas Sondas DAST ASVS 5.0 / OWASP A02:2025 e Leitura Limitada (`64 KB`):**
   - Todas as requisições usam `_read_bounded_body()` via `client.stream()` com teto de
     `64 * 1024` bytes.
   - `DAST-CORS-003` (`CWE-942` / `A01:2025`, HIGH, CVSS `8.1`): `Origin: null` com
     `ACAC: true` (sem credenciais emite `DAST-CORS-002` se ainda não emitido).
   - `DAST-COOKIE-001` (`CWE-614` / `A02:2025`, MEDIUM, CVSS `5.4`): inspeciona atributos de
     cada `Set-Cookie` (`Secure`, `HttpOnly`, `SameSite`, `SameSite=None` sem `Secure`) sem
     jamais armazenar ou registrar o valor do cookie.
   - `DAST-CACHE-001` (`CWE-525` / `A02:2025`, LOW, CVSS `4.3`): dispara apenas em `2xx` com
     `Set-Cookie` ou `Authorization` enviado quando falta `no-store` ou há `public`.
   - `DAST-DISC-001` (`CWE-200` / `A02:2025`, MEDIUM, CVSS `5.3`): detecta `/openapi.json`,
     `/swagger.json` e `/docs` com assinatura validada (deduplicado em 1 achado).
   - `DAST-DISC-002` (`CWE-200` / `A02:2025`, MEDIUM, CVSS `5.3`): detecta introspecção
     GraphQL ativa em `/graphql` quando HTTP `200` retorna `data.__schema`.

4. **CLI Offline `probe-url` e Baseline Auditável (`.secsentinel-ignore.json`, `RT-10`):**
   - `secsentinel.cli probe-url <url>` executa 100% offline de DB/Redis com imports *lazy*,
     validação `--timeout` (`0.5..30.0`), `--no-discovery` e tratamento sanitizado de
     `SSRFResolutionError` e `httpx.HTTPError`.
   - `src/secsentinel/scanners/baseline.py` (stdlib puro) impõe validação *fail-closed*:
     leitura segura (`O_NOFOLLOW`/`O_NONBLOCK`/`S_ISREG`, `<= 256 KB`), rejeição de
     wildcards (`*`), paths absolutos/`..`, campos obrigatórios (`rule_id`, `file_path`,
     `reason`, `owner`, `expires_at` ISO) e descarte de entradas expiradas com aviso em log.

5. **Alinhamento de Persistência (`RT-P3-16`):**
   - `Finding.file_path` ampliado para `String(2048)` com migração Alembic reversível
     `d4e8f1a2b3c4_widen_finding_file_path.py` (`down_revision = "9c4f2a7b1e30"`).
   - `ScanRepository.complete_scan_with_findings()` trunca `title` (`255`), `file_path`
     (`2048`), `cwe_id` (`32`) e `owasp_category` (`64`).

## Alternativas Consideradas

- **Passar `sni_hostname` como `bytes` no `_PinnedHostTransport`:** Rejeitado após verificação
  no runtime WSL2 Kali (`anyio 4.16.0`), pois quebraria handshakes TLS com `AttributeError`.
- **Permitir wildcards (`*`) ou entradas sem `expires_at` no baseline:** Rejeitado para manter
  supressões explícitas, rastreáveis e temporárias (*fail-closed*).
- **Usar `client.get()` sem streaming no DAST:** Rejeitado por expor o scanner a DoS de
  memória com payloads gigantes em respostas de terceiros.

## Consequências

- **Positivos:** Eliminação da janela TOCTOU de DNS Rebinding em `APIProber`, cobertura
  alinhada ao ASVS 5.0 sem vazamento de valores de cookie, supressões auditáveis e maior
  resiliência de persistência para URLs longas.
- **Trade-offs:** `_PinnedHostTransport` fixa apenas o primeiro IP seguro validado (sem
  failover automático para IPs secundários na mesma chamada). A opção `--no-discovery` permite
  reduzir requisições em ambientes sensíveis.

## Hardening Pós-Auditoria (Red Team → Blue Team)

Foram aplicados no PR #4 os 13 ajustes aceitos/modificados (`RT-01`..`RT-13`):

- **Corpo HTTP bruto e anti-bomb (`RT-01`, `RT-13`):** `_read_bounded_body()` força
  `Accept-Encoding: identity` em todas as sondas, usa `response.aiter_raw()` com teto de
  `64 KiB` (`truncated: bool`), não drena corpo em sondas header-only (baseline, CORS-null,
  JWT `alg: none`) e recusa descompressão quando `Content-Encoding` contém qualquer valor
  além de `identity` (`gzip`, `deflate`, `br`, `zstd`).
- **Pipeline SSRF unificado, redação e IDNA (`RT-02`, `RT-03`, `RT-07`, `RT-10`, `RT-11`):**
  - `sanitize_url_for_output()` remove `userinfo` e `#fragment`, mascara valores de todos os
    parâmetros de query (preservando chaves) e sanitiza saídas ANSI/controle em achados, logs
    e CLI (`probe-url` e `local_scanner`).
  - `parse_http_target()` / `canonicalize_hostname()` rejeitam `\`, whitespace interno,
    controles, `userinfo`/`@`, portas fora de `1..65535` (incl. `0`), zone IDs (`%`),
    múltiplos trailing dots (`..`) e notações IPv4 não canônicas (octal/hex/decimal/curta),
    com canonicalização IDNA única compartilhada com `_PinnedHostTransport` (ex.: `bücher.example`
    ↔ `xn--bcher-kva.example`).
  - `is_forbidden_ip()` adiciona NAT64 `64:ff9b::/96` (recursivo), `64:ff9b:1::/48`,
    `fec0::/10` e `is_site_local`; `resolve_and_validate_target_dns()` captura
    `(socket.gaierror, ValueError, OSError)` e `cli.py probe-url` captura `httpx.InvalidURL` e
    `(ValueError, UnicodeError)` sem tracebacks.
- **Regras DAST endurecidas (`RT-04`, `RT-08`, `RT-09`, `RT-12`, `RT-13`):**
  - `DAST-COOKIE-001`: placeholders fixos `<nameless-cookie>` / `<invalid-cookie-name>`,
    parser `last-wins` para atributos valorados (`SameSite=Strict; SameSite=None` → `none`) e
    validação de invariantes `__Secure-*` / `__Host-*`.
  - `DAST-CACHE-001`: exige token exato `no-store` (rejeita `no-store=invalid`/`x-no-store`)
    e avalia `2xx`, `3xx` e `4xx` quando há `Set-Cookie` ou `sent_auth=True`.
  - `DAST-CORS-001`/`002`/`003`: leitura multi-header e split por `,` em `ACAO`/`ACAC`
    (detecta `"true, true"`).
  - `DAST-DISC-001`/`002`: validação estrita de versão OpenAPI `^3\.\d+` / Swagger `2.0`,
    `paths` como `dict`, `content-type: text/html` em `/docs`, chaves válidas em
    `data.__schema` e log de warning quando `truncated=True`.
- **JSON seguro (`RT-05`):** `safe_json_loads()` em `scanners/sanitize.py` captura
  `(json.JSONDecodeError, RecursionError, ValueError)` em `baseline.py` e `dast/engine.py`.
- **Baseline endurecido (`RT-06`):** `datetime.now(UTC).date()`, igualdade exata de
  `line_number` (`None` casa apenas com `None`), aviso em `logger.warning` e `stderr`
  (mantendo `stdout` JSON limpo) quando há achados suprimidos ou entradas com validade
  superior a 365 dias (`9999-12-31` permanece aceito com aviso).

### Backlog Adiado
- `RT-14` → adiado para **PR #5**.
- `RT-15` → adiado para **PR #6**.
