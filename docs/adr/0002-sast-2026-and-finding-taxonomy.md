# ADR 0002 — SAST 2026 (Alias/Taint Tracking), Taxonomia CWE/OWASP e Higiene de CLI

- **Status:** Aceito
- **Data:** 2026-12-23
- **Contexto Relacionado:** PR #3 (Onda 2) — Evolução do `SASTEngine`, Taxonomia de Achados e RT-15/RT-17

## Contexto

Após a Onda 1 (`ADR 0001`), três lacunas permaneciam no núcleo de análise estática e na
padronização de achados do SecSentinel:

1. **Ausência de taxonomia estruturada nos achados:** `RawFinding`, `Finding` e `FindingRead`
   não armazenavam `cwe_id` nem `owasp_category` em campos próprios, obrigando consumidores
   (API, relatórios executivos e CLI) a inferir a classificação por parsing textual de `title`.
2. **Cobertura limitada do `SASTEngine` frente ao OWASP 2025/2026 e CWE Top 25 (2026):**
   O visitor AST não resolvia aliases de import (`import X as Y`, `from X import Y as Z`),
   não isolava variáveis locais por escopo e não cobria XSS/SSTI em templates, supressão
   silenciosa de exceções (`A10:2025`), TarSlip/ZipSlip (`A01:2025`), desabilitação de TLS
   (`CWE-295`) nem fluxos de saída não confiável de LLMs para sinks perigosos
   (`LLM10:2026 / ASI05:2026`). Além disso, o parsing de `# nosec` no SAST era baseado em
   substring simples na linha, vulnerável a falsos negativos com `"# nosec"` em strings.
3. **Backlog operacional (RT-15 e RT-17):**
   - `local_scanner._is_excluded()` usava `fnmatch.fnmatch` (dependente do SO) e comparava
     cada segmento de caminho, fazendo `--exclude config` descartar `src/config/secrets.py`.
   - `cli.main()` não convertia `KeyboardInterrupt`, `EOFError` ou `PermissionError`/`OSError`
     em códigos de saída e mensagens sanitizadas.

## Decisões

1. **Taxonomia Estruturada (`cwe_id` e `owasp_category`) com Migração Reversível:**
   - Adicionados `cwe_id: str | None = None` e `owasp_category: str | None = None` em
     `RawFinding`, `Finding` (`String(32)` e `String(64)` nullable) e `FindingRead`.
   - Criada migração Alembic `9c4f2a7b1e30_add_finding_taxonomy_fields.py`
     (`down_revision = "6d8a16076670"`) com `upgrade()` e `downgrade()` limpos.
   - Propagação ponta a ponta em `ScanRepository`, `ScanService`, `worker/tasks.py` e no
     `local_scanner.py` (`format_scan_json()` e linha `Taxonomia :` em `format_scan_text()`).
   - Mapeamento de todas as regras existentes sem alterar títulos:
     - `SecretScanner`: `CWE-798` + `A04:2025` (`A03:2025` para `SEC-PYPI-001`, `SEC-NPM-001`,
       `SEC-NPM-002`).
     - `APIProber` (DAST): `DAST-HDR-001` (`CWE-319`/`A02:2025`), `DAST-HDR-002`/`003`
       (`CWE-693`/`A02:2025`), `DAST-HDR-004`/`005` (`CWE-200`/`A02:2025`),
       `DAST-CORS-001`/`002` (`CWE-942`/`A01:2025`), `DAST-JWT-001` (`CWE-347`/`A07:2025`).
     - `SASTEngine` (legado): `SAST-EXEC-001` (`CWE-95`/`A05:2025`), `SAST-CMD-001`/`002`
       (`CWE-78`/`A05:2025`), `SAST-DESER-001`/`002` (`CWE-502`/`A08:2025`),
       `SAST-CRYPTO-001` (`CWE-328`/`A04:2025`), `SAST-SQLI-001` (`CWE-89`/`A05:2025`).

2. **Evolução do `SASTEngine` (AST 2026):**
   - **Resolução de aliases de import:** `import X as Y` e `from X import Y as Z` resolvidos
     para nomes canônicos qualificados (com prefixo `.` em imports relativos para evitar colisão).
   - **Estado isolado por escopo (`_ScopeState`):** snapshot/restore em `FunctionDef`,
     `AsyncFunctionDef` e `ClassDef`, com remoção de sombreamento por parâmetros e kill-set em
     reatribuições, impedindo poluição entre funções.
   - **Rastreamento de handles e taint:**
     - `tarfile.open`/`TarFile` e `zipfile.ZipFile` (atribuição e `with`).
     - `requests.Session`, `httpx.Client`, `httpx.AsyncClient` (atribuição, `with` e `async with`).
     - Clientes LLM (`openai`, `anthropic`, `google.genai`, `google.generativeai`, `langchain_*`)
       e variáveis contaminadas por chamadas de geração (`chat.completions.create`,
       `completions.create`, `messages.create`, `responses.create`, `generate_content*`,
       `invoke`/`ainvoke`, `litellm.completion`/`acompletion`), propagando taint através de
       atributos, subscripts, f-strings, `+`/`%`, `.format()`, listas/tuplas e métodos de string.
   - **6 novas regras 2026:**
     - `SAST-XSS-001` (`CWE-79`, `A05:2025`, HIGH, CVSS `7.5`): `jinja2.Environment()` sem
       `autoescape` ou com `autoescape=False`; `markupsafe.Markup`/`flask.Markup` dinâmico.
     - `SAST-SSTI-001` (`CWE-1336`, `A05:2025`, CRITICAL, CVSS `9.1`): `jinja2.Template` /
       `flask.render_template_string` com fonte não constante.
     - `SAST-ERR-001` (`CWE-755`, `A10:2025`, MEDIUM, CVSS `5.3`): `except:` nu ou
       `Exception`/`BaseException` contendo apenas `pass` e/ou `...`.
     - `SAST-PATH-001` (`CWE-22`, `A01:2025`, HIGH, CVSS `8.1`): `tarfile` `.extract`/`.extractall`
       sem `filter="data"`/`tarfile.data_filter` e `zipfile.ZipFile.extractall`.
     - `SAST-TLS-001` (`CWE-295`, `A04:2025`, HIGH, CVSS `7.4`): `verify=False` em
       `requests`/`httpx`/sessões rastreadas, `ssl._create_unverified_context()`,
       `.check_hostname = False` e `.verify_mode = ssl.CERT_NONE`.
     - `SAST-LLM-001` (`CWE-94`, `LLM10:2026 / ASI05:2026`, CRITICAL, CVSS `9.6`): saída de LLM
       em `eval`, `exec`, `os.system`, `os.popen`, `subprocess.*` (inclusive `shell=False`) e
       `.execute`/`.executemany`/`.raw`. Mantém a emissão simultânea de regras genéricas como
       `SAST-EXEC-001` (`9.8`) para preservar o pior caso CVSS no motor de risco.
   - **Supressão `# nosec` / `# secsentinel:ignore` endurecida (RT-10):** baseada em
     `tokenize.generate_tokens` (`tokenize.COMMENT`), imune a literais simples/multilinha, com
     suporte a escopo opcional por rule ID e log `INFO` auditável.

3. **RT-15 (`local_scanner.py`) e RT-17 (`cli.py`):**
   - `_is_excluded()` usa `fnmatch.fnmatchcase` em caminhos POSIX: padrões com `/` comparam
     apenas `rel_posix`; padrões sem `/` comparam diretório de topo, igualdade exata ou
     `file_name`.
   - `cli.main()` delega para `_run_command()` e trata `KeyboardInterrupt` (exit `130`),
     `EOFError` (exit `1`) e `(PermissionError, OSError)` (exit `1`, mensagem sanitizada).

## Alternativas Consideradas

- **Integrar Semgrep ou Bandit como dependência externa:** Rejeitado para preservar a execução
  determinística, leve e 100% Python puro dentro de `scanners/`.
- **Substituir `SAST-EXEC-001` por `SAST-LLM-001` em `eval(llm_code)`:** Rejeitado porque
  reduziria o CVSS de `9.8` para `9.6` e perderia a taxonomia `CWE-95 / A05:2025`. Emitir ambas
  preserva o pior caso CVSS e adiciona o contexto `LLM10:2026 / ASI05:2026`.
- **Analisar `# nosec` linha a linha por parser manual de aspas no SAST:** Rejeitado em favor
  de `tokenize.generate_tokens`, pois o código já foi validado por `ast.parse` e `tokenize`
  lida nativamente com strings multilinha e escapes do Python.

## Trade-offs e Consequências

- **Positivos:**
  - Taxonomia CWE/OWASP consultável e filtrável diretamente no banco, API e CLI.
  - Cobertura SAST alinhada a ameaças modernas de web, arquivos compactados, TLS e agentes LLM.
  - Exclusões determinísticas cross-platform (`RT-15`) e encerramento limpo no CLI (`RT-17`).
- **Trade-offs:**
  - A análise intra-procedimental não realiza fluxo inter-procedimental entre módulos ou funções
    auxiliares customizadas (decisão intencional para manter performance previsível e baixo ruído).
  - Clientes LLM encapsulados em wrappers próprios não são rastreados automaticamente até que
    haja suporte a contratos de taint configuráveis.

## Hardening Pós-Auditoria (Red Team → Blue Team)

Foram aplicados no PR #3 os seguintes 16 ajustes (`RT-P3-01`..`RT-P3-15`, `RT-P3-17`):

- **Supressão `# nosec` *fail-closed* (`RT-P3-01`, `RT-P3-07`):** Regex ancorada em
  `tokenize.COMMENT` rejeita prosa (`# see nosec policy`), aceita 9+ espaços/colon opcional e
  mantém *fail-closed* para typos (`SAST-CRPTO-001`), IDs não mapeados (`B307`) e prosa pós-diretiva.
- **Helpers compartilhados no `SASTEngine`:** `_eval_const_bool()` com `local_consts`
  incondicional (invalidado em branches), allowlist estática para `from <mod> import *`,
  aliases simples/tupla, `with`/`async with`, walrus (`:=`) e mapa `self_types` por classe.
- **`SAST-SSTI-001` (`RT-P3-02`):** `jinja2.environment.Template`, `<env>.from_string()` e
  `**kwargs` apenas quando ausentes `args[0]` e `source=`.
- **`SAST-TLS-001` (`RT-P3-03`):** `_eval_const_bool` em `verify=`, tuple unpack,
  `<session>.verify = <falsy>`, `ssl.VerifyMode.CERT_NONE`, `requests.api.*` e `httpx.stream`.
- **`SAST-PATH-001` (`RT-P3-04`):** `TarFile.{gzopen,bz2open,xzopen,taropen}`, chamadas
  unbound `TarFile`/`ZipFile` e `shutil.unpack_archive` sem `filter="data"`.
- **`SAST-XSS-001` (`RT-P3-08`):** `jinja2.environment.Environment`, `.autoescape = ...`,
  `lambda` constante falsy, `select_autoescape` vazio/default falsy e `Markup(base=...)`.
- **`SAST-LLM-001` (`RT-P3-09`, `RT-P3-10`):** propagação via `json.loads`, `<llm>.json()`,
  `dict`, `append`/`extend`/`insert`, pipe LCEL (`|`) e `.beta.chat.completions.create`; isenção
  de queries parametrizadas e gating por receptor SQL/verbo linear em `.execute`/`.executemany`.
- **`SAST-ERR-001` (`RT-P3-11`):** resolução de aliases locais em `except` e detecção de
  retorno constante/`continue`/`_ = const` quando não há logging nem `raise`.
- **`SAST-SQLI-001` (`RT-P3-13`):** checagens lineares O(N) em slice de 4096 chars (anti-ReDoS).
- **`local_scanner.py` (`RT-P3-06`, `RT-P3-12`, `RT-P3-15`, `RT-P3-17`):** travessia POSIX com
  `dir_fd`/`O_NOFOLLOW`/`O_DIRECTORY` (e fallback Windows anti-reparse-point + `commonpath`),
  normalização e globs conscientes de segmentos (`**`), poda segura de diretórios, checagem de
  byte `\x00` em todo o buffer limitado, aviso quando `--exclude` zera arquivos e sanitização
  de `title` (`single_line=True`), `description`, `remediation` e controles bidi (`\u200e`,
  `\u200f`, `\u061c`).
- **`cli.py` (`RT-P3-14`):** mensagens estáticas para `PermissionError`/`FileNotFoundError`/
  `OSError` (sem vazar `exc.filename`) e captura sanitizada em `create-admin`.

### Backlog Adiado
- **PR #4:** `RT-P3-16` (adiado pela triagem Blue Team).
