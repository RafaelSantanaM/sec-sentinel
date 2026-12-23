import logging
import math
import re
from collections import Counter
from dataclasses import dataclass

from secsentinel.models.finding import ScannerCategory, SeverityLevel
from secsentinel.scanners.base import RawFinding
from secsentinel.scanners.sanitize import sanitize_terminal_text

logger = logging.getLogger(__name__)

_LONG_LINE_THRESHOLD = 4096
_CHUNK_SIZE = 4096
_CHUNK_OVERLAP = 512
_CHUNK_STEP = _CHUNK_SIZE - _CHUNK_OVERLAP

_PREFIX_BOUNDARY = r"(?<![A-Za-z0-9])"
_SUFFIX_BOUNDARY = r"(?![A-Za-z0-9_-])"


@dataclass(frozen=True, slots=True)
class SecretPatternRule:
    """Regra determinística baseada em Regex para provedores conhecidos."""

    id: str
    title: str
    pattern: re.Pattern[str]
    severity: SeverityLevel
    cvss_score: float
    remediation: str
    group_index: int = 1
    check_placeholder: bool = False
    cwe_id: str = "CWE-798"
    owasp_category: str = "A04:2025"


# Regras compiladas (bounded quantifiers para prevenir ataques de ReDoS)
KNOWN_SECRET_RULES: tuple[SecretPatternRule, ...] = (
    SecretPatternRule(
        id="SEC-AWS-001",
        title="AWS Access Key ID Exposta",
        pattern=re.compile(
            rf"{_PREFIX_BOUNDARY}((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{{16}}){_SUFFIX_BOUNDARY}"
        ),
        severity=SeverityLevel.CRITICAL,
        cvss_score=9.8,
        remediation=(
            "Revogue imediatamente a credencial no console do AWS IAM, "
            "audite o AWS CloudTrail e utilize IAM Roles ou AWS Secrets Manager."
        ),
    ),
    SecretPatternRule(
        id="SEC-GH-001",
        title="GitHub Personal/App Access Token Exposto",
        pattern=re.compile(
            rf"{_PREFIX_BOUNDARY}(gh[pousr]_[A-Za-z0-9_]{{36,255}}){_SUFFIX_BOUNDARY}"
        ),
        severity=SeverityLevel.CRITICAL,
        cvss_score=9.5,
        remediation=(
            "Revogue o token em GitHub Settings > Developer Settings e utilize "
            "GITHUB_TOKEN efêmero com permissões mínimas no workflow."
        ),
    ),
    SecretPatternRule(
        id="SEC-GH-002",
        title="GitHub Fine-Grained Personal Access Token Exposto",
        pattern=re.compile(
            rf"{_PREFIX_BOUNDARY}(github_pat_[A-Za-z0-9_]{{22,255}}){_SUFFIX_BOUNDARY}"
        ),
        severity=SeverityLevel.CRITICAL,
        cvss_score=9.5,
        remediation=(
            "Revogue o token fine-grained em GitHub Settings > Developer Settings "
            "e utilize tokens efêmeros com escopo mínimo."
        ),
    ),
    SecretPatternRule(
        id="SEC-OPENAI-001",
        title="OpenAI API Key Exposta",
        pattern=re.compile(
            rf"{_PREFIX_BOUNDARY}"
            r"(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,200}"
            r"|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})"
            rf"{_SUFFIX_BOUNDARY}"
        ),
        severity=SeverityLevel.CRITICAL,
        cvss_score=9.5,
        remediation=(
            "Revogue imediatamente a chave no painel da OpenAI, audite o consumo "
            "da organização e injete a credencial via cofre de segredos."
        ),
    ),
    SecretPatternRule(
        id="SEC-ANTHROPIC-001",
        title="Anthropic API Key Exposta",
        pattern=re.compile(
            rf"{_PREFIX_BOUNDARY}"
            r"(sk-ant-(?:api|admin|oat|ort)\d{2}-[A-Za-z0-9_-]{20,200})"
            rf"{_SUFFIX_BOUNDARY}"
        ),
        severity=SeverityLevel.CRITICAL,
        cvss_score=9.5,
        remediation=(
            "Revogue a chave imediatamente no Anthropic Console e carregue "
            "credenciais de IA exclusivamente via variáveis de ambiente seguras."
        ),
    ),
    SecretPatternRule(
        id="SEC-GCP-001",
        title="Google / Gemini API Key Exposta",
        pattern=re.compile(rf"{_PREFIX_BOUNDARY}(AIza[0-9A-Za-z_-]{{35}}){_SUFFIX_BOUNDARY}"),
        severity=SeverityLevel.HIGH,
        cvss_score=8.6,
        remediation=(
            "Revogue e rotacione a chave no Google Cloud Console, aplicando "
            "restrições de API e origem."
        ),
    ),
    SecretPatternRule(
        id="SEC-HF-001",
        title="Hugging Face Access Token Exposto",
        pattern=re.compile(rf"{_PREFIX_BOUNDARY}(hf_[A-Za-z0-9]{{30,80}}){_SUFFIX_BOUNDARY}"),
        severity=SeverityLevel.HIGH,
        cvss_score=8.4,
        remediation=(
            "Revogue o token nas configurações da conta Hugging Face e utilize "
            "tokens fine-grained efêmeros."
        ),
    ),
    SecretPatternRule(
        id="SEC-PYPI-001",
        title="PyPI Publishing Token Exposto",
        pattern=re.compile(
            rf"{_PREFIX_BOUNDARY}(pypi-AgE[A-Za-z0-9_-]{{50,1024}}){_SUFFIX_BOUNDARY}"
        ),
        severity=SeverityLevel.CRITICAL,
        cvss_score=9.6,
        remediation=(
            "Revogue imediatamente o token no PyPI/TestPyPI e migre a publicação para "
            "Trusted Publishers (OIDC) no CI/CD."
        ),
        owasp_category="A03:2025",
    ),
    SecretPatternRule(
        id="SEC-NPM-001",
        title="npm Access Token Exposto",
        pattern=re.compile(rf"{_PREFIX_BOUNDARY}(npm_[A-Za-z0-9]{{30,80}}){_SUFFIX_BOUNDARY}"),
        severity=SeverityLevel.CRITICAL,
        cvss_score=9.6,
        remediation=(
            "Revogue o token no painel do npm, audite publicações recentes "
            "e utilize provenance/OIDC quando suportado."
        ),
        owasp_category="A03:2025",
    ),
    SecretPatternRule(
        id="SEC-NPM-002",
        title="npm Registry _authToken Exposto (.npmrc)",
        pattern=re.compile(
            rf"(?i){_PREFIX_BOUNDARY}_authToken\s{{0,8}}=\s{{0,8}}(?!\$\{{)"
            r'(["\']?)([A-Za-z0-9\-._~+/]{20,256}'
            r"|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}"
            r"-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\1"
        ),
        severity=SeverityLevel.CRITICAL,
        cvss_score=9.6,
        remediation=(
            "Remova o token estático do .npmrc, revogue-o no registro e utilize "
            "interpolação via variável de ambiente (${NPM_TOKEN})."
        ),
        group_index=2,
        check_placeholder=True,
        owasp_category="A03:2025",
    ),
    SecretPatternRule(
        id="SEC-PEM-001",
        title="Chave Privada Criptográfica (PEM/OpenSSH) no Código",
        pattern=re.compile(
            r"(-----BEGIN (?:RSA |OPENSSH |EC |DSA |ENCRYPTED )?PRIVATE KEY-----)"
        ),
        severity=SeverityLevel.CRITICAL,
        cvss_score=9.8,
        remediation=(
            "Remova a chave privada do histórico Git (git-filter-repo), gere um novo "
            "par de chaves e injete a chave privada via cofre de segredos em runtime."
        ),
    ),
    SecretPatternRule(
        id="SEC-STRIPE-001",
        title="Stripe Live Secret Key Exposta",
        pattern=re.compile(rf"{_PREFIX_BOUNDARY}(sk_live_[0-9a-zA-Z]{{24,99}}){_SUFFIX_BOUNDARY}"),
        severity=SeverityLevel.CRITICAL,
        cvss_score=9.6,
        remediation=(
            "Realize o roll-out da chave de API no painel do Stripe imediatamente "
            "e armazene-a em variáveis de ambiente seguras."
        ),
    ),
    SecretPatternRule(
        id="SEC-SLACK-001",
        title="Slack Bot/User Token Exposto",
        pattern=re.compile(
            rf"{_PREFIX_BOUNDARY}(xox[baprs]-[0-9a-zA-Z\-]{{10,120}}){_SUFFIX_BOUNDARY}"
        ),
        severity=SeverityLevel.HIGH,
        cvss_score=8.5,
        remediation=(
            "Revogue o token do app Slack e mova a credencial para um gerenciador de segredos."
        ),
    ),
)

_DB_URI_REMEDIATION = (
    "Rotacione a senha do banco/cache imediatamente e monte a URI de conexão "
    "em runtime a partir de variáveis injetadas por um cofre de segredos."
)
_GENERIC_REMEDIATION = (
    "Remova o segredo hardcoded do código-fonte e carregue-o "
    "via variáveis de ambiente ou cofre de segredos."
)

# Candidatos de URI para parsing O(n) via rsplit('@', 1) em Python (anti-ReDoS)
DB_URI_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9+.-])"
    r"(?P<scheme>(?:postgres(?:ql)?|mysql|mariadb|mssql|sqlserver"
    r"|mongodb(?:\+srv)?|rediss?|amqps?|oracle)(?:\+[a-z0-9_-]{1,24})?)"
    r"://(?P<authority>[^\s\"'`\\,;#?]{1,768})",
    re.IGNORECASE,
)

HTTP_URL_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9+.-])https?://(?P<authority>[^\s\"'`\\,;#?]{1,768})",
    re.IGNORECASE,
)

HOSTPORT_RE = re.compile(r"^(?:\[[0-9A-Fa-f:]+\]|[A-Za-z0-9.\-]+)(?::\d{1,5})?$")

_SENSITIVE_KEY_PART = (
    r"(?:api[_-]?key|secret[_-]?key|client[_-]?secret|access[_-]?token"
    r"|auth[_-]?token|bearer[_-]?token|token|secret|password|passwd|pwd|private[_-]?key)"
)

GENERIC_SECRET_QUOTED_RE = re.compile(
    r"""(?ix)
    (?:^|[\s,{(\[])
    ['"]?
    [A-Za-z0-9_.-]{0,32}
    """
    + _SENSITIVE_KEY_PART
    + r"""
    [A-Za-z0-9_.-]{0,32}
    ['"]?
    \s{0,16}[:=]\s{0,16}
    (?P<q>['"])(?P<val>[^'"\s]{12,256})(?P=q)
    """
)

GENERIC_SECRET_UNQUOTED_RE = re.compile(
    r"""(?ix)
    (?:^|[\s,{(\[])
    ['"]?
    [A-Za-z0-9_.-]{0,32}
    """
    + _SENSITIVE_KEY_PART
    + r"""
    [A-Za-z0-9_.-]{0,32}
    ['"]?
    \s{0,16}[:=]\s{0,16}
    (?P<val>[^\s'"#,;}\])(]{12,256})
    """
)

BEARER_HEADER_RE = re.compile(
    r"(?i)\bAuthorization[\"']?\s{0,8}[:=]\s{0,8}[\"']?"
    r"Bearer\s{1,8}([A-Za-z0-9\-._~+/]{20,512}={0,2})"
)

CLI_SECRET_FLAG_RE = re.compile(
    r"(?i)--(?:api[-_]?key|token|secret|password|auth[-_]?token)"
    r"(?:=|\s{1,8}|[\"'],\s{0,8}[\"'])"
    r"([\"']?)([^\s\"',\]\}]{12,512})\1"
)

_HEX_0X_RE = re.compile(r"0x[0-9a-fA-F]{32,512}")

# Placeholders genéricos exatos ou ancorados (sem match por substring!)
EXACT_PLACEHOLDER_VALUES: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "pass",
        "pwd",
        "secret",
        "changeme",
        "change_me",
        "your_password",
        "your-password",
        "example",
        "placeholder",
        "redacted",
        "dummy",
        "test",
        "todo",
        "xxx",
        "none",
        "null",
        "admin",
    }
)

PLACEHOLDER_VALUE_RE = re.compile(
    r"^(?:<[^>]+>|\$\{[^}]+\}|\{\{[^}]+\}\}|\*+|%[A-Z0-9_]+%|\$[A-Z_][A-Z0-9_]*"
    r"|(?:your|my|insert|replace|enter)[-_][a-z0-9_-]*)$",
    re.IGNORECASE,
)

SAFE_NON_SECRET_PREFIXES = (
    "gere_uma_chave",
    "http://",
    "https://",
)

_CODE_EXPR_PREFIXES = (
    "self.",
    "cls.",
    "settings.",
    "os.",
    "config.",
    "env.",
    "payload.",
    "request.",
    "args.",
)

_NON_SECRET_LITERALS: frozenset[str] = frozenset({"true", "false", "null", "none", "nil"})

_SUPPRESSION_RE = re.compile(
    r"\b(?:nosec|secsentinel:ignore)\b(?:\s*:\s*([A-Za-z0-9_,\-\s]{1,160}))?",
    re.IGNORECASE,
)
_RULE_ID_RE = re.compile(r"^[A-Z]+-[A-Z0-9]+-\d{3}$")


@dataclass(frozen=True, slots=True)
class _DetectedSecret:
    rule_id: str
    title: str
    severity: SeverityLevel
    cvss_score: float
    description: str
    remediation: str
    start: int
    end: int
    secret_value: str
    is_layer1: bool
    cwe_id: str = "CWE-798"
    owasp_category: str = "A04:2025"


def calculate_shannon_entropy(data: str) -> float:
    """
    Calcula a Entropia de Informação de Shannon H(X) em bits por caractere:
        H(X) = - sum( P(x_i) * log2(P(x_i)) )
    Valores próximos de 0 indicam repetição ('aaaaaa');
    Valores >= 3.6 (hex) ou >= 4.2 (base64/alphanum) indicam alta aleatoriedade criptográfica.
    """
    if not data:
        return 0.0

    length = len(data)
    counts = Counter(data)
    entropy = 0.0

    for count in counts.values():
        probability = count / length
        entropy -= probability * math.log2(probability)

    return round(entropy, 4)


def redact_secret(raw_secret: str) -> str:
    """
    Mascaramento seguro em faixas (Redaction) para impedir vazamento de segredos:
    - <= 15 chars: mascara 100%.
    - 16..19 chars: exibe no máximo 2 chars por extremidade (<= 25%).
    - >= 20 chars: exibe 4 chars por extremidade (compatível com tokens longos).
    """
    clean = raw_secret.strip()
    n = len(clean)
    if not clean:
        return ""
    if n <= 15:
        return "*" * n
    if n <= 19:
        return f"{clean[:2]}{'*' * min(n - 4, 12)}{clean[-2:]}"
    return f"{clean[:4]}{'*' * min(n - 8, 12)}{clean[-4:]}"


def _is_hex_string(candidate: str) -> bool:
    return all(c in "0123456789abcdefABCDEF" for c in candidate)


def _count_char_classes(value: str) -> int:
    classes = 0
    if any(c.islower() for c in value):
        classes += 1
    if any(c.isupper() for c in value):
        classes += 1
    if any(c.isdigit() for c in value):
        classes += 1
    if any(not c.isalnum() for c in value):
        classes += 1
    return classes


def _is_placeholder_value(value: str) -> bool:
    stripped = value.strip()
    if not stripped:
        return True
    if stripped.lower() in EXACT_PLACEHOLDER_VALUES:
        return True
    return bool(PLACEHOLDER_VALUE_RE.fullmatch(stripped))


def _iter_line_chunks(line: str) -> list[tuple[int, str]]:
    if len(line) <= _LONG_LINE_THRESHOLD:
        return [(0, line)]
    chunks: list[tuple[int, str]] = []
    offset = 0
    length = len(line)
    while offset < length:
        chunks.append((offset, line[offset : offset + _CHUNK_SIZE]))
        if offset + _CHUNK_SIZE >= length:
            break
        offset += _CHUNK_STEP
    return chunks


def _parse_uri_password(
    match: re.Match[str],
    chunk_offset: int,
) -> tuple[str, int, int] | None:
    authority = match.group("authority")
    auth_start = chunk_offset + match.start("authority")
    netloc = authority.split("/", 1)[0]
    if netloc.endswith((">", ")")):
        netloc = netloc.rstrip(">)")
    if "@" not in netloc:
        return None
    userinfo, hostpart = netloc.rsplit("@", 1)
    if not hostpart or not HOSTPORT_RE.fullmatch(hostpart):
        return None
    if ":" not in userinfo:
        return None
    user, password = userinfo.split(":", 1)
    if not (4 <= len(password) <= 512):
        return None
    if _is_placeholder_value(password):
        return None
    pwd_start = auth_start + len(user) + 1
    pwd_end = pwd_start + len(password)
    return password, pwd_start, pwd_end


def _parse_inline_suppression(line: str) -> frozenset[str] | None:
    """
    Analisa `# nosec`, `// nosec` e `# secsentinel:ignore` apenas fora de strings literais.
    Retorna:
    - None: sem supressão na linha.
    - frozenset(): supressão global na linha.
    - frozenset(rule_ids): supressão restrita aos IDs informados.
    """
    lower_line = line.lower()
    if "nosec" not in lower_line and "secsentinel:ignore" not in lower_line:
        return None

    quote: str | None = None
    escaped = False
    comment: str | None = None

    for idx, ch in enumerate(line):
        if quote is not None:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = None
            continue

        if ch in ("'", '"'):
            quote = ch
        elif ch == "#":
            comment = line[idx + 1 :]
            break
        elif ch == "/" and idx + 1 < len(line) and line[idx + 1] == "/":
            if idx == 0 or line[idx - 1] != ":":
                comment = line[idx + 2 :]
                break

    if comment is None:
        return None

    match = _SUPPRESSION_RE.search(comment)
    if match is None:
        return None

    raw_ids = match.group(1)
    if not raw_ids:
        return frozenset()

    parsed_ids = [
        token.strip().upper()
        for token in raw_ids.split(",")
        if _RULE_ID_RE.fullmatch(token.strip().upper())
    ]
    return frozenset(parsed_ids) if parsed_ids else frozenset()


def _spans_overlap(start_a: int, end_a: int, start_b: int, end_b: int) -> bool:
    return start_a < end_b and end_a > start_b


class SecretScanner:
    """
    Motor híbrido de detecção de credenciais:
    1. Regex determinístico para provedores conhecidos (AWS, GitHub, IA, pacotes, DB URIs, PEM).
    2. Entropia de Shannon para segredos genéricos/customizados (código e JSON/mcp.json).
    """

    def __init__(
        self,
        base64_entropy_threshold: float = 4.2,
        hex_entropy_threshold: float = 3.5,
    ) -> None:
        self.base64_entropy_threshold = base64_entropy_threshold
        self.hex_entropy_threshold = hex_entropy_threshold

    def _passes_entropy_gate(self, candidate: str) -> tuple[bool, float]:
        if _HEX_0X_RE.fullmatch(candidate):
            entropy = calculate_shannon_entropy(candidate[2:])
            return entropy >= 3.2, entropy

        entropy = calculate_shannon_entropy(candidate)
        n = len(candidate)
        if _is_hex_string(candidate):
            return n >= 16 and entropy >= self.hex_entropy_threshold, entropy
        if 16 <= n <= 19:
            return entropy >= 3.6 and _count_char_classes(candidate) >= 3, entropy
        if n >= 20:
            return entropy >= self.base64_entropy_threshold, entropy
        return False, entropy

    def _is_ignored_generic_candidate(self, candidate: str) -> bool:
        stripped = candidate.strip()
        if not stripped or stripped.startswith("$"):
            return True
        lower_cand = stripped.lower()
        if lower_cand in _NON_SECRET_LITERALS:
            return True
        if lower_cand.startswith(SAFE_NON_SECRET_PREFIXES):
            return True
        if DB_URI_CANDIDATE_RE.match(stripped) or HTTP_URL_CANDIDATE_RE.match(stripped):
            return True
        return _is_placeholder_value(stripped)

    def _detect_on_line(self, line: str, line_idx: int) -> list[_DetectedSecret]:
        chunks = _iter_line_chunks(line)
        detections: list[_DetectedSecret] = []
        layer1_spans: list[tuple[int, int]] = []
        seen_l1_keys: set[tuple[str, int, int]] = set()
        seen_l1_spans: set[tuple[int, int]] = set()

        # Camada 1: regras determinísticas de provedores e URIs de banco/cache
        for chunk_offset, chunk in chunks:
            for rule in KNOWN_SECRET_RULES:
                for match in rule.pattern.finditer(chunk):
                    secret_val = match.group(rule.group_index)
                    if rule.check_placeholder and _is_placeholder_value(secret_val):
                        continue
                    v_start = chunk_offset + match.start(rule.group_index)
                    v_end = chunk_offset + match.end(rule.group_index)
                    key = (rule.id, v_start, v_end)
                    if key in seen_l1_keys or (v_start, v_end) in seen_l1_spans:
                        continue
                    seen_l1_keys.add(key)
                    seen_l1_spans.add((v_start, v_end))
                    layer1_spans.append((v_start, v_end))
                    redacted = redact_secret(secret_val)
                    detections.append(
                        _DetectedSecret(
                            rule_id=rule.id,
                            title=f"[{rule.id}] {rule.title}",
                            severity=rule.severity,
                            cvss_score=rule.cvss_score,
                            description=(
                                f"Credencial detectada na linha {line_idx} "
                                f"(amostra mascarada: `{redacted}`)."
                            ),
                            remediation=rule.remediation,
                            start=v_start,
                            end=v_end,
                            secret_value=secret_val,
                            is_layer1=True,
                            cwe_id=rule.cwe_id,
                            owasp_category=rule.owasp_category,
                        )
                    )

            for match in DB_URI_CANDIDATE_RE.finditer(chunk):
                parsed = _parse_uri_password(match, chunk_offset)
                if parsed is None:
                    continue
                password, pwd_start, pwd_end = parsed
                key = ("SEC-DBURI-001", pwd_start, pwd_end)
                if key in seen_l1_keys or (pwd_start, pwd_end) in seen_l1_spans:
                    continue
                seen_l1_keys.add(key)
                seen_l1_spans.add((pwd_start, pwd_end))
                layer1_spans.append((pwd_start, pwd_end))
                redacted = redact_secret(password)
                detections.append(
                    _DetectedSecret(
                        rule_id="SEC-DBURI-001",
                        title="[SEC-DBURI-001] URI de Banco de Dados/Cache com Senha Embutida",
                        severity=SeverityLevel.CRITICAL,
                        cvss_score=9.1,
                        description=(
                            f"Credencial detectada na linha {line_idx} "
                            f"(amostra mascarada: `{redacted}`)."
                        ),
                        remediation=_DB_URI_REMEDIATION,
                        start=pwd_start,
                        end=pwd_end,
                        secret_value=password,
                        is_layer1=True,
                    )
                )

        # Camada 2: heurísticas genéricas (suprimidas apenas por sobreposição de span)
        seen_l2_spans: set[tuple[int, int]] = set()

        def _try_add_layer2(
            rule_id: str,
            title: str,
            description: str,
            secret_val: str,
            v_start: int,
            v_end: int,
        ) -> None:
            if (v_start, v_end) in seen_l2_spans:
                return
            if any(_spans_overlap(v_start, v_end, l1_s, l1_e) for l1_s, l1_e in layer1_spans):
                return
            seen_l2_spans.add((v_start, v_end))
            detections.append(
                _DetectedSecret(
                    rule_id=rule_id,
                    title=title,
                    severity=SeverityLevel.HIGH,
                    cvss_score=8.2,
                    description=description,
                    remediation=_GENERIC_REMEDIATION,
                    start=v_start,
                    end=v_end,
                    secret_value=secret_val,
                    is_layer1=False,
                )
            )

        for chunk_offset, chunk in chunks:
            for match in BEARER_HEADER_RE.finditer(chunk):
                candidate = match.group(1)
                if _is_placeholder_value(candidate):
                    continue
                v_start = chunk_offset + match.start(1)
                v_end = chunk_offset + match.end(1)
                redacted = redact_secret(candidate)
                _try_add_layer2(
                    rule_id="SEC-BEARER-001",
                    title="[SEC-BEARER-001] Token Bearer Hardcoded em Header Authorization",
                    description=(
                        f"Token Bearer detectado na linha {line_idx} "
                        f"(amostra mascarada: `{redacted}`)."
                    ),
                    secret_val=candidate,
                    v_start=v_start,
                    v_end=v_end,
                )

            for match in CLI_SECRET_FLAG_RE.finditer(chunk):
                candidate = match.group(2)
                if self._is_ignored_generic_candidate(candidate):
                    continue
                v_start = chunk_offset + match.start(2)
                v_end = chunk_offset + match.end(2)
                if any(
                    _spans_overlap(v_start, v_end, l1_s, l1_e) for l1_s, l1_e in layer1_spans
                ):
                    continue
                passed, _ = self._passes_entropy_gate(candidate)
                if not passed:
                    continue
                redacted = redact_secret(candidate)
                _try_add_layer2(
                    rule_id="SEC-CLI-001",
                    title="[SEC-CLI-001] Credencial Passada via Flag de CLI/MCP",
                    description=(
                        f"Credencial detectada em argumento CLI/MCP na linha {line_idx} "
                        f"(amostra mascarada: `{redacted}`)."
                    ),
                    secret_val=candidate,
                    v_start=v_start,
                    v_end=v_end,
                )

            for match in HTTP_URL_CANDIDATE_RE.finditer(chunk):
                parsed = _parse_uri_password(match, chunk_offset)
                if parsed is None:
                    continue
                password, pwd_start, pwd_end = parsed
                redacted = redact_secret(password)
                _try_add_layer2(
                    rule_id="SEC-URL-001",
                    title="[SEC-URL-001] URL HTTP(S) com Credenciais Embutidas",
                    description=(
                        f"Credencial embutida em URL HTTP(S) na linha {line_idx} "
                        f"(amostra mascarada: `{redacted}`)."
                    ),
                    secret_val=password,
                    v_start=pwd_start,
                    v_end=pwd_end,
                )

            for is_unquoted, pattern in (
                (False, GENERIC_SECRET_QUOTED_RE),
                (True, GENERIC_SECRET_UNQUOTED_RE),
            ):
                for generic_match in pattern.finditer(chunk):
                    candidate = generic_match.group("val")
                    if self._is_ignored_generic_candidate(candidate):
                        continue
                    local_end = generic_match.end("val")
                    if is_unquoted and (
                        (local_end < len(chunk) and chunk[local_end] == "(")
                        or candidate.endswith(")")
                        or "()" in candidate
                        or candidate.lower().startswith(_CODE_EXPR_PREFIXES)
                    ):
                        continue
                    v_start = chunk_offset + generic_match.start("val")
                    v_end = chunk_offset + local_end
                    if any(
                        _spans_overlap(v_start, v_end, l1_s, l1_e)
                        for l1_s, l1_e in layer1_spans
                    ):
                        continue
                    passed, entropy = self._passes_entropy_gate(candidate)
                    if not passed:
                        continue
                    redacted = redact_secret(candidate)
                    _try_add_layer2(
                        rule_id="SEC-ENTROPY-001",
                        title="[SEC-ENTROPY-001] Segredo de Alta Entropia Hardcoded",
                        description=(
                            f"String com alta entropia de Shannon ({entropy:.2f} bits/char) "
                            f"atribuída a variável sensível na linha {line_idx} "
                            f"(amostra mascarada: `{redacted}`)."
                        ),
                        secret_val=candidate,
                        v_start=v_start,
                        v_end=v_end,
                    )

        return detections

    def scan_text(self, content: str, file_path: str = "inline_snippet") -> list[RawFinding]:
        findings: list[RawFinding] = []
        safe_path = sanitize_terminal_text(file_path)

        for line_idx, line in enumerate(content.splitlines(), start=1):
            suppression = _parse_inline_suppression(line)
            detections = self._detect_on_line(line, line_idx)

            for item in detections:
                if suppression is not None and (
                    not suppression or item.rule_id.upper() in suppression
                ):
                    logger.info(
                        "Finding suprimido inline (rule_id=%s, file=%s, line=%d, scoped=%s)",
                        item.rule_id,
                        safe_path,
                        line_idx,
                        bool(suppression),
                    )
                    continue

                findings.append(
                    RawFinding(
                        category=ScannerCategory.SECRETS,
                        severity=item.severity,
                        cvss_score=item.cvss_score,
                        title=item.title,
                        description=item.description,
                        remediation=item.remediation,
                        file_path=file_path,
                        line_number=line_idx,
                        cwe_id=item.cwe_id,
                        owasp_category=item.owasp_category,
                    )
                )

        return findings


_DEFAULT_REDACT_SCANNER = SecretScanner()


def redact_secrets_in_text(text: str) -> str:
    """
    Mascara apenas os trechos reconhecidos como segredos dentro de uma string,
    preservando intactos banners legítimos como 'nginx/1.25.3' ou 'Express'.
    """
    if not text:
        return text

    detections = _DEFAULT_REDACT_SCANNER._detect_on_line(text, 1)
    if not detections:
        return text

    # Ordena por início crescente e remove sobreposições priorizando o span mais longo
    ordered = sorted(detections, key=lambda d: (d.start, -(d.end - d.start)))
    merged: list[tuple[int, int, str]] = []
    for item in ordered:
        if merged and item.start < merged[-1][1]:
            continue
        merged.append((item.start, item.end, redact_secret(item.secret_value)))

    result = text
    for start, end, replacement in reversed(merged):
        result = f"{result[:start]}{replacement}{result[end:]}"
    return result
