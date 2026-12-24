import base64
import json
import logging
import re
import socket
from ipaddress import IPv6Address

import httpx

from secsentinel.models.finding import ScannerCategory, SeverityLevel
from secsentinel.scanners.base import RawFinding
from secsentinel.scanners.network import (
    canonicalize_hostname,
    is_forbidden_hostname,
    is_forbidden_ip,
    parse_http_target,
    parse_ip_literal,
    sanitize_url_for_output,
)
from secsentinel.scanners.sanitize import safe_json_loads, sanitize_terminal_text
from secsentinel.scanners.secrets.engine import redact_secrets_in_text

logger = logging.getLogger(__name__)

EVIL_ORIGIN = "https://evil-attacker.secsentinel.invalid"
USER_AGENT = "SecSentinel-APIProber/0.1"
MAX_PROBE_BODY_BYTES = 64 * 1024
DISCOVERY_JSON_PATHS: tuple[str, ...] = ("/openapi.json", "/swagger.json")
DISCOVERY_HTML_PATHS: tuple[str, ...] = ("/docs",)
GRAPHQL_INTROSPECTION_QUERY = "{ __schema { types { name } } }"
GRAPHQL_SCHEMA_KEYS: tuple[str, ...] = (
    "types",
    "queryType",
    "mutationType",
    "subscriptionType",
    "directives",
)
_OPENAPI_VERSION_RE = re.compile(r"^3\.\d+")


class SSRFResolutionError(Exception):
    """Levantada quando o DNS/IP de uma URL viola a política anti-SSRF ou de IP pinning."""

    pass


def _default_port_for_scheme(scheme: str) -> int:
    return 443 if scheme == "https" else 80


def _build_origin_url(scheme: str, canonical_host: str, port: int) -> str:
    ip_obj = parse_ip_literal(canonical_host)
    if isinstance(ip_obj, IPv6Address):
        host_part = f"[{ip_obj.compressed}]"
    elif ip_obj is not None:
        host_part = ip_obj.compressed
    else:
        host_part = canonical_host

    if port == _default_port_for_scheme(scheme):
        return f"{scheme}://{host_part}"
    return f"{scheme}://{host_part}:{port}"


def _parse_header_tokens(headers: httpx.Headers, header_name: str) -> list[str]:
    return [
        part.strip().lower()
        for raw_val in headers.get_list(header_name)
        for part in raw_val.split(",")
        if part.strip()
    ]


def _merge_default_headers(headers: dict[str, str] | None) -> dict[str, str]:
    merged: dict[str, str] = {"User-Agent": USER_AGENT}
    if headers:
        merged.update(headers)
    # SEGURANÇA: força Accept-Encoding: identity para eliminar bombas de descompressão.
    merged["Accept-Encoding"] = "identity"
    return merged


def resolve_and_validate_target_dns(target_url: str) -> list[str]:
    """
    DEFESA EM PROFUNDIDADE CONTRA DNS REBINDING / SSRF:
    1. Executa gate pré-parse, IDNA canônico, bloqueio de hostname e IP literal.
    2. Resolve `socket.getaddrinfo()` uma única vez e valida TODOS os IPs retornados
       (IPv4/IPv6, embutidos, NAT64, site-local e CGNAT) via `is_forbidden_ip()`.
    3. Retorna a lista deduplicada de IPs públicos seguros na ordem original para pinning.
    """
    try:
        scheme, hostname, port = parse_http_target(target_url)
    except (ValueError, UnicodeError) as exc:
        raise SSRFResolutionError(
            sanitize_terminal_text(str(exc), max_len=200, single_line=True)
        ) from exc

    safe_host = sanitize_terminal_text(hostname, max_len=200, single_line=True)
    if is_forbidden_hostname(hostname):
        raise SSRFResolutionError(
            f"SSRF DNS REBINDING BLOCKED: O hostname '{safe_host}' não é permitido."
        )

    literal_ip = parse_ip_literal(hostname)
    if literal_ip is not None:
        if is_forbidden_ip(literal_ip):
            raise SSRFResolutionError(
                f"SSRF DNS REBINDING BLOCKED: O IP literal '{literal_ip.compressed}' "
                "é interno/reservado."
            )
        return [literal_ip.compressed]

    try:
        addr_info_list = socket.getaddrinfo(hostname, port, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, ValueError, OSError) as exc:
        raise SSRFResolutionError(f"Não foi possível resolver o DNS para '{safe_host}'.") from exc

    safe_ips: list[str] = []
    seen: set[str] = set()
    for addr_info in addr_info_list:
        sockaddr = addr_info[4]
        resolved_ip_str = str(sockaddr[0])
        ip_obj = parse_ip_literal(resolved_ip_str)
        if ip_obj is None:
            raise SSRFResolutionError(
                f"SSRF DNS REBINDING BLOCKED: Resposta DNS inválida para '{safe_host}' "
                f"(esquema '{scheme}')."
            )
        if is_forbidden_ip(ip_obj):
            raise SSRFResolutionError(
                f"SSRF DNS REBINDING BLOCKED: O domínio '{safe_host}' resolveu para o IP "
                f"interno/reservado '{ip_obj.compressed}'."
            )
        compressed = ip_obj.compressed
        if compressed not in seen:
            seen.add(compressed)
            safe_ips.append(compressed)

    if not safe_ips:
        raise SSRFResolutionError(f"Não foi possível resolver o DNS para '{safe_host}'.")

    return safe_ips


def validate_target_dns_against_ssrf(target_url: str) -> None:
    """Wrapper retrocompatível que valida o DNS contra SSRF / DNS Rebinding."""
    resolve_and_validate_target_dns(target_url)


class _PinnedHostTransport(httpx.AsyncBaseTransport):
    """
    Transporte HTTP assíncrono com IP pinning (anti-DNS Rebinding TOCTOU):
    reescreve o destino da conexão para o IP previamente validado, preserva o header
    `Host` ASCII canônico (sem trailing dot; IPv6 entre colchetes; portas padrão omitidas)
    e define `extensions['sni_hostname']` (`str` ASCII) para SNI e verificação TLS.
    """

    def __init__(
        self,
        target_scheme: str,
        target_host: str,
        target_port: int,
        pinned_ip: str,
        *,
        inner_transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._expected_scheme = target_scheme.lower()
        try:
            self._expected_host = canonicalize_hostname(target_host)
        except (ValueError, UnicodeError) as exc:
            raise SSRFResolutionError("Hostname inválido para pinning.") from exc
        self._expected_port = target_port

        ip_obj = parse_ip_literal(pinned_ip)
        if ip_obj is None or is_forbidden_ip(ip_obj):
            raise SSRFResolutionError("IP de destino inválido ou proibido para pinning.")

        self._pinned_host = (
            f"[{ip_obj.compressed}]" if isinstance(ip_obj, IPv6Address) else ip_obj.compressed
        )

        expected_ip = parse_ip_literal(self._expected_host)
        host_for_header = (
            f"[{expected_ip.compressed}]"
            if isinstance(expected_ip, IPv6Address)
            else self._expected_host
        )
        if self._expected_port == _default_port_for_scheme(self._expected_scheme):
            self._host_header = host_for_header
        else:
            self._host_header = f"{host_for_header}:{self._expected_port}"

        # No runtime httpx 0.29 + httpcore 1.0.9 + anyio 4.16, `idna2008_resolve()`
        # exige `str` (passar `bytes` levanta AttributeError).
        self._sni_hostname: str | None = (
            self._expected_host
            if self._expected_scheme == "https" and expected_ip is None
            else None
        )

        self._inner_transport: httpx.AsyncBaseTransport = (
            inner_transport
            if inner_transport is not None
            else httpx.AsyncHTTPTransport(verify=True, trust_env=False)
        )

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        req_scheme = request.url.scheme.lower()
        try:
            req_host = canonicalize_hostname(request.url.host)
        except (ValueError, UnicodeError) as exc:
            raise SSRFResolutionError(
                "SSRF PINNING BLOCKED: Hostname inválido na requisição."
            ) from exc
        req_port = request.url.port or _default_port_for_scheme(req_scheme)

        if (req_scheme, req_host, req_port) != (
            self._expected_scheme,
            self._expected_host,
            self._expected_port,
        ):
            raise SSRFResolutionError(
                "SSRF PINNING BLOCKED: Destino da requisição difere do alvo validado."
            )

        pinned_url = request.url.copy_with(host=self._pinned_host)
        headers = request.headers.copy()
        headers["Host"] = self._host_header
        extensions = dict(request.extensions)
        if self._sni_hostname is not None:
            extensions["sni_hostname"] = self._sni_hostname

        pinned_request = httpx.Request(
            method=request.method,
            url=pinned_url,
            headers=headers,
            stream=request.stream,
            extensions=extensions,
        )
        return await self._inner_transport.handle_async_request(pinned_request)

    async def aclose(self) -> None:
        await self._inner_transport.aclose()


def _build_alg_none_jwt_probe() -> str:
    """Constrói um token JWT sem assinatura ('alg: none') para testar bypass de autenticação."""
    header = (
        base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode())
        .rstrip(b"=")
        .decode()
    )
    payload = (
        base64.urlsafe_b64encode(
            json.dumps({"sub": "admin", "role": "admin", "exp": 9999999999}).encode()
        )
        .rstrip(b"=")
        .decode()
    )
    return f"{header}.{payload}."


async def _read_bounded_body(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    json_body: dict[str, object] | None = None,
    max_bytes: int = MAX_PROBE_BODY_BYTES,
    read_body: bool = True,
) -> tuple[httpx.Response, bytes, bool]:
    """
    Executa requisição streaming com `Accept-Encoding: identity`, lendo bytes brutos
    (`aiter_raw()`) até `max_bytes` para prevenir bombas de descompressão e DoS de memória.
    Retorna `(response, raw_bytes, truncated)`.
    """
    merged_headers = _merge_default_headers(headers)
    chunks: list[bytes] = []
    total = 0
    truncated = False

    async with client.stream(
        method,
        url,
        headers=merged_headers,
        json=json_body,
    ) as response:
        if not read_body:
            return response, b"", False

        encodings = _parse_header_tokens(response.headers, "content-encoding")
        non_identity = [enc for enc in encodings if enc != "identity"]
        if non_identity:
            logger.warning(
                "Skipping compressed HTTP body (Content-Encoding=%s) for %s",
                sanitize_terminal_text(",".join(non_identity), max_len=64, single_line=True),
                sanitize_url_for_output(url),
            )
            return response, b"", True

        # Quando um transporte (ex.: MockTransport) devolve Response pré-bufferizada,
        # `aiter_raw()` levanta StreamConsumed; apenas nesse caso fatiar `response.content`
        # (já verificado acima contra Content-Encoding comprimido).
        if response.is_stream_consumed:
            buffered = response.content
            if len(buffered) > max_bytes:
                return response, buffered[:max_bytes], True
            return response, buffered, False

        async for chunk in response.aiter_raw():
            if not chunk:
                continue
            remaining = max_bytes - total
            if remaining <= 0:
                truncated = True
                break
            if len(chunk) > remaining:
                chunks.append(chunk[:remaining])
                total += remaining
                truncated = True
                break
            chunks.append(chunk)
            total += len(chunk)

    return response, b"".join(chunks), truncated


class APIProber:
    """
    Motor Mini-DAST para auditoria ativa de endpoints de API (alinhado ao ASVS 5.0 / OWASP 2025):
    1. Validação Anti-SSRF com resolução DNS única, IP pinning e `follow_redirects=False`.
    2. Checagem de Security Headers (HSTS, CSP, X-Content-Type-Options, Server, X-Powered-By).
    3. Auditoria de CORS (origem arbitrária e `Origin: null` com credenciais).
    4. Inspeção de flags/prefixos `Set-Cookie` (sem valores) e `Cache-Control: no-store`.
    5. Sonda de JWT `alg: none` e descoberta opcional de OpenAPI/Swagger/GraphQL Introspection.
    """

    def __init__(
        self,
        timeout_seconds: float = 5.0,
        transport: httpx.AsyncBaseTransport | None = None,
        skip_dns_resolution: bool = False,
        probe_cors_null: bool = True,
        probe_discovery: bool = True,
    ) -> None:
        self.timeout_seconds = timeout_seconds
        self.transport = transport
        self.skip_dns_resolution = skip_dns_resolution
        self.probe_cors_null = probe_cors_null
        self.probe_discovery = probe_discovery

    async def probe_endpoint(self, target_url: str) -> list[RawFinding]:
        safe_ips: list[str] = []
        if not self.skip_dns_resolution:
            safe_ips = resolve_and_validate_target_dns(target_url)

        try:
            scheme, hostname, port = parse_http_target(target_url)
        except (ValueError, UnicodeError) as exc:
            raise SSRFResolutionError(
                sanitize_terminal_text(str(exc), max_len=200, single_line=True)
            ) from exc

        transport: httpx.AsyncBaseTransport | None = self.transport
        if transport is None and not self.skip_dns_resolution:
            transport = _PinnedHostTransport(scheme, hostname, port, safe_ips[0])

        findings: list[RawFinding] = []
        base_origin = _build_origin_url(scheme, hostname, port)
        safe_target_url = sanitize_url_for_output(target_url)

        # SEGURANÇA: follow_redirects=False e trust_env=False impedem redirecionamentos SSRF
        # e desvio por variáveis HTTP_PROXY/HTTPS_PROXY.
        async with httpx.AsyncClient(
            timeout=self.timeout_seconds,
            follow_redirects=False,
            transport=transport,
            trust_env=False,
        ) as client:
            baseline_resp, _, _ = await _read_bounded_body(
                client,
                "GET",
                target_url,
                headers={"Origin": EVIL_ORIGIN},
                read_body=False,
            )

            findings.extend(
                self._inspect_security_headers(safe_target_url, baseline_resp.headers)
            )
            findings.extend(self._inspect_cors_policy(safe_target_url, baseline_resp.headers))
            findings.extend(
                self._inspect_set_cookie_flags(safe_target_url, baseline_resp.headers)
            )

            cache_finding_emitted = False
            cache_finding = self._inspect_cache_control(
                safe_target_url,
                baseline_resp.headers,
                baseline_resp.status_code,
                sent_auth=False,
            )
            if cache_finding is not None:
                findings.append(cache_finding)
                cache_finding_emitted = True

            if self.probe_cors_null:
                baseline_cors_002 = any("DAST-CORS-002" in f.title for f in findings)
                cors_null_finding = await self._probe_cors_null_origin(
                    client,
                    target_url,
                    safe_target_url,
                    baseline_cors_002=baseline_cors_002,
                )
                if cors_null_finding is not None:
                    findings.append(cors_null_finding)

            # Se o endpoint respondeu 401/403 sem credenciais, testamos JWT 'alg: none'
            if baseline_resp.status_code in (401, 403):
                jwt_finding, jwt_resp = await self._probe_jwt_alg_none_bypass(
                    client, target_url, safe_target_url
                )
                if jwt_finding is not None:
                    findings.append(jwt_finding)
                if not cache_finding_emitted and jwt_resp is not None:
                    auth_cache_finding = self._inspect_cache_control(
                        safe_target_url,
                        jwt_resp.headers,
                        jwt_resp.status_code,
                        sent_auth=True,
                    )
                    if auth_cache_finding is not None:
                        findings.append(auth_cache_finding)

            if self.probe_discovery:
                disc_finding = await self._probe_exposed_docs(
                    client, safe_target_url, base_origin
                )
                if disc_finding is not None:
                    findings.append(disc_finding)
                gql_finding = await self._probe_graphql_introspection(
                    client, safe_target_url, base_origin
                )
                if gql_finding is not None:
                    findings.append(gql_finding)

        return findings

    def _inspect_security_headers(
        self, safe_target_url: str, headers: httpx.Headers
    ) -> list[RawFinding]:
        results: list[RawFinding] = []

        # 1. HSTS (Strict-Transport-Security)
        if "strict-transport-security" not in headers:
            results.append(
                RawFinding(
                    category=ScannerCategory.DAST,
                    severity=SeverityLevel.MEDIUM,
                    cvss_score=5.3,
                    title="[DAST-HDR-001] Ausência de Header HSTS (Strict-Transport-Security)",
                    description=(
                        f"O endpoint '{safe_target_url}' não retornou o cabeçalho "
                        "'Strict-Transport-Security', expondo clientes a ataques de SSL Stripping."
                    ),
                    remediation=(
                        "Adicione o header 'Strict-Transport-Security: max-age=63072000; "
                        "includeSubDomains; preload'."
                    ),
                    file_path=safe_target_url,
                    cwe_id="CWE-319",
                    owasp_category="A02:2025",
                )
            )

        # 2. X-Content-Type-Options: nosniff
        xcto = headers.get("x-content-type-options", "").strip().lower()
        if xcto != "nosniff":
            results.append(
                RawFinding(
                    category=ScannerCategory.DAST,
                    severity=SeverityLevel.LOW,
                    cvss_score=3.7,
                    title="[DAST-HDR-002] Ausência de 'X-Content-Type-Options: nosniff'",
                    description=(
                        f"O endpoint '{safe_target_url}' não protege contra MIME-type sniffing."
                    ),
                    remediation="Configure o header 'X-Content-Type-Options: nosniff'.",
                    file_path=safe_target_url,
                    cwe_id="CWE-693",
                    owasp_category="A02:2025",
                )
            )

        # 3. Content-Security-Policy (CSP)
        if "content-security-policy" not in headers:
            results.append(
                RawFinding(
                    category=ScannerCategory.DAST,
                    severity=SeverityLevel.LOW,
                    cvss_score=4.3,
                    title="[DAST-HDR-003] Ausência de Content-Security-Policy (CSP)",
                    description=(
                        f"O endpoint '{safe_target_url}' não define uma política CSP para "
                        "mitigar Cross-Site Scripting (XSS) e Clickjacking."
                    ),
                    remediation=(
                        "Defina um cabeçalho 'Content-Security-Policy' restritivo "
                        "(ex: \"default-src 'none'; frame-ancestors 'none'\")."
                    ),
                    file_path=safe_target_url,
                    cwe_id="CWE-693",
                    owasp_category="A02:2025",
                )
            )

        # 4. Exposição de Versão no Banner 'Server'
        server_banner = headers.get("server", "")
        if any(char.isdigit() for char in server_banner):
            safe_server = redact_secrets_in_text(
                sanitize_terminal_text(server_banner, max_len=200)
            )
            results.append(
                RawFinding(
                    category=ScannerCategory.DAST,
                    severity=SeverityLevel.INFO,
                    cvss_score=2.0,
                    title="[DAST-HDR-004] Vazamento de Versão no Header 'Server'",
                    description=(
                        f"O cabeçalho 'Server: {safe_server}' expõe a versão exata da "
                        "tecnologia, facilitando busca por CVEs conhecidas."
                    ),
                    remediation="Oculte os tokens de versão no servidor web ou API Gateway.",
                    file_path=safe_target_url,
                    cwe_id="CWE-200",
                    owasp_category="A02:2025",
                )
            )

        # 5. Vazamento de Tecnologia no Header 'X-Powered-By'
        x_powered_by = headers.get("x-powered-by", "").strip()
        if x_powered_by:
            safe_powered_by = redact_secrets_in_text(
                sanitize_terminal_text(x_powered_by, max_len=200)
            )
            results.append(
                RawFinding(
                    category=ScannerCategory.DAST,
                    severity=SeverityLevel.INFO,
                    cvss_score=2.0,
                    title="[DAST-HDR-005] Vazamento de Tecnologia no Header 'X-Powered-By'",
                    description=(
                        f"O cabeçalho 'X-Powered-By: {safe_powered_by}' expõe a tecnologia "
                        "do backend, facilitando reconhecimento e busca por CVEs."
                    ),
                    remediation=(
                        "Remova ou desabilite o cabeçalho 'X-Powered-By' na aplicação, "
                        "servidor web ou API Gateway."
                    ),
                    file_path=safe_target_url,
                    cwe_id="CWE-200",
                    owasp_category="A02:2025",
                )
            )

        return results

    def _inspect_cors_policy(
        self, safe_target_url: str, headers: httpx.Headers
    ) -> list[RawFinding]:
        results: list[RawFinding] = []
        acao_tokens = _parse_header_tokens(headers, "access-control-allow-origin")
        acac_tokens = _parse_header_tokens(headers, "access-control-allow-credentials")
        is_credentialed = any(tok == "true" for tok in acac_tokens)
        has_evil_origin = EVIL_ORIGIN.lower() in acao_tokens
        has_wildcard = "*" in acao_tokens

        if has_evil_origin and is_credentialed:
            results.append(
                RawFinding(
                    category=ScannerCategory.DAST,
                    severity=SeverityLevel.CRITICAL,
                    cvss_score=9.1,
                    title="[DAST-CORS-001] CORS Reflete Origem Arbitrária com Credenciais",
                    description=(
                        f"O endpoint '{safe_target_url}' refletiu a origem atacante "
                        f"'{EVIL_ORIGIN}' com 'Access-Control-Allow-Credentials: true', "
                        "permitindo roubo cross-origin de dados autenticados."
                    ),
                    remediation=(
                        "Valide o header 'Origin' contra uma allowlist estrita de domínios "
                        "confiáveis e jamais reflita origens arbitrárias com credenciais ativas."
                    ),
                    file_path=safe_target_url,
                    cwe_id="CWE-942",
                    owasp_category="A01:2025",
                )
            )
        elif has_wildcard or has_evil_origin:
            exposed_origin = "*" if has_wildcard else EVIL_ORIGIN
            results.append(
                RawFinding(
                    category=ScannerCategory.DAST,
                    severity=SeverityLevel.MEDIUM,
                    cvss_score=5.3,
                    title="[DAST-CORS-002] Política CORS Excessivamente Permissiva",
                    description=(
                        f"O endpoint '{safe_target_url}' permite "
                        f"'Access-Control-Allow-Origin: {exposed_origin}'."
                    ),
                    remediation=(
                        "Restrinja 'Access-Control-Allow-Origin' apenas aos domínios "
                        "de frontend autorizados."
                    ),
                    file_path=safe_target_url,
                    cwe_id="CWE-942",
                    owasp_category="A01:2025",
                )
            )

        return results

    async def _probe_cors_null_origin(
        self,
        client: httpx.AsyncClient,
        target_url: str,
        safe_target_url: str,
        *,
        baseline_cors_002: bool,
    ) -> RawFinding | None:
        resp, _, _ = await _read_bounded_body(
            client,
            "GET",
            target_url,
            headers={"Origin": "null"},
            read_body=False,
        )
        acao_tokens = _parse_header_tokens(resp.headers, "access-control-allow-origin")
        acac_tokens = _parse_header_tokens(resp.headers, "access-control-allow-credentials")
        has_null = "null" in acao_tokens
        is_credentialed = any(tok == "true" for tok in acac_tokens)

        if has_null and is_credentialed:
            return RawFinding(
                category=ScannerCategory.DAST,
                severity=SeverityLevel.HIGH,
                cvss_score=8.1,
                title="[DAST-CORS-003] CORS Aceita 'Origin: null' com Credenciais",
                description=(
                    f"O endpoint '{safe_target_url}' retornou "
                    "'Access-Control-Allow-Origin: null' com "
                    "'Access-Control-Allow-Credentials: true', permitindo exploração "
                    "a partir de iframes sandboxed ou documentos locais."
                ),
                remediation=(
                    "Remova 'null' da allowlist CORS e nunca combine "
                    "'Access-Control-Allow-Origin: null' com credenciais."
                ),
                file_path=safe_target_url,
                cwe_id="CWE-942",
                owasp_category="A01:2025",
            )
        if has_null and not baseline_cors_002:
            return RawFinding(
                category=ScannerCategory.DAST,
                severity=SeverityLevel.MEDIUM,
                cvss_score=5.3,
                title="[DAST-CORS-002] Política CORS Excessivamente Permissiva",
                description=(
                    f"O endpoint '{safe_target_url}' permite "
                    "'Access-Control-Allow-Origin: null'."
                ),
                remediation=(
                    "Restrinja 'Access-Control-Allow-Origin' apenas aos domínios "
                    "de frontend autorizados e rejeite 'null'."
                ),
                file_path=safe_target_url,
                cwe_id="CWE-942",
                owasp_category="A01:2025",
            )
        return None

    def _inspect_set_cookie_flags(
        self, safe_target_url: str, headers: httpx.Headers
    ) -> list[RawFinding]:
        results: list[RawFinding] = []
        for raw_cookie in headers.get_list("set-cookie"):
            parts = raw_cookie.split(";")
            name_pair = parts[0]
            # SEGURANÇA: nunca emitir, armazenar ou registrar o valor do cookie!
            if "=" not in name_pair:
                raw_name = ""
                safe_cookie_name = "<nameless-cookie>"
            else:
                raw_name = name_pair.split("=", 1)[0].strip()
                if not raw_name:
                    safe_cookie_name = "<nameless-cookie>"
                elif (
                    len(raw_name) > 128
                    or sanitize_terminal_text(raw_name, single_line=True) != raw_name
                ):
                    safe_cookie_name = "<invalid-cookie-name>"
                else:
                    safe_cookie_name = redact_secrets_in_text(raw_name)

            has_secure = False
            has_httponly = False
            samesite_val: str | None = None
            path_val: str | None = None
            has_domain = False

            for attr in parts[1:]:
                cleaned_attr = attr.strip()
                if not cleaned_attr:
                    continue
                if "=" in cleaned_attr:
                    attr_key, attr_val = cleaned_attr.split("=", 1)
                    key_low = attr_key.strip().lower()
                    val_clean = attr_val.strip()
                    if key_low == "samesite":
                        samesite_val = val_clean.lower()
                    elif key_low == "path":
                        path_val = val_clean
                    elif key_low == "domain":
                        has_domain = True
                else:
                    lower_attr = cleaned_attr.lower()
                    if lower_attr == "secure":
                        has_secure = True
                    elif lower_attr == "httponly":
                        has_httponly = True
                    elif lower_attr == "samesite":
                        samesite_val = ""
                    elif lower_attr == "domain":
                        has_domain = True

            missing_flags: list[str] = []
            if not has_secure:
                missing_flags.append("Secure")
            if not has_httponly:
                missing_flags.append("HttpOnly")
            if samesite_val not in ("strict", "lax", "none"):
                missing_flags.append("SameSite")
            elif samesite_val == "none" and not has_secure:
                missing_flags.append("SameSite=None sem Secure")

            if raw_name.startswith("__Secure-") and not has_secure:
                missing_flags.append("prefixo __Secure- exige Secure")
            elif raw_name.startswith("__Host-"):
                if not has_secure:
                    missing_flags.append("prefixo __Host- exige Secure")
                if path_val != "/":
                    missing_flags.append("prefixo __Host- exige Path=/")
                if has_domain:
                    missing_flags.append("prefixo __Host- proíbe atributo Domain")

            if missing_flags:
                missing_text = ", ".join(missing_flags)
                results.append(
                    RawFinding(
                        category=ScannerCategory.DAST,
                        severity=SeverityLevel.MEDIUM,
                        cvss_score=5.4,
                        title="[DAST-COOKIE-001] Cookie com Flags de Segurança Ausentes",
                        description=(
                            f"O cookie '{safe_cookie_name}' emitido por '{safe_target_url}' "
                            f"não define os atributos obrigatórios (ASVS 5.0 V7): {missing_text}."
                        ),
                        remediation=(
                            "Configure os cookies de sessão com os atributos 'Secure', 'HttpOnly' "
                            "e 'SameSite=Lax' ou 'Strict' ('SameSite=None' exige 'Secure')."
                        ),
                        file_path=safe_target_url,
                        cwe_id="CWE-614",
                        owasp_category="A02:2025",
                    )
                )
        return results

    def _inspect_cache_control(
        self,
        safe_target_url: str,
        headers: httpx.Headers,
        status_code: int,
        *,
        sent_auth: bool,
    ) -> RawFinding | None:
        if not (200 <= status_code < 500):
            return None
        if not headers.get_list("set-cookie") and not sent_auth:
            return None

        tokens = _parse_header_tokens(headers, "cache-control")
        has_no_store = any(tok == "no-store" for tok in tokens)
        has_public = any(tok == "public" for tok in tokens)
        if has_no_store and not has_public:
            return None

        raw_cc = ", ".join(headers.get_list("cache-control"))
        safe_cc = redact_secrets_in_text(
            sanitize_terminal_text(raw_cc.strip() or "<ausente>", max_len=200, single_line=True)
        )
        return RawFinding(
            category=ScannerCategory.DAST,
            severity=SeverityLevel.LOW,
            cvss_score=4.3,
            title="[DAST-CACHE-001] Ausência de 'Cache-Control: no-store' em Resposta Sensível",
            description=(
                f"O endpoint '{safe_target_url}' retornou HTTP {status_code} com sessão/"
                f"autenticação e 'Cache-Control: {safe_cc}', permitindo cache compartilhado."
            ),
            remediation=(
                "Envie 'Cache-Control: no-store' (e remova 'public') em respostas autenticadas "
                "ou que definam cookies de sessão."
            ),
            file_path=safe_target_url,
            cwe_id="CWE-525",
            owasp_category="A02:2025",
        )

    async def _probe_jwt_alg_none_bypass(
        self, client: httpx.AsyncClient, target_url: str, safe_target_url: str
    ) -> tuple[RawFinding | None, httpx.Response]:
        forged_token = _build_alg_none_jwt_probe()
        probe_resp, _, _ = await _read_bounded_body(
            client,
            "GET",
            target_url,
            headers={"Authorization": f"Bearer {forged_token}"},
            read_body=False,
        )
        if 200 <= probe_resp.status_code < 300:
            return (
                RawFinding(
                    category=ScannerCategory.DAST,
                    severity=SeverityLevel.CRITICAL,
                    cvss_score=9.8,
                    title="[DAST-JWT-001] Bypass de Autenticação via JWT 'alg: none'",
                    description=(
                        f"O endpoint protegido '{safe_target_url}' rejeitou chamadas anônimas, mas "
                        f"respondeu HTTP {probe_resp.status_code} ao receber um token JWT forjado "
                        "com algoritmo 'none' e sem assinatura criptográfica!"
                    ),
                    remediation=(
                        "Configure o validador JWT para exigir uma lista explícita de algoritmos "
                        "criptográficos (ex: algorithms=['HS256'] ou ['RS256']) e rejeitar 'none'."
                    ),
                    file_path=safe_target_url,
                    cwe_id="CWE-347",
                    owasp_category="A07:2025",
                ),
                probe_resp,
            )
        return None, probe_resp

    async def _probe_exposed_docs(
        self,
        client: httpx.AsyncClient,
        safe_target_url: str,
        base_origin: str,
    ) -> RawFinding | None:
        exposed_paths: list[str] = []

        for path in DISCOVERY_JSON_PATHS:
            url = f"{base_origin}{path}"
            try:
                resp, body, truncated = await _read_bounded_body(client, "GET", url)
            except httpx.HTTPError:
                logger.debug("Falha de rede durante sonda de descoberta em %s.", path)
                continue
            if truncated:
                logger.warning(
                    "Discovery probe response truncated (>%d bytes) for %s",
                    MAX_PROBE_BODY_BYTES,
                    sanitize_url_for_output(url),
                )
            if resp.status_code != 200 or not body:
                continue
            try:
                decoded = body.decode("utf-8")
            except UnicodeDecodeError:
                continue
            payload = safe_json_loads(decoded)
            if not isinstance(payload, dict) or not isinstance(payload.get("paths"), dict):
                continue
            openapi_ver = payload.get("openapi")
            swagger_ver = payload.get("swagger")
            is_openapi = isinstance(openapi_ver, str) and bool(
                _OPENAPI_VERSION_RE.match(openapi_ver)
            )
            is_swagger = isinstance(swagger_ver, str) and swagger_ver.startswith("2.0")
            if is_openapi or is_swagger:
                exposed_paths.append(path)

        for path in DISCOVERY_HTML_PATHS:
            url = f"{base_origin}{path}"
            try:
                resp, body, truncated = await _read_bounded_body(client, "GET", url)
            except httpx.HTTPError:
                logger.debug("Falha de rede durante sonda de descoberta em %s.", path)
                continue
            if truncated:
                logger.warning(
                    "Discovery probe response truncated (>%d bytes) for %s",
                    MAX_PROBE_BODY_BYTES,
                    sanitize_url_for_output(url),
                )
            if resp.status_code != 200 or not body:
                continue
            content_type = resp.headers.get("content-type", "").strip().lower()
            if content_type and "text/html" not in content_type:
                continue
            html_lower = body.decode("utf-8", errors="ignore").lower()
            if "swagger-ui" in html_lower or "redoc" in html_lower:
                exposed_paths.append(path)

        if not exposed_paths:
            return None

        safe_origin = sanitize_terminal_text(base_origin, max_len=200, single_line=True)
        paths_text = ", ".join(exposed_paths)
        return RawFinding(
            category=ScannerCategory.DAST,
            severity=SeverityLevel.MEDIUM,
            cvss_score=5.3,
            title="[DAST-DISC-001] Documentação OpenAPI/Swagger Exposta Publicamente",
            description=(
                f"O host '{safe_origin}' expõe documentação interativa ou schema da API "
                f"sem autenticação nos caminhos: {paths_text}."
            ),
            remediation=(
                "Desabilite '/docs', '/openapi.json' e '/swagger.json' em produção ou "
                "proteja esses endpoints com autenticação e controle de acesso."
            ),
            file_path=safe_target_url,
            cwe_id="CWE-200",
            owasp_category="A02:2025",
        )

    async def _probe_graphql_introspection(
        self,
        client: httpx.AsyncClient,
        safe_target_url: str,
        base_origin: str,
    ) -> RawFinding | None:
        graphql_url = f"{base_origin}/graphql"
        try:
            resp, body, truncated = await _read_bounded_body(
                client,
                "POST",
                graphql_url,
                headers={"Accept": "application/json"},
                json_body={"query": GRAPHQL_INTROSPECTION_QUERY},
            )
        except httpx.HTTPError:
            logger.debug("Falha de rede durante sonda de introspection GraphQL.")
            return None

        if truncated:
            logger.warning(
                "Discovery probe response truncated (>%d bytes) for %s",
                MAX_PROBE_BODY_BYTES,
                sanitize_url_for_output(graphql_url),
            )
        if resp.status_code != 200 or not body:
            return None

        try:
            decoded = body.decode("utf-8")
        except UnicodeDecodeError:
            return None
        payload = safe_json_loads(decoded)
        if not isinstance(payload, dict):
            return None
        data = payload.get("data")
        if not isinstance(data, dict):
            return None
        schema = data.get("__schema")
        if not isinstance(schema, dict):
            return None
        if not any(key in schema for key in GRAPHQL_SCHEMA_KEYS):
            return None

        safe_origin = sanitize_terminal_text(base_origin, max_len=200, single_line=True)
        return RawFinding(
            category=ScannerCategory.DAST,
            severity=SeverityLevel.MEDIUM,
            cvss_score=5.3,
            title="[DAST-DISC-002] Introspecção GraphQL Habilitada",
            description=(
                f"O endpoint '{safe_origin}/graphql' respondeu a uma consulta de introspecção "
                "(`__schema`), expondo tipos, queries e mutações da API."
            ),
            remediation=(
                "Desabilite a introspecção GraphQL em ambientes de produção e restrinja "
                "o acesso ao schema apenas a ambientes internos controlados."
            ),
            file_path=safe_target_url,
            cwe_id="CWE-200",
            owasp_category="A02:2025",
        )
