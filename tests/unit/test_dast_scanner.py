import socket

import httpx
import pytest

from secsentinel.models.finding import ScannerCategory, SeverityLevel
from secsentinel.scanners.base import RawFinding
from secsentinel.scanners.dast.engine import (
    EVIL_ORIGIN,
    MAX_PROBE_BODY_BYTES,
    APIProber,
    SSRFResolutionError,
    _PinnedHostTransport,
    _read_bounded_body,
    resolve_and_validate_target_dns,
    validate_target_dns_against_ssrf,
)


def test_dns_rebinding_to_cloud_metadata_is_blocked(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    Comprova a resposta do Desafio da Fase 3:
    Mesmo que a URL pareça um domínio público ('https://evil-rebinding.com'),
    se o DNS resolver para 169.254.169.254 (AWS IMDS) ou 127.0.0.1,
    validate_target_dns_against_ssrf aborta antes de abrir conexão HTTP!
    """

    def fake_getaddrinfo(host: str, port: int, proto: int = 0) -> list[tuple[object, ...]]:
        return [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                ("169.254.169.254", port),
            )
        ]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)

    with pytest.raises(SSRFResolutionError) as exc_info:
        validate_target_dns_against_ssrf("https://evil-rebinding.com/api/v1/status")

    assert "SSRF DNS REBINDING BLOCKED" in str(exc_info.value)
    assert "169.254.169.254" in str(exc_info.value)


@pytest.mark.asyncio
async def test_dast_detects_missing_headers_cors_reflection_and_jwt_alg_none() -> None:
    """
    Simula uma API alvo vulnerável que:
    1. Não envia HSTS, CSP nem X-Content-Type-Options: nosniff.
    2. Expõe versão no header 'Server: nginx/1.18.0'.
    3. Reflete qualquer Origin no CORS com Access-Control-Allow-Credentials: true.
    4. Retorna 401 sem token, mas aceita 200 OK quando recebe um token JWT com 'alg: none'!
    """

    def vulnerable_api_handler(request: httpx.Request) -> httpx.Response:
        auth_header = request.headers.get("Authorization", "")
        headers = {
            "Server": "nginx/1.18.0",
            "Access-Control-Allow-Origin": request.headers.get("Origin", "*"),
            "Access-Control-Allow-Credentials": "true",
        }
        # Simula servidor vulnerável que aceita qualquer JWT com alg:none
        if auth_header.startswith("Bearer ") and auth_header.endswith("."):
            return httpx.Response(200, json={"admin_secret": "exposed"}, headers=headers)
        return httpx.Response(401, json={"detail": "Unauthorized"}, headers=headers)

    prober = APIProber(
        transport=httpx.MockTransport(vulnerable_api_handler),
        skip_dns_resolution=True,
    )
    findings = await prober.probe_endpoint("https://vulnerable-api.example.com/v1/admin")

    titles = [f.title for f in findings]
    assert all(f.category == ScannerCategory.DAST for f in findings)
    assert any("DAST-HDR-001" in t for t in titles)  # Sem HSTS
    assert any("DAST-HDR-002" in t for t in titles)  # Sem X-Content-Type-Options
    assert any("DAST-HDR-003" in t for t in titles)  # Sem CSP
    assert any("DAST-HDR-004" in t for t in titles)  # Server version leak
    assert any("DAST-CORS-001" in t for t in titles)  # CORS reflection + credentials (CRITICAL)
    assert any("DAST-JWT-001" in t for t in titles)  # JWT alg:none bypass (CRITICAL)

    critical_count = sum(1 for f in findings if f.severity == SeverityLevel.CRITICAL)
    assert critical_count == 2

    by_rule = {f.title.split("]")[0]: f for f in findings}
    assert (by_rule["[DAST-HDR-001"].cwe_id, by_rule["[DAST-HDR-001"].owasp_category) == (
        "CWE-319",
        "A02:2025",
    )
    assert (by_rule["[DAST-HDR-002"].cwe_id, by_rule["[DAST-HDR-002"].owasp_category) == (
        "CWE-693",
        "A02:2025",
    )
    assert (by_rule["[DAST-HDR-003"].cwe_id, by_rule["[DAST-HDR-003"].owasp_category) == (
        "CWE-693",
        "A02:2025",
    )
    assert (by_rule["[DAST-HDR-004"].cwe_id, by_rule["[DAST-HDR-004"].owasp_category) == (
        "CWE-200",
        "A02:2025",
    )
    assert (by_rule["[DAST-CORS-001"].cwe_id, by_rule["[DAST-CORS-001"].owasp_category) == (
        "CWE-942",
        "A01:2025",
    )
    assert (by_rule["[DAST-JWT-001"].cwe_id, by_rule["[DAST-JWT-001"].owasp_category) == (
        "CWE-347",
        "A07:2025",
    )


@pytest.mark.asyncio
async def test_dast_hardened_api_returns_zero_findings() -> None:
    """
    Comprova que uma API devidamente configurada (HSTS, CSP, nosniff, CORS restrito
    e rejeição de JWT alg:none) retorna 0 vulnerabilidades.
    """

    def hardened_api_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path in ("/openapi.json", "/swagger.json", "/docs", "/graphql"):
            return httpx.Response(404, json={"detail": "Not found"})
        if "Authorization" not in request.headers:
            assert request.headers.get("Origin") in (EVIL_ORIGIN, "null")
        headers = {
            "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
            "Cache-Control": "no-store",
            "Server": "SecSentinel-Gateway",
            "Access-Control-Allow-Origin": "https://app.secsentinel.io",
        }
        return httpx.Response(401, json={"detail": "Invalid token"}, headers=headers)

    prober = APIProber(
        transport=httpx.MockTransport(hardened_api_handler),
        skip_dns_resolution=True,
    )
    findings = await prober.probe_endpoint("https://secure-api.secsentinel.io/v1/data")

    assert findings == []


@pytest.mark.asyncio
async def test_dast_detects_x_powered_by_header() -> None:
    """Detecta vazamento de tecnologia via header 'X-Powered-By' (DAST-HDR-005)."""

    def powered_by_handler(_request: httpx.Request) -> httpx.Response:
        headers = {
            "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
            "Server": "SecSentinel-Gateway",
            "X-Powered-By": "Express",
            "Access-Control-Allow-Origin": "https://app.secsentinel.io",
        }
        return httpx.Response(200, json={"status": "ok"}, headers=headers)

    prober = APIProber(
        transport=httpx.MockTransport(powered_by_handler),
        skip_dns_resolution=True,
    )
    findings = await prober.probe_endpoint("https://api.example.com/v1/info")

    assert len(findings) == 1
    finding = findings[0]
    assert "DAST-HDR-005" in finding.title
    assert finding.category == ScannerCategory.DAST
    assert finding.severity == SeverityLevel.INFO
    assert finding.cvss_score == 2.0
    assert finding.cwe_id == "CWE-200"
    assert finding.owasp_category == "A02:2025"
    assert "Express" in finding.description
    assert "X-Powered-By" in finding.remediation


@pytest.mark.asyncio
async def test_dast_sanitizes_ansi_crlf_bidi_and_redacts_secrets_in_headers() -> None:
    """RT-14: remove ANSI/CRLF/bidi e mascara segredos em 'Server' e 'X-Powered-By'."""
    openai_proj = "sk-" + "proj-" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4"
    db_pass = "Sup3rR3alDbK9zQ2mX"

    def leaky_banner_handler(_request: httpx.Request) -> httpx.Response:
        headers = httpx.Headers(
            [
                (b"strict-transport-security", b"max-age=63072000; includeSubDomains; preload"),
                (b"x-content-type-options", b"nosniff"),
                (b"content-security-policy", b"default-src 'none'; frame-ancestors 'none'"),
                (b"server", f"nginx/1.25.3\x1b[31m\r\n\u202e {openai_proj}".encode()),
                (
                    b"x-powered-by",
                    f"Express\x1b]0;pwn\x07\u202e postgres://app:{db_pass}@db/app".encode(),
                ),
                (b"access-control-allow-origin", b"https://app.secsentinel.io"),
            ],
            encoding="utf-8",
        )
        return httpx.Response(200, json={"status": "ok"}, headers=headers)

    prober = APIProber(
        transport=httpx.MockTransport(leaky_banner_handler),
        skip_dns_resolution=True,
    )
    findings = await prober.probe_endpoint("https://api.example.com/v1/info")

    assert len(findings) == 2
    by_rule = {f.title.split("]")[0]: f for f in findings}
    server_desc = by_rule["[DAST-HDR-004"].description
    powered_desc = by_rule["[DAST-HDR-005"].description

    assert "nginx/1.25.3" in server_desc
    assert "Express" in powered_desc
    for desc in (server_desc, powered_desc):
        for bad in ("\x1b", "\r", "\n", "\x07", "\u202e", openai_proj, db_pass):
            assert bad not in desc


@pytest.mark.parametrize(
    "blocked_url",
    [
        "http://localhost./api",
        "http://metadata.goog/computeMetadata/v1/",
        "http://svc.internal/secret",
        "http://api.localhost/health",
        "http://printer.local/status",
        "http://127.0.0.1/admin",
        "http://100.64.0.1/cgnat",
        "http://[::ffff:127.0.0.1]/admin",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://[::ffff:10.0.0.1]/internal",
        "http://[2002:7f00:0001::]/6to4",
        "file:///etc/passwd",
    ],
)
def test_resolve_dns_blocks_forbidden_hosts_and_literals_before_getaddrinfo(
    monkeypatch: pytest.MonkeyPatch,
    blocked_url: str,
) -> None:
    def fail_if_called(*_args: object, **_kwargs: object) -> list[tuple[object, ...]]:
        raise AssertionError("socket.getaddrinfo não deveria ser chamado para host/IP bloqueado")

    monkeypatch.setattr(socket, "getaddrinfo", fail_if_called)

    with pytest.raises(SSRFResolutionError):
        resolve_and_validate_target_dns(blocked_url)


def test_resolve_dns_validates_all_records_and_deduplicates_safe_ips(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def mixed_getaddrinfo(host: str, port: int, proto: int = 0) -> list[tuple[object, ...]]:
        return [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("93.184.216.34", port)),
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("169.254.169.254", port)),
        ]

    monkeypatch.setattr(socket, "getaddrinfo", mixed_getaddrinfo)
    with pytest.raises(SSRFResolutionError, match="SSRF DNS REBINDING BLOCKED"):
        resolve_and_validate_target_dns("https://rebind.example.com/v1")

    def safe_getaddrinfo(host: str, port: int, proto: int = 0) -> list[tuple[object, ...]]:
        return [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("93.184.216.34", port)),
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("93.184.216.34", port)),
            (
                socket.AF_INET6,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                ("2606:2800:220:1:248:1893:25c8:1946", port, 0, 0),
            ),
        ]

    monkeypatch.setattr(socket, "getaddrinfo", safe_getaddrinfo)
    ips = resolve_and_validate_target_dns("https://public.example.com/v1")
    assert ips == ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"]


@pytest.mark.asyncio
async def test_pinned_host_transport_pins_ipv4_ipv6_sni_and_rejects_drift() -> None:
    captured: list[httpx.Request] = []
    closed = False

    class RecordingTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            captured.append(request)
            return httpx.Response(200, json={"ok": True})

        async def aclose(self) -> None:
            nonlocal closed
            closed = True

    transport_v4 = _PinnedHostTransport(
        "https",
        "api.example.com",
        8443,
        "93.184.216.34",
        inner_transport=RecordingTransport(),
    )
    async with httpx.AsyncClient(transport=transport_v4, trust_env=False) as client:
        resp = await client.get("https://api.example.com:8443/v1/items")
        assert resp.status_code == 200
        with pytest.raises(SSRFResolutionError, match="SSRF PINNING BLOCKED"):
            await client.get("https://other.example.com:8443/v1/items")
        with pytest.raises(SSRFResolutionError, match="SSRF PINNING BLOCKED"):
            await client.get("http://api.example.com:8443/v1/items")

    assert closed is True
    assert captured[0].url.host == "93.184.216.34"
    assert captured[0].url.port == 8443
    assert captured[0].headers["host"] == "api.example.com:8443"
    assert captured[0].extensions["sni_hostname"] == "api.example.com"
    assert isinstance(captured[0].extensions["sni_hostname"], str)

    captured.clear()
    transport_v6 = _PinnedHostTransport(
        "https",
        "api.example.com",
        443,
        "2606:2800:220:1:248:1893:25c8:1946",
        inner_transport=RecordingTransport(),
    )
    async with httpx.AsyncClient(transport=transport_v6, trust_env=False) as client:
        await client.get("https://api.example.com/v1/health")

    assert captured[0].url.host == "2606:2800:220:1:248:1893:25c8:1946"
    assert captured[0].headers["host"] == "api.example.com"
    assert captured[0].extensions["sni_hostname"] == "api.example.com"


@pytest.mark.asyncio
async def test_api_prober_uses_pinned_transport_automatically(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_getaddrinfo(host: str, port: int, proto: int = 0) -> list[tuple[object, ...]]:
        return [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("93.184.216.34", port))
        ]

    captured_requests: list[httpx.Request] = []
    real_async_http_transport = httpx.AsyncHTTPTransport

    async def fake_handle(self: httpx.AsyncHTTPTransport, request: httpx.Request) -> httpx.Response:
        captured_requests.append(request)
        return httpx.Response(
            200,
            headers={
                "Strict-Transport-Security": "max-age=63072000",
                "X-Content-Type-Options": "nosniff",
                "Content-Security-Policy": "default-src 'none'",
            },
        )

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    monkeypatch.setattr(real_async_http_transport, "handle_async_request", fake_handle)

    prober = APIProber(probe_discovery=False)
    findings = await prober.probe_endpoint("https://pinned.example.com/v1/ping")
    assert findings == []
    assert len(captured_requests) == 2
    for req in captured_requests:
        assert req.url.host == "93.184.216.34"
        assert req.headers["host"] == "pinned.example.com"
        assert req.extensions["sni_hostname"] == "pinned.example.com"


@pytest.mark.asyncio
async def test_dast_cors_null_cookies_cache_control_and_discovery() -> None:
    cookie_secret = "SuperSecretSessionVal998877"

    def base_headers() -> list[tuple[str, str]]:
        return [
            ("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload"),
            ("X-Content-Type-Options", "nosniff"),
            ("Content-Security-Policy", "default-src 'none'"),
            ("Server", "Gateway"),
        ]

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/openapi.json":
            return httpx.Response(
                200,
                json={"openapi": "3.1.0", "paths": {"/v1": {}}},
            )
        if request.url.path == "/docs":
            return httpx.Response(
                200,
                text="<html><div id='swagger-ui'></div></html>",
                headers={"content-type": "text/html; charset=utf-8"},
            )
        if request.url.path == "/swagger.json":
            return httpx.Response(200, json={"status": "not-swagger"})
        if request.url.path == "/graphql":
            assert request.method == "POST"
            assert "application/json" in request.headers.get("content-type", "")
            return httpx.Response(200, json={"data": {"__schema": {"types": []}}})

        headers = base_headers()
        if request.headers.get("Origin") == "null":
            headers.append(("Access-Control-Allow-Origin", "null"))
            headers.append(("Access-Control-Allow-Credentials", "true"))
        headers.append(("Set-Cookie", f"sid={cookie_secret}; Path=/"))
        headers.append(("Set-Cookie", "prefs=dark; Secure; HttpOnly; SameSite=Strict"))
        headers.append(("Set-Cookie", f"cross={cookie_secret}; HttpOnly; SameSite=None"))
        headers.append(("Cache-Control", "public, max-age=60"))
        return httpx.Response(200, json={"ok": True}, headers=headers)

    prober = APIProber(
        transport=httpx.MockTransport(handler),
        skip_dns_resolution=True,
    )
    findings = await prober.probe_endpoint("https://api.example.com/v1/profile")
    by_rule: dict[str, list[RawFinding]] = {}
    for f in findings:
        key = f.title.split("]")[0]
        by_rule.setdefault(key, []).append(f)

    assert "[DAST-CORS-003" in by_rule
    cors_null = by_rule["[DAST-CORS-003"][0]
    assert cors_null.severity == SeverityLevel.HIGH
    assert cors_null.cvss_score == 8.1
    assert cors_null.cwe_id == "CWE-942"
    assert cors_null.owasp_category == "A01:2025"

    assert len(by_rule["[DAST-COOKIE-001"]) == 2
    cookie_descs = " ".join(f.description for f in by_rule["[DAST-COOKIE-001"])
    assert "sid" in cookie_descs
    assert "cross" in cookie_descs
    assert "prefs" not in cookie_descs
    assert "SameSite=None sem Secure" in cookie_descs
    assert cookie_secret not in cookie_descs

    assert len(by_rule["[DAST-CACHE-001"]) == 1
    cache_finding = by_rule["[DAST-CACHE-001"][0]
    assert cache_finding.severity == SeverityLevel.LOW
    assert cache_finding.cwe_id == "CWE-525"
    assert cache_finding.owasp_category == "A02:2025"

    assert len(by_rule["[DAST-DISC-001"]) == 1
    disc_desc = by_rule["[DAST-DISC-001"][0].description
    assert "/openapi.json" in disc_desc
    assert "/docs" in disc_desc
    assert "/swagger.json" not in disc_desc

    assert len(by_rule["[DAST-DISC-002"]) == 1
    assert by_rule["[DAST-DISC-002"][0].cwe_id == "CWE-200"

    # Desabilitando discovery, DAST-DISC-001/002 não devem ser emitidos
    prober_no_disc = APIProber(
        transport=httpx.MockTransport(handler),
        skip_dns_resolution=True,
        probe_discovery=False,
    )
    findings_no_disc = await prober_no_disc.probe_endpoint("https://api.example.com/v1/profile")
    assert not any("DAST-DISC-" in f.title for f in findings_no_disc)


@pytest.mark.asyncio
async def test_dast_cors_null_without_credentials_and_auth_cache_control() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        headers = {
            "Strict-Transport-Security": "max-age=63072000",
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'none'",
        }
        if request.headers.get("Origin") == "null":
            headers["Access-Control-Allow-Origin"] = "null"
        if request.headers.get("Authorization", "").startswith("Bearer "):
            return httpx.Response(200, json={"admin": True}, headers=headers)
        headers["Set-Cookie"] = "anon=1; Secure; HttpOnly; SameSite=Lax"
        return httpx.Response(401, json={"detail": "auth"}, headers=headers)

    prober = APIProber(
        transport=httpx.MockTransport(handler),
        skip_dns_resolution=True,
        probe_discovery=False,
    )
    findings = await prober.probe_endpoint("https://api.example.com/v1/admin")
    titles = [f.title for f in findings]
    assert sum("DAST-CORS-002" in t for t in titles) == 1
    assert any("DAST-JWT-001" in t for t in titles)
    # 401 com Set-Cookie (sem Cache-Control) dispara DAST-CACHE-001 uma única vez (RT-08)
    assert sum("DAST-CACHE-001" in t for t in titles) == 1


@pytest.mark.asyncio
async def test_read_bounded_body_truncates_oversized_stream() -> None:
    huge_payload = b"A" * (MAX_PROBE_BODY_BYTES + 20_000)

    def giant_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=huge_payload)

    async with httpx.AsyncClient(transport=httpx.MockTransport(giant_handler)) as client:
        resp, body, truncated = await _read_bounded_body(
            client, "GET", "https://api.example.com/big"
        )

    assert resp.status_code == 200
    assert len(body) == MAX_PROBE_BODY_BYTES
    assert truncated is True


@pytest.mark.asyncio
async def test_rt01_aiter_raw_stops_streaming_on_unconsumed_async_stream() -> None:
    """RT-01: em stream real não consumido, aiter_raw() interrompe leitura após 64 KiB."""
    from collections.abc import AsyncIterator

    chunks_yielded = 0

    class CountingStream(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            nonlocal chunks_yielded
            for _ in range(10):
                chunks_yielded += 1
                yield b"Z" * 32_768

    def stream_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=CountingStream())

    async with httpx.AsyncClient(transport=httpx.MockTransport(stream_handler)) as client:
        resp, body, truncated = await _read_bounded_body(
            client, "GET", "https://api.example.com/stream"
        )

    assert resp.status_code == 200
    assert len(body) == MAX_PROBE_BODY_BYTES
    assert truncated is True
    assert chunks_yielded == 3


@pytest.mark.asyncio
async def test_rt01_compressed_body_skipped_and_header_only_not_drained(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """RT-01 / RT-13: força Accept-Encoding: identity e ignora Content-Encoding comprimido."""
    seen_accept_enc: list[str] = []

    def compressed_handler(request: httpx.Request) -> httpx.Response:
        seen_accept_enc.append(request.headers.get("accept-encoding", ""))
        return httpx.Response(
            200,
            content=b"\x1f\x8b\x08\x00fake-gzip-bomb",
            headers={"Content-Encoding": "identity, gzip"},
        )

    with caplog.at_level("WARNING", logger="secsentinel.scanners.dast.engine"):
        async with httpx.AsyncClient(transport=httpx.MockTransport(compressed_handler)) as client:
            _resp, body, truncated = await _read_bounded_body(
                client, "GET", "https://api.example.com/openapi.json"
            )
            _resp2, body2, trunc2 = await _read_bounded_body(
                client,
                "GET",
                "https://api.example.com/v1",
                read_body=False,
            )

    assert seen_accept_enc == ["identity", "identity"]
    assert body == b""
    assert truncated is True
    assert "Content-Encoding" in caplog.text
    assert body2 == b""
    assert trunc2 is False


@pytest.mark.asyncio
async def test_rt02_rt04_rt08_rt09_rt12_rt13_dast_regressions(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Regressões RT-02/04/05/08/09/12/13 em URL redaction, cookie, cache, CORS e discovery."""
    raw_secret = "tokSuperSecret123"
    target_with_secret = f"https://api.example.com/v1?api_key={raw_secret}&s=xyz#secretfrag"

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/openapi.json":
            # Versão OpenAPI inválida -> não deve disparar
            return httpx.Response(200, json={"openapi": "not-3", "paths": {}})
        if request.url.path == "/swagger.json":
            # JSON profundamente aninhado -> RecursionError tratado sem traceback (RT-05)
            return httpx.Response(200, content=(b"[" * 1500) + (b"]" * 1500))
        if request.url.path == "/docs":
            # Content-type JSON não deve disparar /docs mesmo contendo 'swagger-ui'
            return httpx.Response(200, json={"note": "swagger-ui"})
        if request.url.path == "/graphql":
            # __schema sem chaves válidas -> não deve disparar (RT-13)
            return httpx.Response(200, json={"data": {"__schema": {"unexpected": 1}}})

        headers = httpx.Headers(
            [
                ("Strict-Transport-Security", "max-age=63072000"),
                ("X-Content-Type-Options", "nosniff"),
                ("Content-Security-Policy", "default-src 'none'"),
                ("Access-Control-Allow-Origin", request.headers.get("Origin", "")),
                ("Access-Control-Allow-Credentials", "false, true"),
                ("Set-Cookie", "nameless_secret_no_eq; Path=/"),
                ("Set-Cookie", "=empty_name_secret; Path=/"),
                ("Set-Cookie", "bad\x1bname=sec; Path=/"),
                ("Set-Cookie", "flip=1; HttpOnly; SameSite=Strict; SameSite=None"),
                ("Set-Cookie", "__Secure-tok=1; HttpOnly; SameSite=Lax"),
                ("Set-Cookie", "__Host-ok=1; Secure; HttpOnly; SameSite=Strict; Path=/"),
                (
                    "Set-Cookie",
                    "__Host-bad=1; Secure; HttpOnly; SameSite=Strict; "
                    "Path=/api; Domain=example.com",
                ),
                ("Cache-Control", "no-store=invalid, x-no-store"),
            ]
        )
        return httpx.Response(302, headers=headers)

    prober = APIProber(transport=httpx.MockTransport(handler), skip_dns_resolution=True)
    with caplog.at_level("WARNING", logger="secsentinel.scanners.dast.engine"):
        findings = await prober.probe_endpoint(target_with_secret)

    # RT-02: query secret e fragment nunca vazam em file_path/description
    for f in findings:
        assert raw_secret not in (f.file_path or "")
        assert raw_secret not in f.description
        assert "#secretfrag" not in (f.file_path or "")
        assert "api_key=[REDACTED]" in (f.file_path or "")

    # RT-09: multi-token ACAC 'false, true' dispara CORS-001 e CORS-003
    titles = [f.title for f in findings]
    assert any("DAST-CORS-001" in t for t in titles)
    assert any("DAST-CORS-003" in t for t in titles)

    # RT-08: 302 com Set-Cookie + 'no-store=invalid' dispara DAST-CACHE-001
    assert sum("DAST-CACHE-001" in t for t in titles) == 1

    # RT-04 / RT-12: nameless, invalid name, last-wins SameSite=None e prefixos __Secure-/__Host-
    cookie_descs = [f.description for f in findings if "DAST-COOKIE-001" in f.title]
    assert len(cookie_descs) == 6
    joined = "\n".join(cookie_descs)
    assert "<nameless-cookie>" in joined
    assert "<invalid-cookie-name>" in joined
    assert "nameless_secret_no_eq" not in joined
    assert "empty_name_secret" not in joined
    assert "SameSite=None sem Secure" in joined
    assert "prefixo __Secure- exige Secure" in joined
    assert "prefixo __Host- exige Path=/" in joined
    assert "prefixo __Host- proíbe atributo Domain" in joined
    assert "__Host-ok" not in joined

    # RT-05 / RT-13: discovery falso-positivos ignorados sem erro
    assert not any("DAST-DISC-" in t for t in titles)


@pytest.mark.asyncio
async def test_rt07_pinned_host_transport_handles_idna_hostname() -> None:
    """RT-07: Host e SNI ASCII canônicos funcionam com domínio IDNA (bücher.example)."""
    captured: list[httpx.Request] = []

    class RecordingTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            captured.append(request)
            return httpx.Response(200)

        async def aclose(self) -> None:
            return None

    transport = _PinnedHostTransport(
        "https",
        "bücher.example.",
        443,
        "93.184.216.34",
        inner_transport=RecordingTransport(),
    )
    async with httpx.AsyncClient(transport=transport, trust_env=False) as client:
        resp = await client.get("https://bücher.example/v1")

    assert resp.status_code == 200
    assert captured[0].headers["host"] == "xn--bcher-kva.example"
    assert captured[0].extensions["sni_hostname"] == "xn--bcher-kva.example"


@pytest.mark.asyncio
async def test_rt13_discovery_logs_warning_when_truncated(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """RT-13: loga warning quando resposta de discovery excede 64 KiB."""
    giant = b'{"openapi":"3.1.0","paths":{"/a":{}},"pad":"' + (b"x" * 70_000) + b'"}'

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/openapi.json":
            return httpx.Response(200, content=giant)
        return httpx.Response(404)

    prober = APIProber(
        transport=httpx.MockTransport(handler),
        skip_dns_resolution=True,
        probe_cors_null=False,
    )
    with caplog.at_level("WARNING", logger="secsentinel.scanners.dast.engine"):
        await prober.probe_endpoint("https://api.example.com/v1")

    assert "Discovery probe response truncated" in caplog.text
