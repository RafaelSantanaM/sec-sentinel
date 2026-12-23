import re
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network, ip_address, ip_network
from urllib.parse import parse_qsl, urlsplit

from secsentinel.scanners.sanitize import sanitize_terminal_text

BLOCKED_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata.google.internal",
        "metadata.goog",
    }
)

BLOCKED_HOSTNAME_SUFFIXES: tuple[str, ...] = (
    ".internal",
    ".localhost",
    ".local",
)

CGNAT_NETWORK = ip_network("100.64.0.0/10")
_NAT64_WELL_KNOWN = ip_network("64:ff9b::/96")
_EXTRA_FORBIDDEN_NETS: tuple[IPv4Network | IPv6Network, ...] = (
    ip_network("fec0::/10"),
    ip_network("64:ff9b:1::/48"),
    CGNAT_NETWORK,
)

# Quantificadores lineares sem backtracking aninhado (anti-ReDoS).
_NUMERIC_OR_HEX_LABEL_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]+|[0-9]+)$")


def _has_control_or_whitespace(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in value)


def _redact_query_string(raw_query: str) -> str:
    if not raw_query:
        return ""
    pairs = parse_qsl(raw_query, keep_blank_values=True)
    if not pairs:
        return "[REDACTED]"
    redacted_parts = [
        f"{sanitize_terminal_text(key, max_len=64, single_line=True)}=[REDACTED]"
        for key, _ in pairs
    ]
    return "&".join(redacted_parts)


def _strip_userinfo_from_fallback(raw_url: str) -> str:
    without_fragment = raw_url.split("#", 1)[0]
    base, has_query, raw_query = without_fragment.partition("?")
    sep_idx = base.find("://")
    if sep_idx >= 0:
        after_scheme = base[sep_idx + 3 :]
        slash_idx = after_scheme.find("/")
        if slash_idx >= 0:
            authority = after_scheme[:slash_idx]
            rest = after_scheme[slash_idx:]
        else:
            authority = after_scheme
            rest = ""
        if "@" in authority:
            authority = authority.rsplit("@", 1)[1]
        base = f"{base[: sep_idx + 3]}{authority}{rest}"
    if has_query:
        return f"{base}?{_redact_query_string(raw_query)}"
    return base


def sanitize_url_for_output(raw_url: str) -> str:
    """
    Sanitiza URLs para achados, logs e saída CLI:
    remove userinfo (username/password) e `#fragment`, mascara valores de todos os
    parâmetros de query (preservando chaves) e elimina sequências ANSI/controle.
    """
    cleaned = raw_url.strip()
    if not cleaned:
        return ""

    if _has_control_or_whitespace(cleaned) or "\\" in cleaned:
        return sanitize_terminal_text(
            _strip_userinfo_from_fallback(cleaned), max_len=300, single_line=True
        )

    try:
        parts = urlsplit(cleaned)
    except ValueError:
        return sanitize_terminal_text(
            _strip_userinfo_from_fallback(cleaned), max_len=300, single_line=True
        )

    scheme = parts.scheme.lower()
    if not scheme or not parts.netloc:
        return sanitize_terminal_text(
            _strip_userinfo_from_fallback(cleaned), max_len=300, single_line=True
        )

    hostname = parts.hostname or ""
    if not hostname:
        return sanitize_terminal_text(
            _strip_userinfo_from_fallback(cleaned), max_len=300, single_line=True
        )

    ip_obj = parse_ip_literal(hostname)
    host_display = f"[{ip_obj.compressed}]" if isinstance(ip_obj, IPv6Address) else hostname
    port_display = ""
    try:
        if parts.port is not None:
            port_display = f":{parts.port}"
    except ValueError:
        port_display = ""

    safe_path = sanitize_terminal_text(parts.path, max_len=2000, single_line=True)
    safe_host = sanitize_terminal_text(host_display, max_len=255, single_line=True)
    safe_url = f"{scheme}://{safe_host}{port_display}{safe_path}"
    if parts.query:
        safe_url = f"{safe_url}?{_redact_query_string(parts.query)}"
    return sanitize_terminal_text(safe_url, single_line=True)


def parse_ip_literal(hostname: str) -> IPv4Address | IPv6Address | None:
    """Converte um hostname em IPv4/IPv6 literal, removendo colchetes de IPv6."""
    cleaned = hostname.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    if not cleaned:
        return None
    try:
        return ip_address(cleaned)
    except ValueError:
        return None


def _validate_authority_port(netloc: str, scheme: str) -> int:
    default_port = 443 if scheme == "https" else 80
    if netloc.startswith("["):
        close_idx = netloc.find("]")
        if close_idx < 0:
            raise ValueError("URL alvo contém endereço IPv6 inválido.")
        remainder = netloc[close_idx + 1 :]
        if not remainder:
            return default_port
        if not remainder.startswith(":"):
            raise ValueError("Porta inválida na URL alvo.")
        port_str = remainder[1:]
    elif ":" in netloc:
        host_part, port_str = netloc.rsplit(":", 1)
        if ":" in host_part:
            raise ValueError("Porta inválida na URL alvo.")
    else:
        return default_port

    if not port_str or not port_str.isascii() or not port_str.isdigit():
        raise ValueError("Porta inválida na URL alvo.")
    port_val = int(port_str)
    if not (1 <= port_val <= 65535):
        raise ValueError("Porta inválida na URL alvo (deve estar entre 1 e 65535).")
    return port_val


def is_forbidden_ip(ip_obj: IPv4Address | IPv6Address) -> bool:
    """
    Retorna True para endereços IP proibidos em requisições de saída (anti-SSRF).
    Inspeciona recursivamente IPv6 embutidos (IPv4-mapped, 6to4, Teredo e NAT64
    `64:ff9b::/96`) e bloqueia `fec0::/10`, `64:ff9b:1::/48`, CGNAT `100.64.0.0/10`,
    loopback, privado, link-local, site-local, multicast, reservado, não especificado
    e qualquer IP não global.
    """
    if isinstance(ip_obj, IPv6Address):
        if ip_obj.ipv4_mapped is not None and is_forbidden_ip(ip_obj.ipv4_mapped):
            return True
        if ip_obj.sixtofour is not None and is_forbidden_ip(ip_obj.sixtofour):
            return True
        if ip_obj.teredo is not None:
            teredo_server, teredo_client = ip_obj.teredo
            if is_forbidden_ip(teredo_server) or is_forbidden_ip(teredo_client):
                return True
        if ip_obj in _NAT64_WELL_KNOWN:
            embedded_v4 = IPv4Address(int(ip_obj) & 0xFFFFFFFF)
            if is_forbidden_ip(embedded_v4):
                return True
        if ip_obj.is_site_local:
            return True

    for net in _EXTRA_FORBIDDEN_NETS:
        if isinstance(ip_obj, IPv4Address) and isinstance(net, IPv4Network) and ip_obj in net:
            return True
        if isinstance(ip_obj, IPv6Address) and isinstance(net, IPv6Network) and ip_obj in net:
            return True

    return (
        ip_obj.is_loopback
        or ip_obj.is_private
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
        or not ip_obj.is_global
    )


def is_forbidden_hostname(hostname: str) -> bool:
    """
    Normaliza o hostname (strip, trailing dot e lowercase) e bloqueia nomes vazios,
    hostnames locais/metadata conhecidos e sufixos internos (.internal/.localhost/.local).
    """
    clean = hostname.strip().rstrip(".").lower()
    if not clean:
        return True
    if clean in BLOCKED_HOSTNAMES:
        return True
    return clean.endswith(BLOCKED_HOSTNAME_SUFFIXES)


def canonicalize_hostname(hostname: str) -> str:
    """
    Normaliza um hostname ou IP literal para forma ASCII canônica sem trailing dot:
    - Rejeita `%` (zone ID) e múltiplos trailing dots (`..`).
    - Rejeita notações IPv4 não canônicas (octal/hex/decimal/curta).
    - Aplica IDNA em hostnames não-IP em lowercase.
    """
    raw_host = hostname.strip()
    if raw_host.startswith("[") and raw_host.endswith("]"):
        raw_host = raw_host[1:-1]
    if not raw_host:
        raise ValueError("A URL alvo deve conter um hostname válido.")
    if "%" in raw_host:
        raise ValueError("SSRF BLOCKED: zone IDs de IPv6 não são permitidos.")
    if raw_host.endswith(".."):
        raise ValueError("A URL alvo contém trailing dots inválidos no hostname.")

    host = raw_host[:-1] if raw_host.endswith(".") else raw_host
    if not host:
        raise ValueError("A URL alvo deve conter um hostname válido.")

    ip_obj = parse_ip_literal(host)
    if isinstance(ip_obj, IPv6Address):
        return ip_obj.compressed

    labels = host.split(".")
    if all(_NUMERIC_OR_HEX_LABEL_RE.fullmatch(lbl) for lbl in labels) or (
        _NUMERIC_OR_HEX_LABEL_RE.fullmatch(labels[-1])
    ):
        try:
            ipv4 = IPv4Address(host)
        except ValueError as exc:
            raise ValueError(
                "SSRF BLOCKED: notação de IP não canônica não é permitida."
            ) from exc
        if str(ipv4) != host:
            raise ValueError("SSRF BLOCKED: notação de IP não canônica não é permitida.")
        return ipv4.compressed

    try:
        canonical = host.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("Hostname inválido na URL alvo.") from exc

    if not canonical or _has_control_or_whitespace(canonical) or canonical.endswith("."):
        raise ValueError("Hostname inválido na URL alvo.")
    return canonical


def parse_http_target(target_url: str) -> tuple[str, str, int]:
    """Extrai e valida (scheme, canonical_host, port) com gate pré-parse anti-SSRF."""
    cleaned = target_url.strip()
    if not cleaned:
        raise ValueError("URL alvo ausente.")
    if "\\" in cleaned or _has_control_or_whitespace(cleaned):
        raise ValueError("URL alvo contém caracteres inválidos ou de controle.")

    try:
        parsed = urlsplit(cleaned)
    except ValueError as exc:
        raise ValueError("URL alvo malformada.") from exc

    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError("Esquema de URL inválido. Apenas http:// e https:// são permitidos.")

    if not parsed.netloc:
        raise ValueError("A URL alvo deve conter um hostname válido.")

    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError(
            "Credenciais na URL (userinfo) não são permitidas; "
            "utilize cabeçalhos HTTP ou variáveis de ambiente."
        )

    port = _validate_authority_port(parsed.netloc, scheme)
    raw_hostname = (parsed.hostname or "").strip()
    if not raw_hostname:
        raise ValueError("A URL alvo deve conter um hostname válido.")

    canonical_host = canonicalize_hostname(raw_hostname)
    return scheme, canonical_host, port
