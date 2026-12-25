"""Utilitários puros (stdlib) de identificação, sanitização e extração segura em memória."""

from __future__ import annotations

import hashlib
import io
import lzma
import re
import stat
import tarfile
import unicodedata
import zipfile
import zlib
from collections.abc import Callable
from enum import StrEnum
from ipaddress import IPv6Address
from pathlib import PurePosixPath
from urllib.parse import urlsplit

from secsentinel.scanners.network import parse_http_target, parse_ip_literal
from secsentinel.scanners.sanitize import CONTROL_AND_BIDI_RE, sanitize_terminal_text


class ArtifactKind(StrEnum):
    """Tipo efetivo do artefato submetido (detectado por magic bytes ou URL)."""

    FILE = "file"
    ZIP = "zip"
    TAR_GZ = "tar_gz"
    TAR = "tar"
    URL = "url"


class ArtifactValidationError(ValueError):
    """Erro de validação de artefato submetido (tamanho, formato, criptografia ou binário)."""


class ArchiveSecurityError(ArtifactValidationError):
    """Violação de segurança em arquivo compactado (Zip-Slip, symlink, FIFO, duplicata)."""


class ArchiveBombError(ArchiveSecurityError):
    """Bomba de descompressão, excesso de membros ou cabeçalho de tamanho falsificado."""


MAX_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 MiB
MAX_EXTRACTED_BYTES = 50 * 1024 * 1024  # 50 MiB
MAX_SINGLE_FILE_BYTES = 512 * 1024  # 512 KiB
MAX_ARCHIVE_FILES = 1_000
MAX_PATH_DEPTH = 20
MAX_COMPRESSION_RATIO = 50.0
ARCHIVE_STREAM_CHUNK = 64 * 1024
_RATIO_ENFORCE_THRESHOLD_BYTES = 1_048_576  # 1 MiB
_MAX_MEMBER_PATH_LEN = 512
_MAX_ARTIFACT_NAME_LEN = 128

_ALLOWED_ZIP_COMPRESS_TYPES: frozenset[int] = frozenset({zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED})
_MEMBER_RATIO_THRESHOLD_BYTES = 65_536
_MAX_MEMBER_COMPRESSION_RATIO = 100.0
_MAX_GZIP_MEMBERS = 16
_MAX_TAR_META_HEADERS = 128
_MAX_TAR_PAX_GLOBAL_COUNT = 1
_MAX_TAR_PAX_GLOBAL_BYTES = 1024
_MAX_TAR_META_HEADER_BYTES = 16 * 1024
_MAX_TAR_META_TOTAL_BYTES = 64 * 1024
_TAR_BLOCK_SIZE = 512
_TAR_META_TYPEFLAGS: frozenset[bytes] = frozenset({b"g", b"x", b"L", b"K"})
_WINDOWS_REPARSE_ATTR = 0x0400

NESTED_ARCHIVE_EXTENSIONS: frozenset[str] = frozenset(
    {".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar"}
)

_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_ZIP_MAGICS: tuple[bytes, ...] = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
_GHA_WORKFLOW_RE = re.compile(r"(?:^|/)\.github/workflows/([^/]+\.ya?ml)$")
_GHA_ACTION_RE = re.compile(r"(?:^|/)\.github/actions/([^/]+)/(action\.ya?ml)$")

EligibleFn = Callable[[str, str, str], bool]
DecodeTextFn = Callable[[bytes, str], str | None]
MemberCallback = Callable[[str, str], None]


def compute_sha256_bytes(data: bytes) -> str:
    """Retorna o digest SHA-256 hexadecimal em minúsculas (64 caracteres)."""
    return hashlib.sha256(data).hexdigest()


def compute_url_sha256(url: str) -> str:
    """
    Canonicaliza a URL (esquema/host em minúsculas, porta padrão removida, preserva path
    e query, omite fragment) e retorna SHA-256 de `f"url:{canonical}"`.
    """
    scheme, canonical_host, port = parse_http_target(url)
    parsed = urlsplit(url.strip())
    default_port = 443 if scheme == "https" else 80
    ip_obj = parse_ip_literal(canonical_host)
    host_display = f"[{ip_obj.compressed}]" if isinstance(ip_obj, IPv6Address) else canonical_host
    port_suffix = "" if port == default_port else f":{port}"
    query_suffix = f"?{parsed.query}" if parsed.query else ""
    canonical = f"{scheme}://{host_display}{port_suffix}{parsed.path}{query_suffix}"
    return compute_sha256_bytes(f"url:{canonical}".encode())


def compute_file_dedup_key(
    raw_sha256: str,
    kind: ArtifactKind,
    safe_name: str,
    ruleset_version: str,
) -> str:
    """Chave de deduplicação vinculada a tipo, ruleset e nome (para FILE único)."""
    ctx = safe_name.lower() if kind == ArtifactKind.FILE else ""
    return compute_sha256_bytes(
        f"file:{ruleset_version}:{kind.value}:{raw_sha256.lower()}:{ctx}".encode()
    )


def compute_url_dedup_key(
    url_sha256: str,
    *,
    probe_discovery: bool,
    ruleset_version: str,
) -> str:
    """Chave de deduplicação de URL vinculada a ruleset e flag `probe_discovery`."""
    return compute_sha256_bytes(
        f"url:{ruleset_version}:{url_sha256.lower()}:discovery={int(probe_discovery)}".encode()
    )


def _truncate_preserving_ext(name: str, max_len: int) -> str:
    if len(name) <= max_len:
        return name.rstrip(" .")
    ext = PurePosixPath(name).suffix
    if 1 <= len(ext) <= 16 and len(ext) < max_len:
        stem = name[: -len(ext)]
        max_stem = max_len - len(ext)
        return f"{stem[:max_stem]}{ext}".rstrip(" .")
    return name[:max_len].rstrip(" .")


def sanitize_artifact_name(raw_name: str | None) -> str:
    """
    Sanitiza nome do artefato sem sufixo `...[truncated]`, preservando sufixos seguros
    de GitHub Actions (`.github/workflows/*.yml` e `.github/actions/*/action.yml`) e a
    extensão ao truncar dentro de 128 caracteres.
    """
    if not raw_name:
        return "artifact"
    normalized = raw_name.replace("\\", "/").rstrip("/")
    cleaned_full = sanitize_terminal_text(normalized, max_len=None, single_line=True)

    wf_match = _GHA_WORKFLOW_RE.search(cleaned_full)
    if wf_match is not None:
        wf_name = wf_match.group(1).strip().rstrip(" .")
        if wf_name and not all(ch == "." for ch in wf_name):
            prefix = ".github/workflows/"
            safe_wf = _truncate_preserving_ext(wf_name, _MAX_ARTIFACT_NAME_LEN - len(prefix))
            if safe_wf and not all(ch == "." for ch in safe_wf):
                return f"{prefix}{safe_wf}"

    act_match = _GHA_ACTION_RE.search(cleaned_full)
    if act_match is not None:
        action_dir = act_match.group(1).strip().rstrip(" .")
        action_file = act_match.group(2)
        if action_dir and not all(ch == "." for ch in action_dir):
            prefix = ".github/actions/"
            suffix = f"/{action_file}"
            max_dir = _MAX_ARTIFACT_NAME_LEN - len(prefix) - len(suffix)
            safe_dir = action_dir[:max_dir].rstrip(" .")
            if safe_dir and not all(ch == "." for ch in safe_dir):
                return f"{prefix}{safe_dir}{suffix}"

    base = cleaned_full.rsplit("/", 1)[-1].strip().rstrip(" .")
    if not base or all(ch == "." for ch in base):
        return "artifact"
    truncated = _truncate_preserving_ext(base, _MAX_ARTIFACT_NAME_LEN)
    if not truncated or all(ch == "." for ch in truncated):
        return "artifact"
    return truncated


def _validate_member_path_parts(raw_path: str) -> list[str]:
    if not raw_path or "\x00" in raw_path:
        raise ArchiveSecurityError("Membro do arquivo compactado possui caminho vazio ou NUL.")
    if CONTROL_AND_BIDI_RE.search(raw_path) is not None:
        raise ArchiveSecurityError(
            "Membro do arquivo compactado contém caracteres de controle ou bidi."
        )
    if len(raw_path) > _MAX_MEMBER_PATH_LEN:
        raise ArchiveSecurityError("Caminho de membro excede o limite de 512 caracteres.")
    if raw_path.startswith(("/", "\\")) or "\\" in raw_path:
        raise ArchiveSecurityError("Caminho absoluto ou separador '\\' não permitido no arquivo.")
    if _WINDOWS_DRIVE_RE.match(raw_path):
        raise ArchiveSecurityError("Prefixo de unidade Windows não permitido no arquivo.")

    parts: list[str] = []
    for segment in raw_path.split("/"):
        if segment == "..":
            raise ArchiveSecurityError("Path traversal ('..') detectado no arquivo compactado.")
        if not segment or segment == ".":
            continue
        if ":" in segment:
            raise ArchiveSecurityError("Caractere ':' não permitido em nome de membro.")
        if segment.endswith((" ", ".")):
            raise ArchiveSecurityError("Nome de membro não pode terminar com espaço ou ponto.")
        parts.append(segment)

    if len(parts) > MAX_PATH_DEPTH:
        raise ArchiveSecurityError(
            f"Profundidade de diretório excede o limite de {MAX_PATH_DEPTH} níveis."
        )
    return parts


def sanitize_member_path(raw_path: str) -> str:
    """Valida e normaliza o caminho relativo POSIX de um membro de arquivo compactado."""
    parts = _validate_member_path_parts(raw_path)
    if not parts:
        raise ArchiveSecurityError("Caminho de membro inválido ou vazio após normalização.")
    return "/".join(parts)


def _normalize_dedup_member_key(norm_path: str) -> str:
    return unicodedata.normalize("NFC", norm_path).casefold()


def _is_valid_tar_header(block: bytes) -> bool:
    if len(block) != _TAR_BLOCK_SIZE:
        return False
    if block[257:263] not in (b"ustar\x00", b"ustar "):
        return False
    raw_chk = block[148:156].strip(b"\x00 ")
    if not raw_chk or any(not (0x30 <= b <= 0x37) for b in raw_chk):
        return False
    expected = int(raw_chk, 8)
    unsigned_sum = sum(block[:148]) + (8 * 32) + sum(block[156:])
    signed_sum = (
        sum(b if b < 128 else b - 256 for b in block[:148])
        + (8 * 32)
        + sum(b if b < 128 else b - 256 for b in block[156:])
    )
    return expected == unsigned_sum or expected == signed_sum


def _parse_tar_size(field: bytes) -> int:
    if len(field) != 12:
        raise ArchiveBombError("Campo de tamanho TAR inválido.")
    if field[0] & 0x80:
        if field[0] & 0x40:
            raise ArchiveBombError("Tamanho TAR base-256 negativo não é permitido.")
        return ((field[0] & 0x7F) << 88) | int.from_bytes(field[1:], "big", signed=False)
    raw = field.strip(b"\x00 ")
    if not raw:
        return 0
    if any(not (0x30 <= b <= 0x37) for b in raw):
        raise ArchiveBombError("Tamanho TAR octal inválido.")
    return int(raw, 8)


def _validate_tar_headers_bounded(tar_bytes: bytes) -> None:
    """Walk zero-copy de blocos de 512 bytes antes do `tarfile.open()` (anti-DoS de metadados)."""
    view = memoryview(tar_bytes)
    total_len = len(view)
    zero_block = b"\x00" * _TAR_BLOCK_SIZE
    offset = 0
    zero_blocks = 0
    meta_count = 0
    meta_total_bytes = 0
    pax_global_count = 0
    member_count = 0

    while offset < total_len:
        if offset + _TAR_BLOCK_SIZE > total_len:
            raise ArtifactValidationError("Cabeçalho TAR truncado ou inválido.")
        block = bytes(view[offset : offset + _TAR_BLOCK_SIZE])
        if block == zero_block:
            zero_blocks += 1
            offset += _TAR_BLOCK_SIZE
            if zero_blocks >= 2:
                break
            continue
        zero_blocks = 0

        if not _is_valid_tar_header(block):
            raise ArtifactValidationError("Cabeçalho TAR inválido ou checksum incorreto.")

        size = _parse_tar_size(block[124:136])
        if size < 0 or size > MAX_EXTRACTED_BYTES:
            raise ArchiveBombError("Tamanho declarado em cabeçalho TAR excede o limite.")

        typeflag = block[156:157]
        if typeflag == b"S":
            raise ArchiveSecurityError("Arquivo TAR GNU sparse não é suportado.")

        padded = ((size + _TAR_BLOCK_SIZE - 1) // _TAR_BLOCK_SIZE) * _TAR_BLOCK_SIZE
        data_end = offset + _TAR_BLOCK_SIZE + padded
        if data_end > total_len:
            raise ArtifactValidationError("Entrada TAR truncada ou fora dos limites do arquivo.")

        if typeflag in _TAR_META_TYPEFLAGS:
            meta_count += 1
            meta_total_bytes += size
            if size > _MAX_TAR_META_HEADER_BYTES:
                raise ArchiveBombError("Cabeçalho de metadados TAR excede o limite por entrada.")
            if (
                meta_count > _MAX_TAR_META_HEADERS
                or meta_total_bytes > _MAX_TAR_META_TOTAL_BYTES
            ):
                raise ArchiveBombError("Excesso de cabeçalhos de metadados TAR.")
            if typeflag == b"g":
                pax_global_count += 1
                if (
                    pax_global_count > _MAX_TAR_PAX_GLOBAL_COUNT
                    or size > _MAX_TAR_PAX_GLOBAL_BYTES
                ):
                    raise ArchiveBombError("Cabeçalho PAX global TAR excede o limite seguro.")
        else:
            member_count += 1
            if member_count > MAX_ARCHIVE_FILES:
                raise ArchiveBombError(
                    f"Arquivo TAR excede o limite máximo de {MAX_ARCHIVE_FILES} membros."
                )

        offset = data_end


def detect_artifact_kind(data: bytes, filename: str = "") -> ArtifactKind:
    """Identifica o tipo do artefato priorizando magic bytes e checksum TAR ustar."""
    _ = filename
    if data[:4] in _ZIP_MAGICS:
        return ArtifactKind.ZIP
    if data[:2] == b"\x1f\x8b":
        return ArtifactKind.TAR_GZ
    if _is_valid_tar_header(data[:_TAR_BLOCK_SIZE]):
        return ArtifactKind.TAR
    return ArtifactKind.FILE


def _check_compression_ratio(total_extracted: int, compressed_size: int) -> None:
    if total_extracted > MAX_EXTRACTED_BYTES:
        raise ArchiveBombError(
            f"Tamanho extraído excede o limite máximo de {MAX_EXTRACTED_BYTES} bytes."
        )
    if (
        total_extracted > _RATIO_ENFORCE_THRESHOLD_BYTES
        and (total_extracted / compressed_size) > MAX_COMPRESSION_RATIO
    ):
        raise ArchiveBombError(
            f"Taxa de compressão excede o limite seguro ({MAX_COMPRESSION_RATIO:.0f}:1)."
        )


def _check_member_gzip_ratio(member_out: int, consumed_bytes: int) -> None:
    if member_out > _MEMBER_RATIO_THRESHOLD_BYTES and (
        consumed_bytes <= 0 or (member_out / consumed_bytes) > _MAX_MEMBER_COMPRESSION_RATIO
    ):
        raise ArchiveBombError("Taxa de compressão de membro gzip excede o limite seguro.")


def _decompress_gzip_bounded(data: bytes) -> bytes:
    compressed_size = max(len(data), 1)
    remaining = memoryview(data)
    tar_buf = bytearray()
    gzip_members = 0

    try:
        while len(remaining) > 0:
            if len(remaining) < 2 or bytes(remaining[:2]) != b"\x1f\x8b":
                raise ArtifactValidationError(
                    "Dados residuais não-gzip detectados após membro gzip."
                )
            gzip_members += 1
            if gzip_members > _MAX_GZIP_MEMBERS:
                raise ArchiveBombError(
                    f"Arquivo gzip excede o limite de {_MAX_GZIP_MEMBERS} membros concatenados."
                )

            decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
            member_out = 0
            pending = b""
            feed_pos = 0
            total_feed = len(remaining)

            while not decomp.eof:
                if pending:
                    src = pending
                    pending = b""
                elif feed_pos < total_feed:
                    end = min(feed_pos + ARCHIVE_STREAM_CHUNK, total_feed)
                    src = bytes(remaining[feed_pos:end])
                    feed_pos = end
                else:
                    raise ArtifactValidationError("Arquivo gzip truncado ou corrompido.")

                chunk = decomp.decompress(src, ARCHIVE_STREAM_CHUNK)
                if decomp.unconsumed_tail:
                    pending = decomp.unconsumed_tail
                if chunk:
                    member_out += len(chunk)
                    _check_compression_ratio(len(tar_buf) + len(chunk), compressed_size)
                    consumed_so_far = feed_pos - len(pending) - len(decomp.unused_data)
                    _check_member_gzip_ratio(member_out, consumed_so_far)
                    tar_buf.extend(chunk)

            tail = decomp.flush()
            consumed_exact = feed_pos - len(pending) - len(decomp.unused_data)
            if tail:
                member_out += len(tail)
                _check_compression_ratio(len(tar_buf) + len(tail), compressed_size)
                _check_member_gzip_ratio(member_out, consumed_exact)
                tar_buf.extend(tail)

            if consumed_exact <= 0 or consumed_exact > total_feed:
                raise ArtifactValidationError("Arquivo gzip inválido ou sem progresso.")
            remaining = remaining[consumed_exact:]
    except ArtifactValidationError:
        raise
    except (zlib.error, EOFError, OSError, ValueError) as exc:
        raise ArtifactValidationError("Arquivo gzip corrompido ou inválido.") from exc

    return bytes(tar_buf)


def _consume_zip_members(
    data: bytes,
    is_eligible_fn: EligibleFn,
    decode_text_fn: DecodeTextFn,
    on_member: MemberCallback,
) -> tuple[int, int]:
    compressed_size = max(len(data), 1)
    sum_declared_size = 0
    total_extracted = 0
    seen_paths: set[str] = set()
    scanned_count = 0
    skipped_count = 0

    try:
        with zipfile.ZipFile(io.BytesIO(data), mode="r") as zf:
            infos = zf.infolist()
            if len(infos) > MAX_ARCHIVE_FILES:
                raise ArchiveBombError(
                    f"Arquivo ZIP excede o limite máximo de {MAX_ARCHIVE_FILES} membros."
                )

            for info in infos:
                if info.flag_bits & 0x41:
                    raise ArtifactValidationError(
                        "Arquivo ZIP criptografado não é suportado para análise."
                    )
                if info.compress_type not in _ALLOWED_ZIP_COMPRESS_TYPES:
                    raise ArtifactValidationError(
                        "Método de compressão ZIP não suportado (permitidos: STORE/DEFLATE)."
                    )
                if info.external_attr & _WINDOWS_REPARSE_ATTR:
                    raise ArchiveSecurityError(
                        "Arquivo ZIP contém atributo de reparse point inseguro."
                    )

                unix_mode = info.external_attr >> 16
                if unix_mode and (
                    stat.S_ISLNK(unix_mode)
                    or stat.S_ISFIFO(unix_mode)
                    or stat.S_ISBLK(unix_mode)
                    or stat.S_ISCHR(unix_mode)
                    or stat.S_ISSOCK(unix_mode)
                ):
                    raise ArchiveSecurityError(
                        "Arquivo ZIP contém entrada insegura (symlink, FIFO ou dispositivo)."
                    )

                if info.is_dir():
                    _validate_member_path_parts(info.filename)
                    continue

                norm_path = sanitize_member_path(info.filename)
                dedup_path = _normalize_dedup_member_key(norm_path)
                if dedup_path in seen_paths:
                    raise ArchiveSecurityError(
                        "Arquivo ZIP contém caminhos duplicados após normalização."
                    )
                seen_paths.add(dedup_path)

                if info.file_size < 0 or info.compress_size < 0:
                    raise ArchiveBombError("Tamanho declarado inválido em membro ZIP.")
                if info.file_size > 0 and info.compress_size == 0:
                    raise ArchiveBombError("Cabeçalho ZIP inválido (compress_size zero).")
                sum_declared_size += info.file_size
                if (
                    info.file_size > MAX_EXTRACTED_BYTES
                    or sum_declared_size > MAX_EXTRACTED_BYTES
                ):
                    raise ArchiveBombError(
                        f"Tamanho declarado do ZIP excede o limite de {MAX_EXTRACTED_BYTES} bytes."
                    )

                pure = PurePosixPath(norm_path)
                file_name = pure.name
                suffix = pure.suffix
                if (
                    suffix.lower() in NESTED_ARCHIVE_EXTENSIONS
                    or not is_eligible_fn(file_name, suffix, norm_path)
                    or info.file_size > MAX_SINGLE_FILE_BYTES
                ):
                    skipped_count += 1
                    continue

                member_buf = bytearray()
                with zf.open(info, "r") as stream:
                    while True:
                        chunk = stream.read(ARCHIVE_STREAM_CHUNK)
                        if not chunk:
                            break
                        total_extracted += len(chunk)
                        _check_compression_ratio(total_extracted, compressed_size)
                        member_len = len(member_buf) + len(chunk)
                        if member_len > MAX_SINGLE_FILE_BYTES:
                            raise ArchiveBombError(
                                "Membro ZIP excedeu o limite por arquivo durante descompressão."
                            )
                        if member_len > info.file_size:
                            raise ArchiveBombError(
                                "Tamanho real do membro ZIP excede o cabeçalho declarado."
                            )
                        if (
                            member_len > _MEMBER_RATIO_THRESHOLD_BYTES
                            and info.compress_size > 0
                            and (member_len / info.compress_size) > _MAX_MEMBER_COMPRESSION_RATIO
                        ):
                            raise ArchiveBombError(
                                "Taxa de compressão de membro ZIP excede o limite seguro."
                            )
                        member_buf.extend(chunk)

                decoded = decode_text_fn(bytes(member_buf), norm_path)
                member_buf.clear()
                if decoded is None:
                    skipped_count += 1
                    continue
                on_member(norm_path, decoded)
                scanned_count += 1
    except ArtifactValidationError:
        raise
    except (
        zipfile.BadZipFile,
        zipfile.LargeZipFile,
        zlib.error,
        lzma.LZMAError,
        EOFError,
        OSError,
        ValueError,
        RuntimeError,
    ) as exc:
        raise ArtifactValidationError("Arquivo ZIP corrompido ou inválido.") from exc

    return scanned_count, skipped_count


def _consume_tar_members(
    data: bytes,
    kind: ArtifactKind,
    is_eligible_fn: EligibleFn,
    decode_text_fn: DecodeTextFn,
    on_member: MemberCallback,
) -> tuple[int, int]:
    tar_bytes = _decompress_gzip_bounded(data) if kind == ArtifactKind.TAR_GZ else data
    _validate_tar_headers_bounded(tar_bytes)

    sum_declared_size = 0
    total_extracted = 0
    member_count = 0
    seen_paths: set[str] = set()
    scanned_count = 0
    skipped_count = 0

    try:
        with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as tf:
            for member in tf:
                member_count += 1
                if member_count > MAX_ARCHIVE_FILES:
                    raise ArchiveBombError(
                        f"Arquivo TAR excede o limite máximo de {MAX_ARCHIVE_FILES} membros."
                    )

                if member.issparse():
                    raise ArchiveSecurityError("Arquivo TAR GNU sparse não é suportado.")
                if member.issym() or member.islnk() or member.isdev() or member.isfifo():
                    raise ArchiveSecurityError(
                        "Arquivo TAR contém entrada insegura "
                        "(symlink, hardlink, FIFO ou dispositivo)."
                    )

                if member.isdir():
                    _validate_member_path_parts(member.name)
                    continue

                if not member.isfile():
                    raise ArchiveSecurityError(
                        "Arquivo TAR contém tipo de entrada especial não suportado."
                    )

                norm_path = sanitize_member_path(member.name)
                dedup_path = _normalize_dedup_member_key(norm_path)
                if dedup_path in seen_paths:
                    raise ArchiveSecurityError(
                        "Arquivo TAR contém caminhos duplicados após normalização."
                    )
                seen_paths.add(dedup_path)

                if member.size < 0:
                    raise ArchiveBombError("Tamanho declarado inválido em membro TAR.")
                sum_declared_size += member.size
                if (
                    member.size > MAX_EXTRACTED_BYTES
                    or sum_declared_size > MAX_EXTRACTED_BYTES
                ):
                    raise ArchiveBombError(
                        f"Tamanho declarado do TAR excede o limite de {MAX_EXTRACTED_BYTES} bytes."
                    )

                pure = PurePosixPath(norm_path)
                file_name = pure.name
                suffix = pure.suffix
                if (
                    suffix.lower() in NESTED_ARCHIVE_EXTENSIONS
                    or not is_eligible_fn(file_name, suffix, norm_path)
                    or member.size > MAX_SINGLE_FILE_BYTES
                ):
                    skipped_count += 1
                    continue

                stream = tf.extractfile(member)
                if stream is None:
                    skipped_count += 1
                    continue

                member_buf = bytearray()
                with stream:
                    while True:
                        chunk = stream.read(ARCHIVE_STREAM_CHUNK)
                        if not chunk:
                            break
                        total_extracted += len(chunk)
                        if total_extracted > MAX_EXTRACTED_BYTES:
                            raise ArchiveBombError(
                                f"Tamanho extraído excede o limite de {MAX_EXTRACTED_BYTES} bytes."
                            )
                        if len(member_buf) + len(chunk) > MAX_SINGLE_FILE_BYTES:
                            raise ArchiveBombError(
                                "Membro TAR excedeu o limite por arquivo durante leitura."
                            )
                        member_buf.extend(chunk)

                decoded = decode_text_fn(bytes(member_buf), norm_path)
                member_buf.clear()
                if decoded is None:
                    skipped_count += 1
                    continue
                on_member(norm_path, decoded)
                scanned_count += 1
    except ArtifactValidationError:
        raise
    except (tarfile.TarError, EOFError, OSError, ValueError) as exc:
        raise ArtifactValidationError("Arquivo TAR inválido ou corrompido.") from exc

    return scanned_count, skipped_count


def consume_safe_archive_members(
    data: bytes,
    kind: ArtifactKind,
    *,
    is_eligible_fn: EligibleFn,
    decode_text_fn: DecodeTextFn,
    on_member: MemberCallback,
) -> tuple[int, int]:
    """
    Processa membros textuais elegíveis em streaming 100% em memória (`io.BytesIO`),
    liberando cada membro imediatamente após `on_member(rel_posix, decoded)`.
    Retorna `(arquivos_analisados, arquivos_ignorados)`.
    """
    if kind == ArtifactKind.ZIP:
        return _consume_zip_members(data, is_eligible_fn, decode_text_fn, on_member)
    if kind in (ArtifactKind.TAR_GZ, ArtifactKind.TAR):
        return _consume_tar_members(data, kind, is_eligible_fn, decode_text_fn, on_member)
    raise ArtifactValidationError(f"Tipo de artefato não é um arquivo compactado: {kind.value}.")


def iter_safe_archive_members(
    data: bytes,
    kind: ArtifactKind,
    *,
    is_eligible_fn: EligibleFn,
    decode_text_fn: DecodeTextFn,
) -> tuple[list[tuple[str, str]], int]:
    """Wrapper retrocompatível que acumula membros sobre `consume_safe_archive_members`."""
    extracted: list[tuple[str, str]] = []
    _scanned, skipped = consume_safe_archive_members(
        data,
        kind,
        is_eligible_fn=is_eligible_fn,
        decode_text_fn=decode_text_fn,
        on_member=lambda path, text: extracted.append((path, text)),
    )
    return extracted, skipped
