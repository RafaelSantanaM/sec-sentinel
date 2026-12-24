from __future__ import annotations

import errno
import hashlib
import hmac
import json
import logging
import math
import os
import re
import secrets
import stat
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from secsentinel.scanners.sanitize import sanitize_terminal_text

logger = logging.getLogger(__name__)

SNAPSHOT_SCHEMA_VERSION = 1
SNAPSHOT_FILENAME = "threat-intel-snapshot.json"
MAX_SNAPSHOT_BYTES = 16 * 1024 * 1024
MAX_KEV_ENTRIES = 25_000
MAX_EPSS_ENTRIES = 50_000
MAX_SOURCES = 10
MAX_TEXT_LEN = 128

CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_ROOT_KEYS: frozenset[str] = frozenset({"metadata", "kev", "epss"})
_META_KEYS: frozenset[str] = frozenset(
    {"schema_version", "updated_at", "cisa_kev_count", "epss_count", "sources", "sha256"}
)
_KEV_KEYS: frozenset[str] = frozenset(
    {"cve_id", "vendor", "product", "date_added", "due_date", "known_ransomware_use"}
)
_EPSS_KEYS: frozenset[str] = frozenset({"cve_id", "epss", "percentile", "date"})
_WINDOWS_REPARSE_POINT_ATTR = int(getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))
_POSIX_DIR_FD_SUPPORTED = (
    os.open in os.supports_dir_fd
    and os.rename in os.supports_dir_fd
    and os.unlink in os.supports_dir_fd
    and os.lstat in os.supports_dir_fd
    and hasattr(os, "O_NOFOLLOW")
    and hasattr(os, "O_DIRECTORY")
)


class ThreatIntelStoreError(Exception):
    """Levantada quando o snapshot local de threat intelligence falha validação ou I/O seguro."""


@dataclass(frozen=True, slots=True)
class KEVEntry:
    """Entrada normalizada do catálogo oficial CISA Known Exploited Vulnerabilities (KEV)."""

    cve_id: str
    vendor: str
    product: str
    date_added: str
    due_date: str | None = None
    known_ransomware_use: bool = False


@dataclass(frozen=True, slots=True)
class EPSSEntry:
    """Entrada normalizada da API oficial FIRST Exploit Prediction Scoring System (EPSS)."""

    cve_id: str
    epss: float
    percentile: float | None = None
    date: str | None = None


@dataclass(frozen=True, slots=True)
class SnapshotMetadata:
    """Metadados auditáveis e digest canônico SHA-256 do snapshot local."""

    schema_version: int
    updated_at: str
    cisa_kev_count: int
    epss_count: int
    sources: tuple[str, ...]
    sha256: str


@dataclass(frozen=True, slots=True)
class ThreatIntelSnapshot:
    """Snapshot offline verificado contendo índices CISA KEV e FIRST EPSS por CVE."""

    metadata: SnapshotMetadata
    kev_by_cve: dict[str, KEVEntry]
    epss_by_cve: dict[str, EPSSEntry]

    def is_stale(self, max_age_hours: int = 48, *, now: datetime | None = None) -> bool:
        """
        Indica se o snapshot expirou em relação a `max_age_hours` (comparação UTC).
        Timestamps inválidos, naive ou no futuro são tratados conservadoramente como stale.
        """
        if (
            isinstance(max_age_hours, bool)
            or not isinstance(max_age_hours, int)
            or max_age_hours < 0
        ):
            return True

        updated_dt = _parse_utc_timestamp(self.metadata.updated_at)
        if updated_dt is None:
            return True

        if now is None:
            ref_now = datetime.now(UTC)
        elif now.tzinfo is None or now.utcoffset() is None:
            ref_now = now.replace(tzinfo=UTC)
        else:
            ref_now = now.astimezone(UTC)

        if updated_dt > ref_now:
            return True

        try:
            max_age = timedelta(hours=max_age_hours)
        except OverflowError:
            return True

        return (ref_now - updated_dt) > max_age


def get_default_intel_dir() -> Path | None:
    """
    Resolve o diretório local padrão para o snapshot de threat intelligence:
    1. `SECSENTINEL_INTEL_DIR` (exige caminho absoluto e rejeita `\\x00`).
    2. `$XDG_CACHE_HOME/secsentinel/intel` (rejeita `\\x00`; ignora se relativo).
    3. `~/.cache/secsentinel/intel` apenas se `HOME` (ou `USERPROFILE` no Windows) existir.
    Nunca recorre a diretório relativo no CWD (retorna `None` sob `env -i`).
    """
    explicit = os.environ.get("SECSENTINEL_INTEL_DIR", "").strip()
    if explicit:
        if "\x00" in explicit:
            raise ThreatIntelStoreError("Variável SECSENTINEL_INTEL_DIR contém byte nulo inválido.")
        explicit_path = Path(explicit)
        if not explicit_path.is_absolute():
            raise ThreatIntelStoreError("Variável SECSENTINEL_INTEL_DIR deve ser caminho absoluto.")
        return explicit_path

    xdg_cache = os.environ.get("XDG_CACHE_HOME", "").strip()
    if xdg_cache:
        if "\x00" in xdg_cache:
            raise ThreatIntelStoreError("Variável XDG_CACHE_HOME contém byte nulo inválido.")
        xdg_path = Path(xdg_cache)
        if xdg_path.is_absolute():
            return xdg_path / "secsentinel" / "intel"
        logger.warning("Variável XDG_CACHE_HOME relativa ignorada por segurança.")

    if os.name == "nt":
        has_home = bool(
            os.environ.get("HOME", "").strip() or os.environ.get("USERPROFILE", "").strip()
        )
    else:
        has_home = bool(os.environ.get("HOME", "").strip())

    if not has_home:
        return None

    try:
        home_dir = Path.home()
    except RuntimeError:
        return None

    if not home_dir.is_absolute():
        return None
    return home_dir / ".cache" / "secsentinel" / "intel"


def _reject_json_constant(token: str) -> Any:
    raise ThreatIntelStoreError(f"Constante JSON não permitida no snapshot: {token}.")


def _strict_json_loads(text: str) -> Any:
    try:
        return json.loads(text, parse_constant=_reject_json_constant)
    except ThreatIntelStoreError:
        raise
    except (json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise ThreatIntelStoreError("JSON inválido no snapshot de threat intel.") from exc


def _parse_utc_timestamp(raw: object) -> datetime | None:
    if not isinstance(raw, str):
        return None
    stripped = raw.strip()
    if not stripped or len(stripped) > 64:
        return None
    if stripped.endswith(("Z", "z")):
        stripped = f"{stripped[:-1]}+00:00"
    try:
        parsed = datetime.fromisoformat(stripped)
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed.astimezone(UTC)


def _is_symlink_or_reparse(path: Path) -> bool:
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError:
        # Fail-closed em qualquer erro inesperado de stat (ex.: ELOOP/EACCES).
        return True
    if stat.S_ISLNK(info.st_mode):
        return True
    file_attrs = int(getattr(info, "st_file_attributes", 0))
    return bool(file_attrs & _WINDOWS_REPARSE_POINT_ATTR)


def _validate_dir_mode(dir_fd: int) -> None:
    dir_st = os.fstat(dir_fd)
    if not stat.S_ISDIR(dir_st.st_mode):
        raise ThreatIntelStoreError("Caminho de threat intel não é um diretório válido.")
    if (dir_st.st_mode & 0o022) != 0:
        raise ThreatIntelStoreError(
            "Diretório de threat intel inseguro (escrita permitida para grupo/outros)."
        )


def _validate_cve_id(value: object, context: str) -> str:
    if not isinstance(value, str) or CVE_ID_RE.fullmatch(value) is None:
        raise ThreatIntelStoreError(f"Identificador CVE inválido em {context}.")
    return value


def _validate_probability(value: object, field_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ThreatIntelStoreError(f"Campo '{field_name}' inválido (esperado número finito).")
    candidate = float(value)
    if not math.isfinite(candidate) or candidate < 0.0 or candidate > 1.0:
        raise ThreatIntelStoreError(
            f"Campo '{field_name}' fora do intervalo fechado [0.0, 1.0]."
        )
    return candidate


def _validate_non_bool_int(value: object, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ThreatIntelStoreError(f"Campo '{field_name}' inválido (esperado inteiro >= 0).")
    return value


def _clean_required_text(value: object, field_name: str, *, max_len: int = MAX_TEXT_LEN) -> str:
    if not isinstance(value, str):
        raise ThreatIntelStoreError(f"Campo '{field_name}' inválido (esperado texto).")
    return sanitize_terminal_text(value, max_len=max_len, single_line=True)


def _clean_optional_text(
    value: object, field_name: str, *, max_len: int = MAX_TEXT_LEN
) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ThreatIntelStoreError(f"Campo '{field_name}' inválido (esperado texto ou nulo).")
    cleaned = sanitize_terminal_text(value, max_len=max_len, single_line=True)
    return cleaned if cleaned else None


def _canonical_json_bytes(payload_without_sha: Mapping[str, object]) -> bytes:
    try:
        encoded = json.dumps(
            payload_without_sha,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise ThreatIntelStoreError("Falha ao serializar payload canônico do snapshot.") from exc
    return encoded.encode("utf-8")


def _compute_sha256(payload_without_sha: Mapping[str, object]) -> str:
    return hashlib.sha256(_canonical_json_bytes(payload_without_sha)).hexdigest()


def _serialize_kev_entries(kev_by_cve: Mapping[str, KEVEntry]) -> list[dict[str, object]]:
    if len(kev_by_cve) > MAX_KEV_ENTRIES:
        raise ThreatIntelStoreError(
            f"Quantidade de entradas KEV excede o limite de {MAX_KEV_ENTRIES}."
        )
    serialized: list[dict[str, object]] = []
    for key in sorted(kev_by_cve.keys()):
        entry = kev_by_cve[key]
        cve_key = _validate_cve_id(key, "kev")
        cve_val = _validate_cve_id(entry.cve_id, "kev.cve_id")
        if cve_key != cve_val:
            raise ThreatIntelStoreError("Chave CVE divergente da entrada KEV.")
        if not isinstance(entry.known_ransomware_use, bool):
            raise ThreatIntelStoreError("Campo 'known_ransomware_use' deve ser booleano.")
        serialized.append(
            {
                "cve_id": cve_val,
                "vendor": _clean_required_text(entry.vendor, "kev.vendor"),
                "product": _clean_required_text(entry.product, "kev.product"),
                "date_added": _clean_required_text(entry.date_added, "kev.date_added"),
                "due_date": _clean_optional_text(entry.due_date, "kev.due_date"),
                "known_ransomware_use": entry.known_ransomware_use,
            }
        )
    return serialized


def _serialize_epss_entries(epss_by_cve: Mapping[str, EPSSEntry]) -> list[dict[str, object]]:
    if len(epss_by_cve) > MAX_EPSS_ENTRIES:
        raise ThreatIntelStoreError(
            f"Quantidade de entradas EPSS excede o limite de {MAX_EPSS_ENTRIES}."
        )
    serialized: list[dict[str, object]] = []
    for key in sorted(epss_by_cve.keys()):
        entry = epss_by_cve[key]
        cve_key = _validate_cve_id(key, "epss")
        cve_val = _validate_cve_id(entry.cve_id, "epss.cve_id")
        if cve_key != cve_val:
            raise ThreatIntelStoreError("Chave CVE divergente da entrada EPSS.")
        epss_val = _validate_probability(entry.epss, "epss.epss")
        percentile_val = (
            _validate_probability(entry.percentile, "epss.percentile")
            if entry.percentile is not None
            else None
        )
        serialized.append(
            {
                "cve_id": cve_val,
                "epss": epss_val,
                "percentile": percentile_val,
                "date": _clean_optional_text(entry.date, "epss.date", max_len=32),
            }
        )
    return serialized


def _clean_sources(sources: Sequence[str]) -> tuple[str, ...]:
    if len(sources) > MAX_SOURCES:
        raise ThreatIntelStoreError(f"Número de fontes excede o limite de {MAX_SOURCES}.")
    cleaned: list[str] = []
    for src in sources:
        item = _clean_required_text(src, "metadata.sources", max_len=64).strip()
        if not item:
            raise ThreatIntelStoreError("Nome de fonte vazio nos metadados do snapshot.")
        cleaned.append(item)
    return tuple(cleaned)


class ThreatIntelStore:
    """Persistência atômica e leitura verificada (anti-symlink/dir_fd/SHA-256) do snapshot."""

    def __init__(self, intel_dir: Path | None = None) -> None:
        resolved = intel_dir if intel_dir is not None else get_default_intel_dir()
        if resolved is None:
            raise ThreatIntelStoreError("Diretório de threat intelligence não configurado.")
        self._dir = resolved

    @property
    def intel_dir(self) -> Path:
        return self._dir

    @property
    def snapshot_path(self) -> Path:
        return self._dir / SNAPSHOT_FILENAME

    def _write_snapshot_posix(self, encoded: bytes) -> None:
        cloexec = int(getattr(os, "O_CLOEXEC", 0))
        dir_fd = -1
        tmp_fd = -1
        tmp_name: str | None = None
        try:
            dir_fd = os.open(
                self._dir,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | cloexec,
            )
            _validate_dir_mode(dir_fd)

            # Bloqueia substituição de symlink pré-existente dentro do próprio dir_fd.
            try:
                existing_st = os.lstat(SNAPSHOT_FILENAME, dir_fd=dir_fd)
            except FileNotFoundError:
                pass
            else:
                if stat.S_ISLNK(existing_st.st_mode):
                    raise ThreatIntelStoreError("Arquivo de snapshot não pode ser symlink.")
                if not stat.S_ISREG(existing_st.st_mode):
                    raise ThreatIntelStoreError("Snapshot de threat intel não é arquivo regular.")

            tmp_name = f".intel-{secrets.token_hex(8)}.tmp"
            tmp_fd = os.open(
                tmp_name,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | cloexec,
                0o600,
                dir_fd=dir_fd,
            )
            view = memoryview(encoded)
            written = 0
            while written < len(encoded):
                written += os.write(tmp_fd, view[written:])
            os.fsync(tmp_fd)
            os.close(tmp_fd)
            tmp_fd = -1
            os.replace(tmp_name, SNAPSHOT_FILENAME, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            tmp_name = None
            os.fsync(dir_fd)
        except ThreatIntelStoreError:
            raise
        except OSError as exc:
            if exc.errno == errno.ELOOP or (
                exc.errno == errno.ENOTDIR and _is_symlink_or_reparse(self._dir)
            ):
                raise ThreatIntelStoreError(
                    "Diretório ou arquivo de snapshot não pode ser symlink."
                ) from exc
            raise ThreatIntelStoreError(
                "Falha ao gravar snapshot local de threat intel."
            ) from exc
        finally:
            if tmp_fd >= 0:
                try:
                    os.close(tmp_fd)
                except OSError:
                    pass
            if tmp_name is not None and dir_fd >= 0:
                try:
                    os.unlink(tmp_name, dir_fd=dir_fd)
                except OSError:
                    pass
            if dir_fd >= 0:
                try:
                    os.close(dir_fd)
                except OSError:
                    pass

    def _write_snapshot_fallback(self, encoded: bytes) -> None:
        if _is_symlink_or_reparse(self._dir):
            raise ThreatIntelStoreError("Diretório de threat intel não pode ser symlink.")
        if _is_symlink_or_reparse(self.snapshot_path):
            raise ThreatIntelStoreError("Arquivo de snapshot não pode ser symlink.")

        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="wb",
                dir=self._dir,
                prefix=".intel-",
                suffix=".tmp",
                delete=False,
            ) as tmp_file:
                tmp_path = Path(tmp_file.name)
                tmp_file.write(encoded)
                tmp_file.flush()
                os.fsync(tmp_file.fileno())
            os.replace(tmp_path, self.snapshot_path)
            tmp_path = None
        except OSError as exc:
            raise ThreatIntelStoreError(
                "Falha ao gravar snapshot local de threat intel."
            ) from exc
        finally:
            if tmp_path is not None:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass

    def save_snapshot(
        self,
        kev_by_cve: Mapping[str, KEVEntry],
        epss_by_cve: Mapping[str, EPSSEntry],
        sources: Sequence[str],
        *,
        updated_at: str | None = None,
    ) -> ThreatIntelSnapshot:
        """Valida, calcula SHA-256 canônico e grava o snapshot atomicamente (0o700/0o600)."""
        if os.path.lexists(self._dir):
            if _is_symlink_or_reparse(self._dir):
                raise ThreatIntelStoreError("Diretório de threat intel não pode ser symlink.")
            if not self._dir.is_dir():
                raise ThreatIntelStoreError("Caminho de threat intel não é um diretório válido.")

        if _is_symlink_or_reparse(self.snapshot_path):
            raise ThreatIntelStoreError("Arquivo de snapshot não pode ser symlink.")

        effective_updated_at = (
            updated_at
            if updated_at is not None
            else datetime.now(UTC).isoformat().replace("+00:00", "Z")
        )
        effective_updated_at = _clean_required_text(
            effective_updated_at, "metadata.updated_at", max_len=64
        )
        if _parse_utc_timestamp(effective_updated_at) is None:
            raise ThreatIntelStoreError("Timestamp 'updated_at' inválido (esperado ISO-8601 UTC).")

        clean_sources = _clean_sources(sources)
        kev_list = _serialize_kev_entries(kev_by_cve)
        epss_list = _serialize_epss_entries(epss_by_cve)

        meta_without_sha: dict[str, object] = {
            "schema_version": SNAPSHOT_SCHEMA_VERSION,
            "updated_at": effective_updated_at,
            "cisa_kev_count": len(kev_list),
            "epss_count": len(epss_list),
            "sources": list(clean_sources),
        }
        payload_without_sha: dict[str, object] = {
            "metadata": meta_without_sha,
            "kev": kev_list,
            "epss": epss_list,
        }
        digest = _compute_sha256(payload_without_sha)

        full_payload: dict[str, object] = {
            "metadata": {**meta_without_sha, "sha256": digest},
            "kev": kev_list,
            "epss": epss_list,
        }
        encoded = json.dumps(
            full_payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("utf-8")

        if len(encoded) > MAX_SNAPSHOT_BYTES:
            raise ThreatIntelStoreError(
                f"Snapshot serializado excedeu o limite de {MAX_SNAPSHOT_BYTES} bytes."
            )

        try:
            self._dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        except OSError as exc:
            raise ThreatIntelStoreError(
                "Falha ao gravar snapshot local de threat intel."
            ) from exc

        if _POSIX_DIR_FD_SUPPORTED:
            self._write_snapshot_posix(encoded)
        else:
            self._write_snapshot_fallback(encoded)

        metadata = SnapshotMetadata(
            schema_version=SNAPSHOT_SCHEMA_VERSION,
            updated_at=effective_updated_at,
            cisa_kev_count=len(kev_list),
            epss_count=len(epss_list),
            sources=clean_sources,
            sha256=digest,
        )
        kev_map = {
            str(item["cve_id"]): KEVEntry(
                cve_id=str(item["cve_id"]),
                vendor=str(item["vendor"]),
                product=str(item["product"]),
                date_added=str(item["date_added"]),
                due_date=str(item["due_date"]) if item["due_date"] is not None else None,
                known_ransomware_use=bool(item["known_ransomware_use"]),
            )
            for item in kev_list
        }
        epss_map = {
            str(item["cve_id"]): EPSSEntry(
                cve_id=str(item["cve_id"]),
                epss=_validate_probability(item["epss"], "epss.epss"),
                percentile=(
                    _validate_probability(item["percentile"], "epss.percentile")
                    if item["percentile"] is not None
                    else None
                ),
                date=str(item["date"]) if item["date"] is not None else None,
            )
            for item in epss_list
        }
        return ThreatIntelSnapshot(metadata=metadata, kev_by_cve=kev_map, epss_by_cve=epss_map)

    def _read_bounded_snapshot_bytes(self) -> bytes | None:
        if _POSIX_DIR_FD_SUPPORTED:
            cloexec = int(getattr(os, "O_CLOEXEC", 0))
            dir_fd = -1
            fd = -1
            try:
                try:
                    dir_fd = os.open(
                        self._dir,
                        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | cloexec,
                    )
                except FileNotFoundError:
                    return None
                except OSError as exc:
                    if exc.errno == errno.ELOOP or (
                        exc.errno == errno.ENOTDIR and _is_symlink_or_reparse(self._dir)
                    ):
                        raise ThreatIntelStoreError(
                            "Diretório de threat intel não pode ser symlink."
                        ) from exc
                    raise ThreatIntelStoreError(
                        "Falha ao ler snapshot local de threat intel."
                    ) from exc

                _validate_dir_mode(dir_fd)

                try:
                    fd = os.open(
                        SNAPSHOT_FILENAME,
                        os.O_RDONLY
                        | os.O_NOFOLLOW
                        | int(getattr(os, "O_NONBLOCK", 0))
                        | cloexec,
                        dir_fd=dir_fd,
                    )
                except FileNotFoundError:
                    return None
                except OSError as exc:
                    if exc.errno == errno.ELOOP:
                        raise ThreatIntelStoreError(
                            "Arquivo de snapshot não pode ser symlink."
                        ) from exc
                    raise ThreatIntelStoreError(
                        "Falha ao ler snapshot local de threat intel."
                    ) from exc

                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    raise ThreatIntelStoreError("Snapshot de threat intel não é arquivo regular.")
                if st.st_size > MAX_SNAPSHOT_BYTES:
                    raise ThreatIntelStoreError(
                        f"Snapshot excedeu o limite máximo de {MAX_SNAPSHOT_BYTES} bytes."
                    )
                with os.fdopen(fd, "rb") as fh:
                    fd = -1
                    raw_bytes = fh.read(MAX_SNAPSHOT_BYTES + 1)
            finally:
                if fd >= 0:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                if dir_fd >= 0:
                    try:
                        os.close(dir_fd)
                    except OSError:
                        pass
        else:
            if os.path.lexists(self._dir) and _is_symlink_or_reparse(self._dir):
                raise ThreatIntelStoreError("Diretório de threat intel não pode ser symlink.")
            path = self.snapshot_path
            if not os.path.lexists(path):
                return None
            if os.path.islink(path) or _is_symlink_or_reparse(path):
                raise ThreatIntelStoreError("Arquivo de snapshot não pode ser symlink.")
            if not path.is_file():
                raise ThreatIntelStoreError("Snapshot de threat intel não é arquivo regular.")
            try:
                if path.stat().st_size > MAX_SNAPSHOT_BYTES:
                    raise ThreatIntelStoreError(
                        f"Snapshot excedeu o limite máximo de {MAX_SNAPSHOT_BYTES} bytes."
                    )
                with path.open("rb") as fh:
                    raw_bytes = fh.read(MAX_SNAPSHOT_BYTES + 1)
            except ThreatIntelStoreError:
                raise
            except OSError as exc:
                raise ThreatIntelStoreError(
                    "Falha ao ler snapshot local de threat intel."
                ) from exc

        if len(raw_bytes) > MAX_SNAPSHOT_BYTES:
            raise ThreatIntelStoreError(
                f"Snapshot excedeu o limite máximo de {MAX_SNAPSHOT_BYTES} bytes."
            )
        return raw_bytes

    def load_snapshot(self) -> ThreatIntelSnapshot | None:
        """
        Carrega e valida integralmente o snapshot local (anti-symlink, dir_fd, teto de 16 MiB,
        JSON estrito sem NaN/Infinity, esquema v1, integridade SHA-256 e validação KEV/EPSS).
        Retorna `None` apenas quando o arquivo/diretório não existe.
        """
        raw_bytes = self._read_bounded_snapshot_bytes()
        if raw_bytes is None:
            return None

        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ThreatIntelStoreError("Snapshot de threat intel com UTF-8 inválido.") from exc

        parsed = _strict_json_loads(text)
        if not isinstance(parsed, dict) or set(parsed.keys()) != _ROOT_KEYS:
            raise ThreatIntelStoreError("Estrutura raiz inválida no snapshot de threat intel.")

        meta_raw = parsed["metadata"]
        kev_raw = parsed["kev"]
        epss_raw = parsed["epss"]
        if (
            not isinstance(meta_raw, dict)
            or set(meta_raw.keys()) != _META_KEYS
            or not isinstance(kev_raw, list)
            or not isinstance(epss_raw, list)
        ):
            raise ThreatIntelStoreError("Seções inválidas no snapshot de threat intel.")

        schema_ver = _validate_non_bool_int(meta_raw["schema_version"], "metadata.schema_version")
        if schema_ver != SNAPSHOT_SCHEMA_VERSION:
            raise ThreatIntelStoreError(f"Versão de schema não suportada: {schema_ver}.")

        actual_sha = meta_raw["sha256"]
        if not isinstance(actual_sha, str) or _SHA256_HEX_RE.fullmatch(actual_sha) is None:
            raise ThreatIntelStoreError("Digest SHA-256 ausente ou malformado nos metadados.")

        meta_without_sha = {k: v for k, v in meta_raw.items() if k != "sha256"}
        expected_sha = _compute_sha256(
            {"metadata": meta_without_sha, "kev": kev_raw, "epss": epss_raw}
        )
        if not hmac.compare_digest(expected_sha, actual_sha):
            raise ThreatIntelStoreError("Falha de integridade SHA-256 no snapshot de threat intel.")

        updated_at = _clean_required_text(meta_raw["updated_at"], "metadata.updated_at", max_len=64)
        expected_kev_count = _validate_non_bool_int(
            meta_raw["cisa_kev_count"], "metadata.cisa_kev_count"
        )
        expected_epss_count = _validate_non_bool_int(meta_raw["epss_count"], "metadata.epss_count")
        sources_raw = meta_raw["sources"]
        if not isinstance(sources_raw, list):
            raise ThreatIntelStoreError("Campo 'metadata.sources' inválido.")
        sources = _clean_sources(sources_raw)

        if len(kev_raw) > MAX_KEV_ENTRIES or expected_kev_count > MAX_KEV_ENTRIES:
            raise ThreatIntelStoreError("Quantidade de entradas KEV excede o limite permitido.")
        if len(epss_raw) > MAX_EPSS_ENTRIES or expected_epss_count > MAX_EPSS_ENTRIES:
            raise ThreatIntelStoreError("Quantidade de entradas EPSS excede o limite permitido.")

        kev_by_cve: dict[str, KEVEntry] = {}
        for item in kev_raw:
            if not isinstance(item, dict) or set(item.keys()) != _KEV_KEYS:
                raise ThreatIntelStoreError("Entrada KEV malformada no snapshot.")
            cve_id = _validate_cve_id(item["cve_id"], "kev.cve_id")
            if cve_id in kev_by_cve:
                raise ThreatIntelStoreError(f"Entrada KEV duplicada para {cve_id}.")
            ransom = item["known_ransomware_use"]
            if not isinstance(ransom, bool):
                raise ThreatIntelStoreError("Campo 'known_ransomware_use' deve ser booleano.")
            kev_by_cve[cve_id] = KEVEntry(
                cve_id=cve_id,
                vendor=_clean_required_text(item["vendor"], "kev.vendor"),
                product=_clean_required_text(item["product"], "kev.product"),
                date_added=_clean_required_text(item["date_added"], "kev.date_added"),
                due_date=_clean_optional_text(item["due_date"], "kev.due_date"),
                known_ransomware_use=ransom,
            )

        epss_by_cve: dict[str, EPSSEntry] = {}
        for item in epss_raw:
            if not isinstance(item, dict) or set(item.keys()) != _EPSS_KEYS:
                raise ThreatIntelStoreError("Entrada EPSS malformada no snapshot.")
            cve_id = _validate_cve_id(item["cve_id"], "epss.cve_id")
            if cve_id in epss_by_cve:
                raise ThreatIntelStoreError(f"Entrada EPSS duplicada para {cve_id}.")
            epss_val = _validate_probability(item["epss"], "epss.epss")
            percentile_val = (
                _validate_probability(item["percentile"], "epss.percentile")
                if item["percentile"] is not None
                else None
            )
            epss_by_cve[cve_id] = EPSSEntry(
                cve_id=cve_id,
                epss=epss_val,
                percentile=percentile_val,
                date=_clean_optional_text(item["date"], "epss.date", max_len=32),
            )

        if len(kev_by_cve) != expected_kev_count:
            raise ThreatIntelStoreError("Contagem de entradas KEV diverge dos metadados.")
        if len(epss_by_cve) != expected_epss_count:
            raise ThreatIntelStoreError("Contagem de entradas EPSS diverge dos metadados.")

        metadata = SnapshotMetadata(
            schema_version=schema_ver,
            updated_at=updated_at,
            cisa_kev_count=expected_kev_count,
            epss_count=expected_epss_count,
            sources=sources,
            sha256=actual_sha,
        )
        return ThreatIntelSnapshot(
            metadata=metadata, kev_by_cve=kev_by_cve, epss_by_cve=epss_by_cve
        )


def load_snapshot_safe(intel_dir: Path | None = None) -> ThreatIntelSnapshot | None:
    """Carrega o snapshot local tolerando falhas de integridade/I/O com warning sanitizado."""
    try:
        resolved = intel_dir if intel_dir is not None else get_default_intel_dir()
        if resolved is None:
            return None
        return ThreatIntelStore(resolved).load_snapshot()
    except (ThreatIntelStoreError, OSError, ValueError) as exc:
        safe_msg = sanitize_terminal_text(str(exc), max_len=240, single_line=True)
        logger.warning("Snapshot de threat intelligence ignorado: %s", safe_msg)
        return None
