from __future__ import annotations

import os
import stat
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Annotated, Literal
from uuid import uuid4

import redis
from fastapi import APIRouter, Depends, HTTPException, Request, status
from kombu.exceptions import KombuError
from redis.exceptions import RedisError
from starlette.concurrency import run_in_threadpool

from secsentinel.api.deps import get_current_user, require_roles
from secsentinel.core.config import settings
from secsentinel.core.rate_limit import limiter
from secsentinel.intel.store import (
    SNAPSHOT_FILENAME,
    SnapshotMetadata,
    ThreatIntelSnapshot,
    ThreatIntelStore,
    ThreatIntelStoreError,
    get_default_intel_dir,
)
from secsentinel.models.user import User, UserRole
from secsentinel.schemas.intel import (
    ThreatIntelStatusResponse,
    ThreatIntelSyncEnqueueResponse,
)

router = APIRouter(prefix="/intel", tags=["Threat Intelligence"])

INTEL_SYNC_LOCK_KEY = "secsentinel:intel:sync:lock"
INTEL_SYNC_LOCK_TTL_SECONDS = 150
_RELEASE_LOCK_LUA = (
    "if redis.call('get', KEYS[1]) == ARGV[1] then "
    "return redis.call('del', KEYS[1]) else return 0 end"
)
_CACHE_TTL_SECONDS = 5.0
_CACHE_MAX_ENTRIES = 8
_CORRUPTED = object()
_STATUS_CACHE_LOCK = threading.Lock()
_STATUS_CACHE: dict[str, tuple[tuple[int, int, int, int], float, SnapshotMetadata | object]] = {}


class IntelSyncAlreadyRunningError(Exception):
    """Levantada quando já existe uma sincronização de threat intelligence enfileirada/ativa."""


class IntelSyncBrokerError(Exception):
    """Levantada quando Redis/broker está indisponível para enfileirar a sincronização."""


def _store_status_cache(
    cache_key: str,
    stat_sig: tuple[int, int, int, int],
    timestamp: float,
    value: SnapshotMetadata | object,
) -> None:
    with _STATUS_CACHE_LOCK:
        if cache_key not in _STATUS_CACHE and len(_STATUS_CACHE) >= _CACHE_MAX_ENTRIES:
            oldest_key = min(_STATUS_CACHE, key=lambda k: _STATUS_CACHE[k][1])
            _STATUS_CACHE.pop(oldest_key, None)
        _STATUS_CACHE[cache_key] = (stat_sig, timestamp, value)


def _evict_status_cache(cache_key: str) -> None:
    with _STATUS_CACHE_LOCK:
        _STATUS_CACHE.pop(cache_key, None)


def _clear_status_cache() -> None:
    """Utilitário de isolamento para testes unitários."""
    with _STATUS_CACHE_LOCK:
        _STATUS_CACHE.clear()


def _response_from_metadata(
    meta: SnapshotMetadata,
    max_age_hours: int,
) -> ThreatIntelStatusResponse:
    probe_snapshot = ThreatIntelSnapshot(metadata=meta, kev_by_cve={}, epss_by_cve={})
    intel_status: Literal["fresh", "stale"] = (
        "stale" if probe_snapshot.is_stale(max_age_hours=max_age_hours) else "fresh"
    )
    return ThreatIntelStatusResponse(
        status=intel_status,
        updated_at=meta.updated_at,
        cisa_kev_count=meta.cisa_kev_count,
        epss_count=meta.epss_count,
        sources=list(meta.sources),
        sha256=meta.sha256,
        max_age_hours=max_age_hours,
    )


def _load_intel_status_sync(
    intel_dir: Path | None,
    max_age_hours: int,
) -> ThreatIntelStatusResponse:
    try:
        resolved_dir = intel_dir if intel_dir is not None else get_default_intel_dir()
    except (ThreatIntelStoreError, OSError, ValueError):
        return ThreatIntelStatusResponse(status="corrupted", max_age_hours=max_age_hours)

    if resolved_dir is None:
        return ThreatIntelStatusResponse(status="missing", max_age_hours=max_age_hours)

    snapshot_path = resolved_dir / SNAPSHOT_FILENAME
    cache_key = str(snapshot_path)
    try:
        st = os.lstat(snapshot_path)
    except FileNotFoundError:
        _evict_status_cache(cache_key)
        return ThreatIntelStatusResponse(status="missing", max_age_hours=max_age_hours)
    except OSError:
        _evict_status_cache(cache_key)
        return ThreatIntelStatusResponse(status="corrupted", max_age_hours=max_age_hours)

    if not stat.S_ISREG(st.st_mode):
        _evict_status_cache(cache_key)
        return ThreatIntelStatusResponse(status="corrupted", max_age_hours=max_age_hours)

    stat_sig = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)
    now_mono = time.monotonic()

    with _STATUS_CACHE_LOCK:
        cached = _STATUS_CACHE.get(cache_key)
    if cached is not None:
        cached_sig, cached_ts, cached_val = cached
        if cached_sig == stat_sig and (now_mono - cached_ts) < _CACHE_TTL_SECONDS:
            if cached_val is _CORRUPTED:
                return ThreatIntelStatusResponse(status="corrupted", max_age_hours=max_age_hours)
            if isinstance(cached_val, SnapshotMetadata):
                return _response_from_metadata(cached_val, max_age_hours)

    try:
        snapshot = ThreatIntelStore(resolved_dir).load_snapshot()
    except (ThreatIntelStoreError, OSError, ValueError):
        _store_status_cache(cache_key, stat_sig, now_mono, _CORRUPTED)
        return ThreatIntelStatusResponse(status="corrupted", max_age_hours=max_age_hours)

    if snapshot is None:
        _evict_status_cache(cache_key)
        return ThreatIntelStatusResponse(status="missing", max_age_hours=max_age_hours)

    _store_status_cache(cache_key, stat_sig, now_mono, snapshot.metadata)
    return _response_from_metadata(snapshot.metadata, max_age_hours)


def default_intel_sync_dispatcher() -> str:
    """
    Deduplica via Redis (`SET NX EX`) e enfileira a sincronização no Celery/Redis.
    Em falha de broker/Redis após adquirir o lock, libera o token via Lua compare-and-delete.
    """
    from secsentinel.worker.tasks import sync_threat_intel_task

    client = redis.Redis.from_url(
        settings.REDIS_URL,
        socket_connect_timeout=2.0,
        socket_timeout=2.0,
    )
    token = uuid4().hex
    acquired = False
    try:
        try:
            acquired = bool(
                client.set(
                    INTEL_SYNC_LOCK_KEY,
                    token,
                    nx=True,
                    ex=INTEL_SYNC_LOCK_TTL_SECONDS,
                )
            )
        except (RedisError, OSError) as exc:
            raise IntelSyncBrokerError("Redis indisponível para deduplicação de sync.") from exc

        if not acquired:
            raise IntelSyncAlreadyRunningError(
                "Já existe uma sincronização de threat intelligence em andamento."
            )

        try:
            async_result = sync_threat_intel_task.delay(lock_token=token)
        except (RedisError, KombuError, OSError) as exc:
            try:
                client.eval(_RELEASE_LOCK_LUA, 1, INTEL_SYNC_LOCK_KEY, token)
            except (RedisError, OSError):
                pass
            raise IntelSyncBrokerError("Broker indisponível para enfileirar sync.") from exc

        return str(async_result.id)
    finally:
        client.close()


def get_intel_sync_dispatcher() -> Callable[[], str]:
    return default_intel_sync_dispatcher


def get_intel_dir() -> Path | None:
    raw = settings.SECSENTINEL_INTEL_DIR.strip()
    return Path(raw) if raw else None


def get_intel_max_age_hours() -> int:
    return settings.THREAT_INTEL_MAX_AGE_HOURS


@router.get("/status", response_model=ThreatIntelStatusResponse)
@limiter.limit("30/minute")
async def get_threat_intel_status(
    request: Request,
    current_user: Annotated[User, Depends(get_current_user)],
    intel_dir: Annotated[Path | None, Depends(get_intel_dir)],
    max_age_hours: Annotated[int, Depends(get_intel_max_age_hours)],
) -> ThreatIntelStatusResponse:
    """
    Retorna o status operacional do snapshot local CISA KEV / FIRST EPSS sem expor
    caminhos de filesystem ou detalhes internos de exceção (CWE-209).
    """
    return await run_in_threadpool(_load_intel_status_sync, intel_dir, max_age_hours)


@router.post(
    "/sync",
    response_model=ThreatIntelSyncEnqueueResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
@limiter.limit("2/minute")
async def trigger_threat_intel_sync(
    request: Request,
    current_admin: Annotated[User, Depends(require_roles(UserRole.ADMIN))],
    dispatcher: Annotated[Callable[[], str], Depends(get_intel_sync_dispatcher)],
) -> ThreatIntelSyncEnqueueResponse:
    """Dispara assincronamente a atualização dos feeds CISA KEV e FIRST EPSS (somente ADMIN)."""
    try:
        task_id = str(dispatcher())
    except IntelSyncAlreadyRunningError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Já existe uma sincronização de threat intelligence em andamento.",
        ) from exc
    except (IntelSyncBrokerError, RedisError, KombuError, OSError) as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Serviço de fila indisponível para sincronização de threat intelligence.",
        ) from exc
    return ThreatIntelSyncEnqueueResponse(task_id=task_id)
