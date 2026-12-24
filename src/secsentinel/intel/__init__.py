from __future__ import annotations

from typing import TYPE_CHECKING, Any

from secsentinel.intel.enricher import enrich_findings_with_intel, extract_cve_ids
from secsentinel.intel.store import (
    EPSSEntry,
    KEVEntry,
    SnapshotMetadata,
    ThreatIntelSnapshot,
    ThreatIntelStore,
    ThreatIntelStoreError,
    get_default_intel_dir,
    load_snapshot_safe,
)

if TYPE_CHECKING:
    from secsentinel.intel.feeds import (
        SyncReport,
        ThreatIntelSyncError,
        ThreatIntelSyncLockedError,
        fetch_cisa_kev,
        fetch_first_epss,
        sync_threat_intel,
    )

__all__ = [
    "EPSSEntry",
    "KEVEntry",
    "SnapshotMetadata",
    "SyncReport",
    "ThreatIntelSnapshot",
    "ThreatIntelStore",
    "ThreatIntelStoreError",
    "ThreatIntelSyncError",
    "ThreatIntelSyncLockedError",
    "enrich_findings_with_intel",
    "extract_cve_ids",
    "fetch_cisa_kev",
    "fetch_first_epss",
    "get_default_intel_dir",
    "load_snapshot_safe",
    "sync_threat_intel",
]

_LAZY_FEED_EXPORTS: frozenset[str] = frozenset(
    {
        "SyncReport",
        "ThreatIntelSyncError",
        "ThreatIntelSyncLockedError",
        "fetch_cisa_kev",
        "fetch_first_epss",
        "sync_threat_intel",
    }
)


def __getattr__(name: str) -> Any:
    """Importação lazy de `feeds` para manter `intel.store` e `intel.enricher` 100% stdlib."""
    if name in _LAZY_FEED_EXPORTS:
        from secsentinel.intel import feeds

        return getattr(feeds, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
