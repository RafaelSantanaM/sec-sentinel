from __future__ import annotations

from typing import Any

from secsentinel.scanners.supply_chain.engine import (
    PinnedPackage,
    SupplyChainScanner,
    extract_gha_expressions,
    is_requirements_filename,
    is_requirements_path,
    iter_logical_lines,
)

__all__ = [
    "OSVQueryError",
    "PinnedPackage",
    "SupplyChainScanner",
    "extract_gha_expressions",
    "is_requirements_filename",
    "is_requirements_path",
    "iter_logical_lines",
    "query_osv_vulnerabilities",
]


def __getattr__(name: str) -> Any:
    """Importação lazy de `osv_client` (RT-13) para manter o núcleo 100% stdlib offline."""
    if name in ("OSVQueryError", "query_osv_vulnerabilities"):
        from secsentinel.scanners.supply_chain import osv_client

        return getattr(osv_client, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
