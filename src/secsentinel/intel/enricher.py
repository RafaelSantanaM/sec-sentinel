from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import replace

from secsentinel.intel.store import CVE_ID_RE, ThreatIntelSnapshot
from secsentinel.scanners.base import RawFinding
from secsentinel.services.risk_engine import _sanitize_epss_score

CVE_SEARCH_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)


def extract_cve_ids(finding: RawFinding) -> tuple[str, ...]:
    """
    Extrai e normaliza identificadores CVE de um `RawFinding` sem raspagem insegura:
    1. Se `finding.cve_ids` já contiver CVEs válidos, retorna apenas eles (sem raspar texto).
    2. Caso contrário, nunca raspa `description` (anti-poisoning de sumários/advisories).
    3. Achados `[SCA-OSV-001]` sem `cve_ids` estruturados retornam `()`; demais achados
       extrapolam apenas `finding.title`.
    """
    structured: set[str] = set()
    for raw in finding.cve_ids:
        if isinstance(raw, str):
            norm = raw.strip().upper()
            if CVE_ID_RE.fullmatch(norm) is not None:
                structured.add(norm)
    if structured:
        return tuple(sorted(structured))

    cat = getattr(finding.category, "value", finding.category)
    if (
        cat == "supply_chain"
        and isinstance(finding.title, str)
        and finding.title.startswith("[SCA-OSV-001]")
    ):
        return ()

    found: set[str] = set()
    if isinstance(finding.title, str) and finding.title:
        for match in CVE_SEARCH_RE.findall(finding.title):
            norm = match.upper()
            if CVE_ID_RE.fullmatch(norm) is not None:
                found.add(norm)

    return tuple(sorted(found))


def enrich_findings_with_intel(
    findings: Sequence[RawFinding],
    snapshot: ThreatIntelSnapshot | None,
) -> list[RawFinding]:
    """
    Enriquece achados com dados offline de CISA KEV e FIRST EPSS sem jamais rebaixar
    sinais já presentes (`in_cisa_kev=True` ou `epss_score` maior são sempre preservados).
    """
    if snapshot is None or not findings:
        return list(findings)

    enriched: list[RawFinding] = []
    for finding in findings:
        cves = extract_cve_ids(finding)
        if not cves:
            enriched.append(finding)
            continue

        existing_kev = finding.in_cisa_kev is True
        new_kev = existing_kev or any(cve in snapshot.kev_by_cve for cve in cves)

        best_epss = _sanitize_epss_score(finding.epss_score)
        for cve in cves:
            entry = snapshot.epss_by_cve.get(cve)
            if entry is None:
                continue
            cand = _sanitize_epss_score(entry.epss)
            if cand is not None and (best_epss is None or cand > best_epss):
                best_epss = cand

        epss_changed = best_epss is not None and best_epss != finding.epss_score
        if cves != finding.cve_ids or new_kev != existing_kev or epss_changed:
            enriched.append(
                replace(
                    finding,
                    cve_ids=cves,
                    in_cisa_kev=new_kev,
                    epss_score=best_epss if best_epss is not None else finding.epss_score,
                )
            )
        else:
            enriched.append(finding)

    return enriched
