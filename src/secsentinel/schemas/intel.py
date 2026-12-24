from typing import Literal

from pydantic import BaseModel


class ThreatIntelStatusResponse(BaseModel):
    """Status público sanitizado do snapshot de threat intelligence (sem paths locais)."""

    status: Literal["fresh", "stale", "missing", "corrupted"]
    updated_at: str | None = None
    cisa_kev_count: int = 0
    epss_count: int = 0
    sources: list[str] = []
    sha256: str | None = None
    max_age_hours: int


class ThreatIntelSyncEnqueueResponse(BaseModel):
    """Resposta imediata (HTTP 202 Accepted) ao enfileirar sincronização de feeds."""

    task_id: str
    status: str = "queued"
    message: str = "Sincronização de threat intelligence enfileirada com sucesso."
