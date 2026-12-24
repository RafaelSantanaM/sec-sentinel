from dataclasses import dataclass

from secsentinel.models.finding import ScannerCategory, SeverityLevel


@dataclass(frozen=True, slots=True)
class RawFinding:
    """
    Objeto de Valor (Value Object) imutável retornado pelos motores de scan.
    Totalmente desacoplado de banco de dados (SQLAlchemy) e de HTTP (FastAPI).
    """

    category: ScannerCategory
    severity: SeverityLevel
    cvss_score: float
    title: str
    description: str
    remediation: str
    file_path: str | None = None
    line_number: int | None = None
    cwe_id: str | None = None
    owasp_category: str | None = None
    epss_score: float | None = None
    in_cisa_kev: bool = False
    cvss_vector: str | None = None
    cve_ids: tuple[str, ...] = ()
