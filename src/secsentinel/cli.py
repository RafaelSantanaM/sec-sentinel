from __future__ import annotations

import argparse
import asyncio
import getpass
import json
import math
import os
import re
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import TYPE_CHECKING

from secsentinel.scanners.local_scanner import (
    LocalScanResult,
    format_scan_json,
    format_scan_text,
    scan_directory,
)
from secsentinel.scanners.sanitize import sanitize_terminal_text
from secsentinel.services.risk_engine import (
    RiskAssessment,
    SecurityVerdict,
    calculate_risk_assessment,
)

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

    from secsentinel.ai.models import AIAnalysisResult, AIProviderKind
    from secsentinel.models.user import User
    from secsentinel.scanners.base import RawFinding

# Mantido no escopo do módulo (lazy) para compatibilidade com monkeypatch em testes
AsyncSessionLocal: async_sessionmaker[AsyncSession] | None = None


async def create_admin_user(
    email: str,
    password: str,
    session_factory: async_sessionmaker[AsyncSession] | None = None,
) -> User:
    """
    Valida email e senha contra a política OWASP ASVS (UserCreate) e cria um usuário
    com papel UserRole.ADMIN diretamente via banco de dados (fora da superfície HTTP).
    """
    from secsentinel.core.security import hash_password
    from secsentinel.models.user import UserRole
    from secsentinel.repositories.user_repo import UserRepository
    from secsentinel.schemas.auth import UserCreate
    from secsentinel.services.auth_service import UserAlreadyExistsError

    effective_factory = session_factory if session_factory is not None else AsyncSessionLocal
    if effective_factory is None:
        from secsentinel.db.session import AsyncSessionLocal as default_session_factory

        effective_factory = default_session_factory
    validated = UserCreate(email=email, password=password)

    async with effective_factory() as session:
        repo = UserRepository(session)
        existing = await repo.get_by_email(validated.email)
        if existing is not None:
            raise UserAlreadyExistsError("Não foi possível concluir o cadastro com este e-mail.")

        hashed = hash_password(validated.password)
        return await repo.create(
            email=validated.email,
            hashed_password=hashed,
            role=UserRole.ADMIN,
        )


def _parse_intel_dir(raw: str) -> Path:
    stripped = raw.strip()
    if not stripped or "\x00" in raw:
        raise argparse.ArgumentTypeError("Caminho --intel-dir inválido ou vazio.")
    return Path(stripped)


def _should_fail(verdict: SecurityVerdict, fail_on: str) -> bool:
    if fail_on == "block":
        return verdict == SecurityVerdict.BLOCK
    if fail_on == "warn":
        return verdict in (SecurityVerdict.WARN, SecurityVerdict.BLOCK)
    return False


def _add_ai_cli_flags(subparser: argparse.ArgumentParser) -> None:
    """Adiciona flags opt-in do copiloto de IA (chave lida apenas de variáveis de ambiente)."""
    subparser.add_argument(
        "--ai-provider",
        choices=["ollama", "gemini", "openai", "openai_compatible"],
        default=None,
        help="Provedor opt-in para triagem consultiva de IA (chaves somente via env vars).",
    )
    subparser.add_argument(
        "--ai-model",
        default=None,
        help="Modelo opcional do provedor de IA selecionado.",
    )
    subparser.add_argument(
        "--ai-base-url",
        default=None,
        help="Base URL opcional (loopback para ollama; HTTPS permitido para openai_compatible).",
    )
    subparser.add_argument(
        "--ai-timeout",
        type=float,
        default=25.0,
        help="Timeout da chamada de IA em segundos (1.0 a 60.0, padrão: 25.0).",
    )
    subparser.add_argument(
        "--ai-strict",
        action="store_true",
        default=False,
        help="Encerra com código 1 caso a chamada opcional de IA falhe.",
    )


def _resolve_cli_ai_api_key(provider: AIProviderKind) -> tuple[str | None, str | None]:
    if provider.value == "ollama":
        return None, None
    if provider.value == "gemini":
        primary = os.environ.get("SECSENTINEL_AI_API_KEY", "").strip()
        if primary:
            return primary, "SECSENTINEL_AI_API_KEY"
        gemini_key = os.environ.get("GEMINI_API_KEY", "").strip()
        return (gemini_key, "GEMINI_API_KEY") if gemini_key else (None, None)
    if provider.value == "openai":
        primary = os.environ.get("SECSENTINEL_AI_API_KEY", "").strip()
        if primary:
            return primary, "SECSENTINEL_AI_API_KEY"
        openai_key = os.environ.get("OPENAI_API_KEY", "").strip()
        return (openai_key, "OPENAI_API_KEY") if openai_key else (None, None)
    if provider.value == "openai_compatible":
        compat_key = os.environ.get("OPENAI_COMPATIBLE_API_KEY", "").strip()
        if compat_key:
            return compat_key, "OPENAI_COMPATIBLE_API_KEY"
        primary = os.environ.get("SECSENTINEL_AI_API_KEY", "").strip()
        if primary:
            return primary, "SECSENTINEL_AI_API_KEY"
        return None, None
    return None, None


def _run_optional_ai_analysis(
    args: argparse.Namespace,
    *,
    findings: Sequence[RawFinding],
    target: str,
    assessment: RiskAssessment,
) -> tuple[AIAnalysisResult | None, bool]:
    """
    Executa análise consultiva de IA somente quando `--ai-provider` for informado.
    Retorna `(ai_result, ok)`; nunca altera achados, score, veredito ou exit code determinístico.
    """
    if args.ai_provider is None:
        return None, True

    ai_timeout = float(args.ai_timeout)
    if not math.isfinite(ai_timeout) or not (1.0 <= ai_timeout <= 60.0):
        sys.stderr.write("Erro: --ai-timeout deve estar entre 1.0 e 60.0 segundos.\n")
        return None, False

    from secsentinel.ai.models import (
        DEFAULT_MODELS,
        AIConfig,
        AIConfigurationError,
        AIProviderError,
        AIProviderKind,
    )

    try:
        from secsentinel.ai.providers import analyze_findings_with_ai
    except ImportError:
        sys.stderr.write(
            "Erro: dependência de rede ('httpx') indisponível para análise de IA.\n"
        )
        return None, False

    provider = AIProviderKind(str(args.ai_provider))
    model = str(args.ai_model).strip() if args.ai_model else DEFAULT_MODELS[provider]
    api_key, key_source = _resolve_cli_ai_api_key(provider)
    allowed_raw = os.environ.get("SECSENTINEL_AI_ALLOWED_HOSTS", "")
    allowed_hosts = frozenset(
        part.strip().rstrip(".").lower() for part in allowed_raw.split(",") if part.strip()
    )

    if (
        provider == AIProviderKind.OPENAI_COMPATIBLE
        and key_source == "SECSENTINEL_AI_API_KEY"
        and not allowed_hosts
    ):
        sys.stderr.write(
            "Erro na análise de IA: SECSENTINEL_AI_ALLOWED_HOSTS é obrigatório ao usar "
            "SECSENTINEL_AI_API_KEY com openai_compatible.\n"
        )
        return None, False

    base_url: str | None
    if args.ai_base_url is not None:
        base_url = str(args.ai_base_url).strip()
    elif provider == AIProviderKind.OLLAMA:
        env_ollama = os.environ.get("SECSENTINEL_OLLAMA_BASE_URL", "").strip()
        base_url = env_ollama or None
    else:
        base_url = None

    try:
        config = AIConfig(
            provider=provider,
            model=model,
            api_key=api_key,
            base_url=base_url,
            timeout_seconds=ai_timeout,
            allow_custom_base_url=(
                provider == AIProviderKind.OPENAI_COMPATIBLE and args.ai_base_url is not None
            ),
            allowed_hosts=allowed_hosts,
        )
        ai_result = asyncio.run(
            analyze_findings_with_ai(
                findings,
                config=config,
                target=target,
                assessment=assessment,
            )
        )
    except (AIConfigurationError, AIProviderError) as exc:
        safe_err = sanitize_terminal_text(str(exc), max_len=240, single_line=True)
        sys.stderr.write(f"Erro na análise de IA: {safe_err}\n")
        return None, False

    return ai_result, True


def _append_ai_output(base_output: str, ai_result: AIAnalysisResult, output_format: str) -> str:
    from secsentinel.ai.prompt import ai_analysis_to_dict, format_ai_analysis_text

    if output_format == "json":
        payload = json.loads(base_output)
        payload["ai_analysis"] = ai_analysis_to_dict(ai_result)
        return json.dumps(payload, indent=2, ensure_ascii=False, allow_nan=False)
    return f"{base_output}\n{format_ai_analysis_text(ai_result)}"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secsentinel.cli",
        description="Ferramenta administrativa de linha de comando do SecSentinel.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    create_admin_parser = subparsers.add_parser(
        "create-admin",
        help="Cria um usuário administrador (ADMIN) com validação estrita de senha.",
    )
    create_admin_parser.add_argument(
        "--email",
        required=True,
        help="Endereço de e-mail do administrador.",
    )

    scan_dir_parser = subparsers.add_parser(
        "scan-dir",
        help="Executa varredura offline (Secrets + SAST + Supply Chain/SCA) em um diretório local.",
    )
    scan_dir_parser.add_argument(
        "path",
        nargs="?",
        default=".",
        help="Caminho do diretório alvo (padrão: diretório atual).",
    )
    scan_dir_parser.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Formato de saída do relatório (padrão: text).",
    )
    scan_dir_parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        help="Padrão glob para excluir arquivos ou caminhos (pode ser repetido).",
    )
    scan_dir_parser.add_argument(
        "--fail-on",
        choices=["block", "warn", "none"],
        default="block",
        help="Limiar de veredito para encerrar com código 1 (padrão: block).",
    )
    scan_dir_parser.add_argument(
        "--ignore-file",
        type=Path,
        default=None,
        help="Caminho para arquivo .secsentinel-ignore.json de baseline auditável.",
    )
    scan_dir_parser.add_argument(
        "--check-osv",
        action="store_true",
        default=False,
        help="Habilita enriquecimento online opt-in de dependências fixadas via api.osv.dev.",
    )
    scan_dir_parser.add_argument(
        "--max-baseline-days",
        type=int,
        default=None,
        help="Validade máxima permitida (em dias, >= 1) para entradas de baseline.",
    )
    scan_dir_parser.add_argument(
        "--intel-dir",
        type=_parse_intel_dir,
        default=None,
        help="Diretório local contendo o snapshot de threat intelligence (CISA KEV / EPSS).",
    )
    scan_dir_parser.add_argument(
        "--no-intel",
        action="store_true",
        default=False,
        help="Desabilita o enriquecimento offline via snapshot de threat intelligence.",
    )
    _add_ai_cli_flags(scan_dir_parser)

    sync_intel_parser = subparsers.add_parser(
        "sync-intel",
        help="Sincroniza feeds oficiais CISA KEV e FIRST EPSS em um snapshot local verificado.",
    )
    sync_intel_parser.add_argument(
        "--intel-dir",
        type=_parse_intel_dir,
        default=None,
        help="Diretório de destino para o snapshot de threat intelligence.",
    )
    sync_intel_parser.add_argument(
        "--no-epss",
        action="store_true",
        default=False,
        help="Sincroniza apenas o catálogo CISA KEV, ignorando a consulta FIRST EPSS.",
    )
    sync_intel_parser.add_argument(
        "--timeout",
        type=float,
        default=15.0,
        help="Timeout de requisição em segundos (1.0 a 60.0, padrão: 15.0).",
    )
    sync_intel_parser.add_argument(
        "--strict-epss",
        action="store_true",
        default=False,
        help="Encerra com erro caso a consulta FIRST EPSS falhe.",
    )
    sync_intel_parser.add_argument(
        "--allow-shrink",
        action="store_true",
        default=False,
        help="Permite gravar snapshot mesmo se o catálogo CISA KEV reduzir mais de 50%%.",
    )
    sync_intel_parser.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Formato de saída do relatório de sincronização (padrão: text).",
    )

    intel_status_parser = subparsers.add_parser(
        "intel-status",
        help="Exibe o status offline do snapshot local de threat intelligence.",
    )
    intel_status_parser.add_argument(
        "--intel-dir",
        type=_parse_intel_dir,
        default=None,
        help="Diretório local contendo o snapshot de threat intelligence.",
    )
    intel_status_parser.add_argument(
        "--max-age-hours",
        type=int,
        default=48,
        help="Idade máxima em horas para considerar o snapshot FRESH (1 a 8760, padrão: 48).",
    )
    intel_status_parser.add_argument(
        "--fail-if-stale",
        action="store_true",
        default=False,
        help="Encerra com código 1 quando o snapshot estiver MISSING ou STALE.",
    )
    intel_status_parser.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Formato de saída do status (padrão: text).",
    )

    probe_url_parser = subparsers.add_parser(
        "probe-url",
        help="Executa sondagem Mini-DAST offline contra uma URL HTTP/HTTPS pública.",
    )
    probe_url_parser.add_argument(
        "url",
        help="URL HTTP/HTTPS alvo para auditoria ativa (anti-SSRF + IP pinning).",
    )
    probe_url_parser.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Formato de saída do relatório (padrão: text).",
    )
    probe_url_parser.add_argument(
        "--fail-on",
        choices=["block", "warn", "none"],
        default="block",
        help="Limiar de veredito para encerrar com código 1 (padrão: block).",
    )
    probe_url_parser.add_argument(
        "--timeout",
        type=float,
        default=5.0,
        help="Timeout de requisição em segundos (0.5 a 30.0, padrão: 5.0).",
    )
    probe_url_parser.add_argument(
        "--no-discovery",
        action="store_true",
        help="Desabilita sondas de descoberta (/openapi.json, /swagger.json, /docs, /graphql).",
    )

    submit_parser = subparsers.add_parser(
        "submit",
        help=(
            "Submete arquivo, ZIP/TAR/TAR.GZ (offline, em memória) ou URL HTTP/HTTPS "
            "ao motor unificado com digest SHA-256."
        ),
    )
    submit_parser.add_argument(
        "target",
        help="Caminho de arquivo/compactado local ou URL http:// / https://.",
    )
    submit_parser.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Formato de saída do relatório (padrão: text).",
    )
    submit_parser.add_argument(
        "--fail-on",
        choices=["block", "warn", "none"],
        default="block",
        help="Limiar de veredito para encerrar com código 1 (padrão: block).",
    )
    submit_parser.add_argument(
        "--check-osv",
        action="store_true",
        default=False,
        help="Habilita enriquecimento online opt-in de dependências fixadas via api.osv.dev.",
    )
    submit_parser.add_argument(
        "--intel-dir",
        type=_parse_intel_dir,
        default=None,
        help="Diretório local contendo o snapshot de threat intelligence (CISA KEV / EPSS).",
    )
    submit_parser.add_argument(
        "--no-intel",
        action="store_true",
        default=False,
        help="Desabilita o enriquecimento offline via snapshot de threat intelligence.",
    )
    submit_parser.add_argument(
        "--timeout",
        type=float,
        default=5.0,
        help="Timeout de requisição para URL em segundos (0.5 a 30.0, padrão: 5.0).",
    )
    submit_parser.add_argument(
        "--no-discovery",
        action="store_true",
        default=False,
        help="Desabilita sondas de descoberta ao analisar URLs.",
    )
    _add_ai_cli_flags(submit_parser)
    return parser


def _run_sync_intel(args: argparse.Namespace) -> int:
    timeout = float(args.timeout)
    if not math.isfinite(timeout) or not (1.0 <= timeout <= 60.0):
        sys.stderr.write("Erro: --timeout deve estar entre 1.0 e 60.0 segundos.\n")
        return 1

    from secsentinel.intel.store import ThreatIntelStoreError

    try:
        from secsentinel.intel.feeds import ThreatIntelSyncError, sync_threat_intel
    except ImportError:
        sys.stderr.write(
            "Erro: dependência de rede ('httpx') indisponível para sync-intel.\n"
        )
        return 1

    try:
        report = asyncio.run(
            sync_threat_intel(
                intel_dir=args.intel_dir,
                include_epss=not bool(args.no_epss),
                timeout_seconds=timeout,
                allow_shrink=bool(args.allow_shrink),
                strict_epss=bool(args.strict_epss),
            )
        )
    except (ThreatIntelSyncError, ThreatIntelStoreError) as exc:
        safe_err = sanitize_terminal_text(str(exc), max_len=240, single_line=True)
        sys.stderr.write(f"Erro ao sincronizar threat intelligence: {safe_err}\n")
        return 1

    if args.format == "json":
        payload = {
            "updated_at": report.updated_at,
            "cisa_kev_count": report.cisa_kev_count,
            "epss_count": report.epss_count,
            "snapshot_path": sanitize_terminal_text(report.snapshot_path, single_line=True),
            "sha256": report.sha256,
            "warnings": [sanitize_terminal_text(w, single_line=True) for w in report.warnings],
        }
        sys.stdout.write(f"{json.dumps(payload, indent=2, ensure_ascii=False)}\n")
    else:
        for warn in report.warnings:
            sys.stderr.write(f"Aviso: {sanitize_terminal_text(warn, single_line=True)}\n")
        safe_path = sanitize_terminal_text(report.snapshot_path, single_line=True)
        lines = [
            "SecSentinel Threat Intelligence Sync",
            f"Atualizado em      : {sanitize_terminal_text(report.updated_at, single_line=True)}",
            f"Entradas CISA KEV  : {report.cisa_kev_count}",
            f"Entradas FIRST EPSS: {report.epss_count}",
            f"SHA-256            : {sanitize_terminal_text(report.sha256, single_line=True)}",
            f"Snapshot           : {safe_path}",
        ]
        sys.stdout.write("\n".join(lines) + "\n")
    return 0


def _run_intel_status(args: argparse.Namespace) -> int:
    max_age_hours = int(args.max_age_hours)
    if not (1 <= max_age_hours <= 8760):
        sys.stderr.write("Erro: --max-age-hours deve estar entre 1 e 8760.\n")
        return 1

    from secsentinel.intel.store import (
        ThreatIntelStore,
        ThreatIntelStoreError,
        get_default_intel_dir,
    )

    status_label = "MISSING"
    updated_at: str | None = None
    kev_count = 0
    epss_count = 0
    sources: list[str] = []
    sha256_val: str | None = None
    exit_code = 0
    error_note: str | None = None

    try:
        effective_dir = (
            args.intel_dir if args.intel_dir is not None else get_default_intel_dir()
        )
        snapshot = (
            None
            if effective_dir is None
            else ThreatIntelStore(effective_dir).load_snapshot()
        )
    except (ThreatIntelStoreError, OSError) as exc:
        status_label = "CORRUPTED"
        error_note = sanitize_terminal_text(str(exc), max_len=240, single_line=True)
        exit_code = 1
    else:
        if snapshot is None:
            status_label = "MISSING"
            exit_code = 1 if args.fail_if_stale else 0
        else:
            updated_at = snapshot.metadata.updated_at
            kev_count = snapshot.metadata.cisa_kev_count
            epss_count = snapshot.metadata.epss_count
            sources = list(snapshot.metadata.sources)
            sha256_val = snapshot.metadata.sha256
            if snapshot.is_stale(max_age_hours=max_age_hours):
                status_label = "STALE"
                exit_code = 1 if args.fail_if_stale else 0
            else:
                status_label = "FRESH"
                exit_code = 0

    if error_note is not None:
        sys.stderr.write(f"Erro no snapshot de threat intelligence: {error_note}\n")

    if args.format == "json":
        payload = {
            "status": status_label.lower(),
            "updated_at": updated_at,
            "cisa_kev_count": kev_count,
            "epss_count": epss_count,
            "sources": sources,
            "sha256": sha256_val,
            "max_age_hours": max_age_hours,
        }
        sys.stdout.write(f"{json.dumps(payload, indent=2, ensure_ascii=False)}\n")
    else:
        safe_updated = (
            sanitize_terminal_text(updated_at, single_line=True) if updated_at else "-"
        )
        safe_sha = (
            sanitize_terminal_text(sha256_val, single_line=True) if sha256_val else "-"
        )
        lines = [
            "SecSentinel Threat Intelligence Status",
            f"Status             : {status_label}",
            f"Atualizado em      : {safe_updated}",
            f"Entradas CISA KEV  : {kev_count}",
            f"Entradas FIRST EPSS: {epss_count}",
            f"Fontes             : {', '.join(sources) if sources else '-'}",
            f"SHA-256            : {safe_sha}",
            f"Validade (horas)   : {max_age_hours}",
        ]
        sys.stdout.write("\n".join(lines) + "\n")
    return exit_code


def _run_probe_url(args: argparse.Namespace) -> int:
    timeout = float(args.timeout)
    if not (0.5 <= timeout <= 30.0):
        sys.stderr.write("Erro: --timeout deve estar entre 0.5 e 30.0 segundos.\n")
        return 1

    import httpx

    from secsentinel.scanners.dast.engine import APIProber, SSRFResolutionError
    from secsentinel.scanners.network import (
        is_forbidden_hostname,
        is_forbidden_ip,
        parse_http_target,
        parse_ip_literal,
        sanitize_url_for_output,
    )

    target_url = str(args.url).strip()
    safe_target_url = sanitize_url_for_output(target_url)
    try:
        _scheme, hostname, _port = parse_http_target(target_url)
    except (ValueError, UnicodeError) as exc:
        sys.stderr.write(
            f"Erro ao validar URL alvo: {sanitize_terminal_text(str(exc), single_line=True)}\n"
        )
        return 1

    if is_forbidden_hostname(hostname):
        sys.stderr.write(
            "Erro de segurança: SSRF BLOCKED: Hostnames locais ou internos não são permitidos.\n"
        )
        return 1

    literal_ip = parse_ip_literal(hostname)
    if literal_ip is not None and is_forbidden_ip(literal_ip):
        sys.stderr.write(
            "Erro de segurança: SSRF BLOCKED: Endereço IP privado, loopback ou reservado.\n"
        )
        return 1

    prober = APIProber(
        timeout_seconds=timeout,
        probe_discovery=not bool(args.no_discovery),
    )
    try:
        findings = asyncio.run(prober.probe_endpoint(target_url))
    except SSRFResolutionError as exc:
        safe_msg = sanitize_terminal_text(str(exc), single_line=True)
        sys.stderr.write(f"Erro de segurança: {safe_msg}\n")
        return 1
    except (httpx.HTTPError, httpx.InvalidURL, ValueError, UnicodeError):
        sys.stderr.write(
            "Erro ao conectar ao endpoint alvo (URL inválida, falha de rede, TLS ou timeout).\n"
        )
        return 1

    findings.sort(key=lambda f: f.cvss_score, reverse=True)
    assessment = calculate_risk_assessment(findings)
    result = LocalScanResult(
        target=safe_target_url,
        files_scanned=1,
        assessment=assessment,
        findings=findings,
    )
    output = format_scan_json(result) if args.format == "json" else format_scan_text(result)
    sys.stdout.write(f"{output}\n")
    return 1 if _should_fail(result.assessment.verdict, args.fail_on) else 0


def _run_submit(args: argparse.Namespace) -> int:
    from secsentinel.submissions.archive import ArtifactValidationError
    from secsentinel.submissions.engine import (
        format_submission_json,
        format_submission_text,
        scan_local_path_as_artifact,
    )

    raw_target = str(args.target).strip()
    if not raw_target:
        sys.stderr.write("Erro: alvo de submissão vazio.\n")
        return 1
    if "\x00" in raw_target:
        sys.stderr.write("Erro: alvo de submissão contém byte nulo inválido.\n")
        return 1

    has_scheme = re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", raw_target) is not None
    if has_scheme and not raw_target.lower().startswith(("http://", "https://")):
        sys.stderr.write(
            "Erro de segurança: SSRF BLOCKED: Apenas esquemas http:// e https:// são permitidos.\n"
        )
        return 1

    use_intel = not bool(args.no_intel)
    if raw_target.lower().startswith(("http://", "https://")):
        timeout = float(args.timeout)
        if not math.isfinite(timeout) or not (0.5 <= timeout <= 30.0):
            sys.stderr.write("Erro: --timeout deve estar entre 0.5 e 30.0 segundos.\n")
            return 1

        import httpx

        from secsentinel.scanners.dast.engine import SSRFResolutionError
        from secsentinel.submissions.engine import scan_url_submission

        try:
            result = asyncio.run(
                scan_url_submission(
                    raw_target,
                    timeout_seconds=timeout,
                    probe_discovery=not bool(args.no_discovery),
                    intel_dir=args.intel_dir,
                    use_intel=use_intel,
                )
            )
        except SSRFResolutionError:
            sys.stderr.write(
                "Erro de segurança: SSRF BLOCKED: "
                "O destino resolve para um endereço não permitido.\n"
            )
            return 1
        except ValueError as exc:
            if "SSRF" in str(exc).upper():
                sys.stderr.write(
                    "Erro de segurança: SSRF BLOCKED: "
                    "O destino resolve para um endereço não permitido.\n"
                )
            else:
                safe_msg = sanitize_terminal_text(str(exc), max_len=240, single_line=True)
                sys.stderr.write(f"Erro de segurança: {safe_msg}\n")
            return 1
        except (httpx.HTTPError, httpx.InvalidURL, UnicodeError, OSError):
            sys.stderr.write(
                "Erro ao conectar ao endpoint alvo (falha de rede, TLS ou timeout).\n"
            )
            return 1
    else:
        if args.check_osv:
            try:
                from secsentinel.scanners.supply_chain.osv_client import OSVQueryError
            except ImportError:
                sys.stderr.write(
                    "Erro: dependência opcional de rede ('httpx') indisponível para --check-osv.\n"
                )
                return 1
            try:
                result = scan_local_path_as_artifact(
                    Path(raw_target),
                    intel_dir=args.intel_dir,
                    use_intel=use_intel,
                    check_osv=True,
                )
            except ArtifactValidationError as exc:
                safe_err = sanitize_terminal_text(str(exc), max_len=240, single_line=True)
                sys.stderr.write(f"Erro ao validar artefato: {safe_err}\n")
                return 1
            except OSVQueryError as exc:
                safe_osv = sanitize_terminal_text(str(exc), max_len=240, single_line=True)
                sys.stderr.write(f"Erro ao consultar OSV: {safe_osv}\n")
                return 1
        else:
            try:
                result = scan_local_path_as_artifact(
                    Path(raw_target),
                    intel_dir=args.intel_dir,
                    use_intel=use_intel,
                    check_osv=False,
                )
            except ArtifactValidationError as exc:
                safe_err = sanitize_terminal_text(str(exc), max_len=240, single_line=True)
                sys.stderr.write(f"Erro ao validar artefato: {safe_err}\n")
                return 1

    output = (
        format_submission_json(result, cache_hit=False)
        if args.format == "json"
        else format_submission_text(result, cache_hit=False)
    )
    ai_result, ai_ok = _run_optional_ai_analysis(
        args,
        findings=result.findings,
        target=result.artifact_name,
        assessment=result.assessment,
    )
    if ai_result is not None:
        output = _append_ai_output(output, ai_result, args.format)
    sys.stdout.write(f"{output}\n")
    deterministic_exit = 1 if _should_fail(result.assessment.verdict, args.fail_on) else 0
    if not ai_ok and bool(getattr(args, "ai_strict", False)):
        return 1
    return deterministic_exit


def _run_command(args: argparse.Namespace) -> int:
    if args.command == "create-admin":
        from pydantic import ValidationError

        from secsentinel.services.auth_service import UserAlreadyExistsError

        password = getpass.getpass("Senha do novo ADMIN: ")
        try:
            user = asyncio.run(create_admin_user(email=args.email, password=password))
        except ValidationError as exc:
            for err in exc.errors(include_input=False, include_url=False):
                loc = ".".join(str(p) for p in err.get("loc", ())) or "input"
                msg = sanitize_terminal_text(str(err.get("msg", "valor inválido")))
                sys.stderr.write(f"Erro de validação ({loc}): {msg}\n")
            return 1
        except UserAlreadyExistsError as exc:
            sys.stderr.write(f"Erro ao criar administrador: {exc}\n")
            return 1
        except (KeyboardInterrupt, EOFError):
            raise
        except Exception:
            sys.stderr.write("Erro: falha ao criar o usuário administrador.\n")
            return 1

        sys.stdout.write(f"Administrador criado com sucesso: {user.email} (role={user.role})\n")
        return 0

    if args.command == "scan-dir":
        from secsentinel.scanners.baseline import validate_days_bound

        if args.max_baseline_days is not None:
            try:
                validate_days_bound(args.max_baseline_days, "--max-baseline-days")
            except ValueError as exc:
                sys.stderr.write(f"Erro: {sanitize_terminal_text(str(exc), single_line=True)}\n")
                return 1

        if args.check_osv:
            try:
                from secsentinel.scanners.supply_chain.osv_client import OSVQueryError
            except ImportError:
                sys.stderr.write(
                    "Erro: dependência opcional de rede ('httpx') indisponível para --check-osv.\n"
                )
                return 1
            try:
                result = scan_directory(
                    Path(args.path),
                    exclude_patterns=args.exclude,
                    ignore_file=args.ignore_file,
                    check_osv=True,
                    max_baseline_days=args.max_baseline_days,
                    intel_dir=args.intel_dir,
                    use_intel=not bool(args.no_intel),
                )
            except ValueError as exc:
                sys.stderr.write(f"Erro ao executar scan-dir: {sanitize_terminal_text(str(exc))}\n")
                return 1
            except OSVQueryError as exc:
                safe_osv = sanitize_terminal_text(str(exc), single_line=True)
                sys.stderr.write(f"Erro ao consultar OSV: {safe_osv}\n")
                return 1
        else:
            try:
                result = scan_directory(
                    Path(args.path),
                    exclude_patterns=args.exclude,
                    ignore_file=args.ignore_file,
                    check_osv=False,
                    max_baseline_days=args.max_baseline_days,
                    intel_dir=args.intel_dir,
                    use_intel=not bool(args.no_intel),
                )
            except ValueError as exc:
                sys.stderr.write(f"Erro ao executar scan-dir: {sanitize_terminal_text(str(exc))}\n")
                return 1

        if args.exclude and result.files_scanned == 0:
            sys.stderr.write("Aviso: nenhum arquivo analisado após aplicar filtros --exclude.\n")
        if result.suppressed_count > 0:
            sys.stderr.write(
                f"Aviso: {result.suppressed_count} achado(s) suprimido(s) pelo baseline.\n"
            )
        if result.long_lived_baseline_count > 0:
            sys.stderr.write(
                f"Aviso: {result.long_lived_baseline_count} entrada(s) de baseline "
                "com validade superior a 365 dias.\n"
            )
        output = format_scan_json(result) if args.format == "json" else format_scan_text(result)
        ai_result, ai_ok = _run_optional_ai_analysis(
            args,
            findings=result.findings,
            target=result.target,
            assessment=result.assessment,
        )
        if ai_result is not None:
            output = _append_ai_output(output, ai_result, args.format)
        sys.stdout.write(f"{output}\n")
        deterministic_exit = 1 if _should_fail(result.assessment.verdict, args.fail_on) else 0
        if not ai_ok and bool(getattr(args, "ai_strict", False)):
            return 1
        return deterministic_exit

    if args.command == "probe-url":
        return _run_probe_url(args)

    if args.command == "submit":
        return _run_submit(args)

    if args.command == "sync-intel":
        return _run_sync_intel(args)

    if args.command == "intel-status":
        return _run_intel_status(args)

    return 1


def _format_os_error(exc: OSError) -> str:
    if isinstance(exc, PermissionError):
        return "Erro: permissão negada ao acessar o caminho alvo.\n"
    if isinstance(exc, FileNotFoundError):
        return "Erro: caminho alvo não encontrado.\n"
    return "Erro: não foi possível acessar o caminho alvo.\n"


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return _run_command(args)
    except KeyboardInterrupt:
        sys.stderr.write("Operação interrompida pelo usuário.\n")
        return 130
    except EOFError:
        sys.stderr.write("Entrada encerrada inesperadamente.\n")
        return 1
    except OSError as exc:
        sys.stderr.write(_format_os_error(exc))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
