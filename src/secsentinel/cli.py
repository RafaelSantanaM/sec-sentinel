from __future__ import annotations

import argparse
import asyncio
import getpass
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
from secsentinel.services.risk_engine import SecurityVerdict, calculate_risk_assessment

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

    from secsentinel.models.user import User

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


def _should_fail(verdict: SecurityVerdict, fail_on: str) -> bool:
    if fail_on == "block":
        return verdict == SecurityVerdict.BLOCK
    if fail_on == "warn":
        return verdict in (SecurityVerdict.WARN, SecurityVerdict.BLOCK)
    return False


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
    return parser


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
        sys.stdout.write(f"{output}\n")
        return 1 if _should_fail(result.assessment.verdict, args.fail_on) else 0

    if args.command == "probe-url":
        return _run_probe_url(args)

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
