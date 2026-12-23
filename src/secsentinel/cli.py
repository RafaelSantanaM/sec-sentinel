from __future__ import annotations

import argparse
import asyncio
import getpass
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import TYPE_CHECKING

from secsentinel.scanners.local_scanner import (
    format_scan_json,
    format_scan_text,
    scan_directory,
)
from secsentinel.scanners.sanitize import sanitize_terminal_text
from secsentinel.services.risk_engine import SecurityVerdict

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
        help="Executa varredura offline (Secrets + SAST) em um diretório local.",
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
    return parser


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
        try:
            result = scan_directory(Path(args.path), exclude_patterns=args.exclude)
        except ValueError as exc:
            sys.stderr.write(f"Erro ao executar scan-dir: {sanitize_terminal_text(str(exc))}\n")
            return 1

        if args.exclude and result.files_scanned == 0:
            sys.stderr.write("Aviso: nenhum arquivo analisado após aplicar filtros --exclude.\n")
        output = format_scan_json(result) if args.format == "json" else format_scan_text(result)
        sys.stdout.write(f"{output}\n")
        return 1 if _should_fail(result.assessment.verdict, args.fail_on) else 0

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
