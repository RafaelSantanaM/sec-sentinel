# Guia de Contribuição (Contributing)

Obrigado por contribuir com o **SecSentinel**! Este guia resume os padrões técnicos e de segurança adotados no repositório.

## Configuração Local

O desenvolvimento e a validação são feitos com Python 3.12+ em ambiente virtual isolado (no Windows, recomenda-se WSL2):

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

No Windows com WSL2 Kali, por exemplo, o venv de verificação pode ser ativado antes de rodar os comandos de lint e teste.

## Arquitetura e Regras Inegociáveis

1. **Pureza de Domínio (Clean Architecture):** módulos puros em `src/secsentinel/scanners/` e `src/secsentinel/services/cvss.py` devem usar apenas biblioteca padrão Python (exceto `httpx` nos clientes de rede opt-in/DAST) e **nunca** importar FastAPI, SQLAlchemy, Redis ou `secsentinel.core.config.settings`.
2. **Segurança em Primeiro Lugar:**
   - Utilize quantificadores regex limitados (evite backtracking catastrófico / ReDoS).
   - Sempre redija segredos via `redact_secret()` / `redact_and_sanitize()` antes de criar `RawFinding`.
   - Nunca siga symlinks ou reparse points em travessias de diretório.
   - Aplique validação *fail-closed* e sanitize saídas de terminal/erros (sem vazar tracebacks ou credenciais).
3. **Sem Segredos Reais em Testes:** jamais insira credenciais reais ou strings que simulem tokens reais em um único literal nos testes; use concatenação de strings quando necessário para não poluir scanners.
4. **Convenções de Idioma e Estilo:**
   - Docstrings, comentários e mensagens de CLI/API em **português** (documentação arquitetural bilíngue ou em português, alinhada aos ADRs).
   - Tipagem estrita (`mypy --strict`), formatação compatível com Ruff (`line-length = 100`) e conformidade com regras Bandit (`select = ["S"]`).

## Fluxo de Pull Request e Commits

- Utilize [Conventional Commits](https://www.conventionalcommits.org/pt-br/v1.0.0/) (`feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `chore:`).
- Crie branches curtas e focadas a partir de `main`.
- Adicione testes unitários focados para toda mudança de comportamento ou correção de segurança.
- Não adicione novas dependências de runtime sem justificativa técnica em ADR.

## Verificações Obrigatórias antes do PR

```bash
make lint        # Ruff (incl. regras Bandit S) + MyPy strict
make test        # Pytest com cobertura >= 85%
make self-scan   # Dogfooding offline: scan-dir src --format text --fail-on warn
```

Ou execute tudo de uma vez com `make ci`.

Para testes locais sem `.env`, defina as variáveis de ambiente efêmeras de teste:

```bash
ENVIRONMENT=testing DEBUG=false \
  JWT_SECRET_KEY='ci_pipeline_ephemeral_test_secret_with_at_least_32_bytes!' \
  POSTGRES_USER=secsentinel_ci POSTGRES_PASSWORD=secsentinel_ci_password \
  POSTGRES_HOST=localhost POSTGRES_PORT=5432 POSTGRES_DB=secsentinel_test \
  REDIS_URL='redis://localhost:6379/0' \
  pytest
```
