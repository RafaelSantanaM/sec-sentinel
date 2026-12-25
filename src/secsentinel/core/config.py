import math
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from pydantic import PostgresDsn, SecretStr, ValidationInfo, computed_field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from secsentinel.ai.models import AI_MAX_TIMEOUT_SECONDS, MODEL_NAME_RE
from secsentinel.scanners.network import parse_http_target

_OLLAMA_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})


class Settings(BaseSettings):
    """
    Configurações globais validadas na inicialização (Fail-Fast).
    Se uma variável crítica estiver ausente ou insegura, a aplicação não sobe.
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
    )

    ENVIRONMENT: Literal["development", "testing", "staging", "production"]
    PROJECT_NAME: str = "SecSentinel"
    DEBUG: bool = False

    # SEGURANÇA: SecretStr mascara o valor em logs e stack traces (ex: SecretStr('**********'))
    JWT_SECRET_KEY: SecretStr
    JWT_ALGORITHM: Literal["HS256", "RS256"] = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 15

    POSTGRES_USER: str
    POSTGRES_PASSWORD: SecretStr
    POSTGRES_DB: str
    POSTGRES_HOST: str = "127.0.0.1"
    POSTGRES_PORT: int = 5432

    REDIS_URL: str = "redis://127.0.0.1:6379/0"

    SECSENTINEL_INTEL_DIR: str = ""
    THREAT_INTEL_SYNC_ENABLED: bool = True
    THREAT_INTEL_SYNC_INTERVAL_HOURS: int = 12
    THREAT_INTEL_MAX_AGE_HOURS: int = 48

    SECSENTINEL_AI_ENABLED: bool = False
    SECSENTINEL_AI_DEFAULT_PROVIDER: Literal[
        "ollama", "gemini", "openai", "openai_compatible"
    ] = "ollama"
    SECSENTINEL_AI_DEFAULT_MODEL: str = ""
    SECSENTINEL_AI_API_KEY: SecretStr | None = None
    SECSENTINEL_OLLAMA_BASE_URL: str = "http://127.0.0.1:11434"
    SECSENTINEL_AI_ALLOWED_HOSTS: str = ""
    SECSENTINEL_AI_TIMEOUT_SECONDS: float = 25.0

    @field_validator("SECSENTINEL_AI_DEFAULT_MODEL")
    @classmethod
    def validate_ai_default_model(cls, v: str) -> str:
        """Valida o nome de modelo padrão quando configurado."""
        stripped = v.strip()
        if not stripped:
            return ""
        if ".." in stripped or MODEL_NAME_RE.fullmatch(stripped) is None:
            raise ValueError("SECSENTINEL_AI_DEFAULT_MODEL contém formato inválido.")
        return stripped

    @field_validator("SECSENTINEL_OLLAMA_BASE_URL")
    @classmethod
    def validate_ollama_base_url(cls, v: str) -> str:
        """Restringe Ollama exclusivamente a endereços de loopback sem query/fragment/subpath."""
        stripped = v.strip()
        if not stripped:
            return ""
        try:
            _scheme, canonical_host, _port = parse_http_target(stripped)
            parsed = urlsplit(stripped)
        except (ValueError, UnicodeError) as exc:
            raise ValueError("SECSENTINEL_OLLAMA_BASE_URL inválida.") from exc
        if canonical_host not in _OLLAMA_LOOPBACK_HOSTS:
            raise ValueError(
                "SECSENTINEL_OLLAMA_BASE_URL deve apontar exclusivamente para loopback "
                "(127.0.0.1, localhost ou ::1)."
            )
        if parsed.query or parsed.fragment or parsed.path.rstrip("/"):
            raise ValueError(
                "SECSENTINEL_OLLAMA_BASE_URL não pode conter subcaminho, query ou fragment."
            )
        return stripped.rstrip("/")

    @field_validator("SECSENTINEL_AI_TIMEOUT_SECONDS")
    @classmethod
    def validate_ai_timeout_seconds(cls, v: float) -> float:
        """Garante timeout finito de IA entre 1.0 e 60.0 segundos."""
        if (
            isinstance(v, bool)
            or not isinstance(v, (int, float))
            or not math.isfinite(float(v))
            or not (1.0 <= float(v) <= AI_MAX_TIMEOUT_SECONDS)
        ):
            raise ValueError(
                "SECSENTINEL_AI_TIMEOUT_SECONDS deve estar entre 1.0 e "
                f"{AI_MAX_TIMEOUT_SECONDS:.1f}."
            )
        return float(v)

    @field_validator("SECSENTINEL_INTEL_DIR")
    @classmethod
    def validate_secsentinel_intel_dir(cls, v: str) -> str:
        """Rejeita bytes nulos e exige caminho absoluto quando configurado."""
        if "\x00" in v:
            raise ValueError("A variável SECSENTINEL_INTEL_DIR não pode conter bytes nulos.")
        stripped = v.strip()
        if stripped and not Path(stripped).is_absolute():
            raise ValueError("A variável SECSENTINEL_INTEL_DIR deve ser um caminho absoluto.")
        return v

    @field_validator("THREAT_INTEL_SYNC_INTERVAL_HOURS")
    @classmethod
    def validate_intel_sync_interval(cls, v: int) -> int:
        """Garante intervalo periódico de sincronização entre 1 e 168 horas."""
        if not (1 <= v <= 168):
            raise ValueError("THREAT_INTEL_SYNC_INTERVAL_HOURS deve estar entre 1 e 168.")
        return v

    @field_validator("THREAT_INTEL_MAX_AGE_HOURS")
    @classmethod
    def validate_intel_max_age(cls, v: int) -> int:
        """Garante validade máxima de snapshot entre 1 e 8760 horas."""
        if not (1 <= v <= 8760):
            raise ValueError("THREAT_INTEL_MAX_AGE_HOURS deve estar entre 1 e 8760.")
        return v

    @field_validator("JWT_SECRET_KEY")
    @classmethod
    def validate_jwt_secret_strength(cls, v: SecretStr) -> SecretStr:
        """
        Impede chaves fracas, placeholders públicos (CWE-1392/CWE-798) ou chaves de baixa
        diversidade (CWE-321) que seriam facilmente forjadas ou quebradas offline.
        Exige no mínimo 32 caracteres (256 bits para HS256 conforme RFC 7518) e >= 10
        caracteres distintos.
        """
        secret_value = v.get_secret_value()
        known_placeholders = {
            "gere_uma_chave_hexadecimal_forte_com_pelo_menos_32_caracteres_aqui",
            "change_me",
            "changeme",
        }
        if secret_value.strip().lower() in known_placeholders:
            raise ValueError(
                "A variável JWT_SECRET_KEY utiliza um valor placeholder público conhecido! "
                "Gere uma chave exclusiva com: `openssl rand -hex 32`."
            )
        if len(secret_value) < 32:
            raise ValueError(
                "A variável JWT_SECRET_KEY é insegura! "
                "Deve conter no mínimo 32 caracteres (256 bits). "
                "Gere uma chave forte com: `openssl rand -hex 32`."
            )
        if len(set(secret_value)) < 10:
            raise ValueError(
                "A variável JWT_SECRET_KEY possui baixa diversidade/entropia "
                "(mínimo de 10 caracteres distintos). "
                "Gere uma chave forte com: `openssl rand -hex 32`."
            )
        return v

    @field_validator("DEBUG")
    @classmethod
    def prevent_debug_in_production(cls, v: bool, info: ValidationInfo) -> bool:
        """Garante que DEBUG=True jamais seja ativado em produção."""
        env = info.data.get("ENVIRONMENT")
        if env == "production" and v is True:
            raise ValueError(
                "SECURITY VIOLATION: DEBUG não pode ser True em ambiente de produção!"
            )
        return v

    @computed_field(repr=False)  # type: ignore[prop-decorator]
    @property
    def sqlalchemy_database_uri(self) -> str:
        """Constrói a URI assíncrona do PostgreSQL de forma segura."""
        dsn = PostgresDsn.build(
            scheme="postgresql+asyncpg",
            username=self.POSTGRES_USER,
            password=self.POSTGRES_PASSWORD.get_secret_value(),
            host=self.POSTGRES_HOST,
            port=self.POSTGRES_PORT,
            path=self.POSTGRES_DB,
        )
        return str(dsn)


# Instância singleton carregada na importação
settings = Settings()  # type: ignore[call-arg]
