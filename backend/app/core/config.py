"""Application configuration backed by environment variables."""

from functools import lru_cache
from pathlib import Path
from typing import List

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


ROOT_DIR = Path(__file__).resolve().parents[3]
BACKEND_DIR = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    """Runtime settings for APISentinel backend."""

    model_config = SettingsConfigDict(
        env_file=str(ROOT_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "APISentinel"
    app_version: str = "1.0.0"
    environment: str = "development"
    debug: bool = False

    # Database
    database_url: str = f"sqlite:///{(BACKEND_DIR / 'apisentinel.db').as_posix()}"

    # Security & JWT
    secret_key: str = Field(
        default="apisentinel-dev-secret-key-change-before-production-32chars",
        min_length=16,
    )
    encryption_key: str = ""
    access_token_expire_minutes: int = 120
    jwt_algorithm: str = "HS256"

    # CORS
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    # SSRF Protection & Local Vulnerable Lab Allowlist
    local_lab_allowed_hosts: str = "127.0.0.1:8001,localhost:8001,lab:8001"
    http_timeout_seconds: float = 10.0
    max_openapi_upload_bytes: int = 5 * 1024 * 1024

    # OWASP ZAP Integration
    zap_enabled: bool = False
    zap_api_url: str = "http://localhost:8080"
    zap_api_key: str = ""

    # Optional AI Security Assistant
    ai_provider: str = "none"
    ai_api_url: str = "https://api.openai.com/v1/chat/completions"
    ai_model: str = "gpt-4o-mini"
    ai_api_key: str = ""

    # Reports Storage
    reports_dir: str = str(ROOT_DIR / "reports")

    # Seed defaults for local bootstrap
    seed_default_users: bool = True

    @property
    def cors_origin_list(self) -> List[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    @property
    def lab_allowed_host_set(self) -> set[str]:
        return {h.strip().lower() for h in self.local_lab_allowed_hosts.split(",") if h.strip()}

    @property
    def resolved_reports_dir(self) -> Path:
        path = Path(self.reports_dir)
        if not path.is_absolute():
            path = (BACKEND_DIR / path).resolve()
        path.mkdir(parents=True, exist_ok=True)
        return path


@lru_cache
def get_settings() -> Settings:
    return Settings()
