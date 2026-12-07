from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")
    database_url: str = "sqlite:///./aegis.db"
    checkpoint_database_url: str | None = None
    redis_url: str | None = None
    model: str = "anthropic:claude-sonnet-4-5"
    api_url: str = "http://localhost:8000"
    artifact_dir: str = "./artifacts"
    api_key: str | None = None
    require_api_key: bool = True
    oidc_issuer: str | None = None
    oidc_audience: str | None = None
    oidc_jwks_url: str | None = None
    scan_timeout_seconds: int = 900
    scan_lease_seconds: int = 120
    scanner_mode: str = "disabled"
    scanner_container_image: str | None = None
    scanner_container_network: str = "aegis_default"
    auto_migrate_dev: bool = True
    worker_poll_seconds: float = 1.0
    api_rate_limit_per_minute: int = 120


settings = Settings()
