from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")
    database_url: str = "sqlite:///./aegis.db"
    checkpoint_database_url: str | None = None
    redis_url: str | None = None
    model: str = "anthropic:claude-sonnet-4-5"
    api_url: str = "http://localhost:8000"
    artifact_dir: str = "./artifacts"


settings = Settings()
