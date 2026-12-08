import secrets
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    database_url: str = "sqlite:///./security_platform.db"
    jwt_secret: str = ""
    persistent_secret: bool = False
    cors_origins: str = "http://localhost:5173"
    lab_hosts: str = "localhost,127.0.0.1,::1"
    lab_ports: str = "8001,8080,8765"
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")


settings = Settings()
settings.persistent_secret = bool(settings.jwt_secret)
if not settings.jwt_secret:
    # Ephemeral development key; set JWT_SECRET for stable sessions across restarts.
    settings.jwt_secret = secrets.token_urlsafe(48)
