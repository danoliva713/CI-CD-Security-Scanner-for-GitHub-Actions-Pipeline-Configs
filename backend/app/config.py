"""Configuration management for PipelineShield."""

from typing import List
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    """Application settings."""

    database_url: str = "sqlite:///./data/pipelineshield.db"
    repos_path: str = "/repos"
    cors_origins: str = "http://localhost:3000,http://localhost:5173"
    ruleset_path: str = "/app/config/ruleset.yaml"

    @property
    def cors_origins_list(self) -> List[str]:
        """Parse CORS origins string into list."""
        return [origin.strip() for origin in self.cors_origins.split(",")]

    class Config:
        env_file = ".env"
        case_sensitive = False


settings = Settings()
