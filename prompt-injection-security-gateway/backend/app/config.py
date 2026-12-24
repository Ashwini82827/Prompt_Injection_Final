from functools import lru_cache
from typing import List
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Centralized configuration loaded from environment variables."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_NAME: str = "Prompt Injection Security Gateway"
    APP_VERSION: str = "1.0.0"
    APP_ENV: str = "development"
    API_V1_PREFIX: str = "/api/v1"

    # PostgreSQL (Required primary datastore; no silent SQLite fallback)
    DATABASE_URL: str = "postgresql+psycopg://postgres:postgres@localhost:5432/prompt_gateway"

    # Optional Redis
    REDIS_URL: str = "redis://localhost:6379/0"

    # Security & JWT
    JWT_SECRET_KEY: str = "dev-insecure-change-me-in-production-32chars"
    JWT_ALGORITHM: str = "HS256"
    JWT_EXPIRE_MINUTES: int = 120
    CORS_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173,http://localhost:5000,http://127.0.0.1:5000"
    RATE_LIMIT_PER_MINUTE: int = 60

    # LLM Provider
    LLM_PROVIDER: str = "gemini"
    LLM_API_KEY: str = ""
    LLM_MODEL: str = "gemini-2.5-flash"
    LLM_TIMEOUT_SECONDS: int = 20

    # ML Classifier
    ML_MODEL_NAME: str = "distilbert-base-uncased"
    ML_LOCAL_MODEL_DIR: str = ""
    ML_ENABLED: bool = True
    ML_CONFIDENCE_THRESHOLD: float = 0.65

    # Risk & Policy Defaults
    ALLOW_MAX_SCORE: int = 30
    FLAG_MAX_SCORE: int = 70
    BLOCK_MIN_SCORE: int = 71
    DEFAULT_FLAG_MODE: str = "HOLD_FOR_APPROVAL"

    WEIGHT_RULE: float = 0.35
    WEIGHT_ML: float = 0.25
    WEIGHT_STRUCTURAL: float = 0.20
    WEIGHT_TRUST: float = 0.20

    # Input & Document Limits
    MAX_PROMPT_CHARS: int = 12000
    MAX_UPLOAD_SIZE_BYTES: int = 16 * 1024 * 1024
    MAX_BATCH_FILES: int = 10
    MAX_EXTRACTED_CHARS: int = 100000
    MAX_PDF_PAGES: int = 100
    MAX_SHEETS: int = 20
    MAX_SLIDES: int = 100
    UPLOAD_TEMP_DIR: str = "temp_uploads"

    # Optional OCR / Legacy Conversion
    OCR_ENABLED: bool = True
    LIBREOFFICE_CONVERSION_ENABLED: bool = False
    LIBREOFFICE_PATH: str = "soffice"

    # First-Admin Seed
    DEFAULT_ADMIN_USERNAME: str = "admin"
    DEFAULT_ADMIN_EMAIL: str = "admin@gateway.local"
    DEFAULT_ADMIN_PASSWORD: str = "ChangeMeAdmin!2026"

    @property
    def cors_origin_list(self) -> List[str]:
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
