import secrets
from typing import List, Optional

from pydantic import Field, computed_field
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    # Application
    APP_NAME: str = "OSINT-RCE-Enterprise"
    APP_VERSION: str = "1.0.0"
    ENVIRONMENT: str = Field(
        default="development", description="development, staging, production"
    )
    DEBUG: bool = Field(default=False, description="Enable debug mode - MUST be false in production")
    LOG_LEVEL: str = Field(default="INFO", description="Logging level")

    # API
    API_PREFIX: str = "/api/v1"
    DOCS_URL: str = "/docs"
    REDOC_URL: str = "/redoc"
    OPENAPI_URL: str = "/openapi.json"

    # Server
    HOST: str = "0.0.0.0"  # nosec: B104 - required for container networking
    PORT: int = 8000
    WORKERS: int = 4

    # Security
    SECRET_KEY: str = Field(default_factory=lambda: secrets.token_urlsafe(48))
    ALGORITHM: str = "RS256"
    JWKS_URI: Optional[str] = None
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 15
    REFRESH_TOKEN_EXPIRE_DAYS: int = 1
    PASSWORD_MIN_LENGTH: int = 16
    BCRYPT_ROUNDS: int = 14

    # CORS - stored as comma-separated string, parsed via property
    # NO WILDCARD ORIGINS WITH CREDENTIALS - explicit origins only
    CORS_ORIGINS_STR: str = Field(
        default="", alias="CORS_ORIGINS"
    )
    CORS_ALLOW_CREDENTIALS: bool = False
    CORS_ALLOW_METHODS: List[str] = ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
    CORS_ALLOW_HEADERS: List[str] = ["Authorization", "Content-Type", "X-Request-ID"]

    @computed_field
    @property
    def CORS_ORIGINS(self) -> List[str]:
        """Parse CORS_ORIGINS_STR into a list - empty in production, must be set via env"""
        if isinstance(self.CORS_ORIGINS_STR, str) and self.CORS_ORIGINS_STR.strip():
            return [
                origin.strip()
                for origin in self.CORS_ORIGINS_STR.split(",")
                if origin.strip()
            ]
        if self.ENVIRONMENT == "development":
            return ["http://localhost:3000", "http://localhost:8000"]
        return []

    # Database - NO DEFAULT PASSWORD - must be set via environment
    DATABASE_URL: str = Field(
        default="",
        description="PostgreSQL connection URL with sslmode=verify-full for production"
    )
    DATABASE_POOL_SIZE: int = 20
    DATABASE_MAX_OVERFLOW: int = 10
    DATABASE_POOL_TIMEOUT: int = 30
    DATABASE_POOL_RECYCLE: int = 3600

    # Redis - NO DEFAULT PASSWORD - must be set via environment
    REDIS_URL: str = Field(default="", description="Redis connection URL with TLS (rediss://) for production")
    REDIS_MAX_CONNECTIONS: int = 50
    REDIS_SOCKET_TIMEOUT: int = 5
    REDIS_SOCKET_CONNECT_TIMEOUT: int = 5

    # Celery
    CELERY_BROKER_URL: str = Field(default="", validation_alias="REDIS_URL")
    CELERY_RESULT_BACKEND: str = Field(default="", validation_alias="REDIS_URL")
    CELERY_TASK_TRACK_STARTED: bool = True
    CELERY_TASK_TIME_LIMIT: int = 3600
    CELERY_WORKER_PREFETCH_MULTIPLIER: int = 2

    # Rate Limiting - FAIL CLOSED by default
    RATE_LIMIT_ENABLED: bool = True
    RATE_LIMIT_REQUESTS: int = 50
    RATE_LIMIT_WINDOW: int = 60
    RATE_LIMIT_FAIL_CLOSED: bool = True

    # External APIs - Rotate quarterly
    SHODAN_API_KEY: Optional[str] = None
    CENSYS_API_ID: Optional[str] = None
    CENSYS_API_SECRET: Optional[str] = None
    VIRUSTOTAL_API_KEY: Optional[str] = None
    NVD_API_KEY: Optional[str] = None

    # Email
    SMTP_HOST: Optional[str] = None
    SMTP_PORT: int = 587
    SMTP_USER: Optional[str] = None
    SMTP_PASSWORD: Optional[str] = None
    SMTP_TLS: bool = True
    EMAIL_FROM: str = "security@yourdomain.com"

    # File Upload
    MAX_UPLOAD_SIZE: int = 10 * 1024 * 1024  # 10MB
    UPLOAD_DIR: str = "/var/uploads"
    ALLOWED_EXTENSIONS: List[str] = [".csv", ".json", ".xlsx", ".txt"]

    # Monitoring
    SENTRY_DSN: Optional[str] = None
    PROMETHEUS_ENABLED: bool = True
    METRICS_PORT: int = 9090

    # Feature Flags - Minimal attack surface
    FEATURE_OSINT_SCANNING: bool = True
    FEATURE_VULN_INTELLIGENCE: bool = True
    FEATURE_RISK_ASSESSMENT: bool = True
    FEATURE_COMPLIANCE_MAPPING: bool = True
    FEATURE_THREAT_MODELING: bool = False
    FEATURE_RCE_SCANNER: bool = False  # DISABLED - passive detection only

    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"
        case_sensitive = True
        extra = "ignore"
        populate_by_name = True


settings = Settings()