"""Application configuration via environment variables."""

from pydantic import field_validator
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    """PayGrid API configuration.

    All values are read from environment variables. Defaults are for local
    development only -- production values come from AWS Secrets Manager via
    ExternalSecret -> k8s secret -> env.
    """

    # -- general --
    ENVIRONMENT: str = "development"
    DEBUG: bool = False
    LOG_LEVEL: str = "INFO"
    APP_VERSION: str = "0.14.2"

    # -- server --
    HOST: str = "0.0.0.0"
    PORT: int = 8000
    WORKERS: int = 4

    # -- database --
    DATABASE_URL: str = "postgresql+asyncpg://paygrid:paygrid@localhost:5432/paygrid"
    DB_POOL_SIZE: int = 20
    DB_MAX_OVERFLOW: int = 10
    DB_POOL_TIMEOUT: int = 30
    DB_ECHO: bool = False

    # -- redis --
    REDIS_URL: str = "redis://localhost:6379/0"
    REDIS_KEY_PREFIX: str = "pg:"

    # -- celery --
    CELERY_BROKER_URL: str = "redis://localhost:6379/1"
    CELERY_RESULT_BACKEND: str = "redis://localhost:6379/2"

    # -- stripe --
    STRIPE_SECRET_KEY: str = ""
    STRIPE_WEBHOOK_SECRET: str = ""
    STRIPE_API_VERSION: str = "2024-06-20"

    # -- plaid --
    PLAID_CLIENT_ID: str = ""
    PLAID_SECRET: str = ""
    PLAID_ENV: str = "sandbox"  # sandbox | development | production

    # -- auth --
    API_KEY_HEADER: str = "X-API-Key"
    # paths that skip auth
    AUTH_EXEMPT_PATHS: list[str] = ["/health", "/ready", "/docs", "/openapi.json"]

    # -- cors --
    CORS_ORIGINS: list[str] = ["http://localhost:3000"]

    # -- rate limiting --
    RATE_LIMIT_PER_MINUTE: int = 600
    RATE_LIMIT_BURST: int = 50

    # -- settlements --
    SETTLEMENT_SCHEDULE_CRON: str = "0 6 * * *"  # 6am UTC daily
    SETTLEMENT_MIN_AMOUNT_CENTS: int = 100  # $1 minimum payout

    # -- webhooks --
    WEBHOOK_TIMEOUT_SECONDS: int = 15
    WEBHOOK_MAX_RETRIES: int = 5

    # -- sentry --
    SENTRY_DSN: str | None = None
    SENTRY_TRACES_SAMPLE_RATE: float = 0.1

    # -- datadog --
    DD_SERVICE: str = "paygrid-api"
    DD_ENV: str = "development"
    DD_AGENT_HOST: str = "localhost"

    @field_validator("CORS_ORIGINS", mode="before")
    @classmethod
    def parse_cors(cls, v):
        if isinstance(v, str):
            return [origin.strip() for origin in v.split(",")]
        return v

    model_config = {
        "env_prefix": "",
        "env_file": ".env",
        "env_file_encoding": "utf-8",
        "case_sensitive": True,
    }


settings = Settings()
