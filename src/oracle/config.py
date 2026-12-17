from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="ORACLE_", env_file=".env", extra="ignore")

    env: str = "dev"
    database_url: str = "postgresql://oracle:oracle@localhost:5432/oracle"
    redis_url: str = "redis://localhost:6379/0"
    nats_url: str = "nats://localhost:4222"

    nvd_api_key: str | None = None
    nvd_base_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    kev_url: str = (
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    )
    epss_url: str = "https://api.first.org/data/v1/epss"
    http_timeout: float = 20.0

    # Abaixo desse score de confiança, o risco vira INCONCLUSIVE.
    min_confidence: float = 0.35
    # Acima desse nível de risco, sempre exige revisão humana.
    always_review_levels: tuple[str, ...] = ("CRITICAL", "HIGH")


@lru_cache
def get_settings() -> Settings:
    return Settings()
