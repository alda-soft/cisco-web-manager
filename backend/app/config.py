from functools import lru_cache
from urllib.parse import unquote, urlsplit

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_NAME: str = "Cisco Web Manager"
    ENVIRONMENT: str = "development"
    DEBUG: bool = True

    DATABASE_URL: str = "sqlite:///./cisco_web_manager.db"
    REDIS_URL: str = ""

    JWT_SECRET_KEY: str = "dev-only-change-me-in-production-super-secret-key"
    VAULT_MASTER_KEY: str = ""
    VAULT_MASTER_KEY_OLD: str = ""
    SSH_HOST_KEY_POLICY: str = "tofu"
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 480
    IDLE_TIMEOUT_MINUTES: int = 30
    MAX_FAILED_LOGINS: int = 5
    LOCKOUT_MINUTES: int = 15

    CORS_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173"

    INIT_ADMIN_USERNAME: str = "admin"
    INIT_ADMIN_PASSWORD: str = "Admin123!"
    INIT_ADMIN_EMAIL: str = "admin@corp.local"

    SEED_DEMO_DATA: bool = True

    @property
    def is_development(self) -> bool:
        return self.ENVIRONMENT.strip().lower() == "development"

    @property
    def cors_origins_list(self) -> list[str]:
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]


DEFAULT_JWT_SECRET_KEY = "dev-only-change-me-in-production-super-secret-key"
DEFAULT_INIT_ADMIN_PASSWORD = "Admin123!"
MIN_JWT_DISTINCT_CHARS = 10


def validate_startup_settings(settings: Settings) -> None:
    """Refuse to start outside development with built-in / weak secrets or demo data enabled."""
    if settings.is_development:
        return

    problems: list[str] = []

    jwt_key = settings.JWT_SECRET_KEY.strip()
    if (
        not jwt_key
        or jwt_key == DEFAULT_JWT_SECRET_KEY
        or len(jwt_key) < 32
        or jwt_key.upper().startswith("CHANGE_ME")
    ):
        problems.append("JWT_SECRET_KEY varsayılan/boş/32 karakterden kısa veya CHANGE_ME ile başlıyor")
    elif len(set(jwt_key)) < MIN_JWT_DISTINCT_CHARS:
        # 16 would reject ~23% of valid token_hex(32) keys (hex has only 16 symbols); 10 rejects ~1e-12 of them
        problems.append(
            f"JWT_SECRET_KEY en az {MIN_JWT_DISTINCT_CHARS} farklı karakter içermelidir (rastgele üretilmiş anahtar kullanın)"
        )

    vault_key = settings.VAULT_MASTER_KEY.strip()
    if not vault_key:
        problems.append("VAULT_MASTER_KEY boş")
    else:
        try:
            from cryptography.fernet import Fernet

            Fernet(vault_key.encode("utf-8"))
        except Exception:
            problems.append("VAULT_MASTER_KEY geçerli bir Fernet anahtarı değil")

    admin_pw = settings.INIT_ADMIN_PASSWORD
    if admin_pw == DEFAULT_INIT_ADMIN_PASSWORD or admin_pw.strip().upper().startswith("CHANGE_ME"):
        problems.append("INIT_ADMIN_PASSWORD varsayılan değerde veya CHANGE_ME ile başlıyor")
    elif not admin_pw:
        problems.append("INIT_ADMIN_PASSWORD boş")
    else:
        from app.schemas.user import validate_password_strength  # local import: schemas must not load at config import time

        try:
            validate_password_strength(admin_pw)
        except ValueError:
            problems.append(
                "INIT_ADMIN_PASSWORD yeterince güçlü değil (en az 10 karakter; küçük/büyük harf, rakam, sembolden en az 3 tür)"
            )

    redis_url = settings.REDIS_URL.strip()
    if redis_url:
        try:
            redis_pw = unquote(urlsplit(redis_url).password or "")
        except ValueError:
            redis_pw = ""
        if not redis_pw or redis_pw.upper().startswith("CHANGE_ME"):
            problems.append("REDIS_URL içindeki parola boş veya CHANGE_ME ile başlıyor")

    if settings.SEED_DEMO_DATA:
        problems.append("SEED_DEMO_DATA geliştirme dışı ortamda true olamaz")

    if problems:
        raise RuntimeError(
            "Güvensiz yapılandırma nedeniyle uygulama başlatılmadı (ENVIRONMENT="
            f"{settings.ENVIRONMENT!r}): " + "; ".join(problems) + "."
        )


@lru_cache
def get_settings() -> Settings:
    return Settings()
