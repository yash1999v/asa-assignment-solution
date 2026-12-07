import os
import secrets

ENVIRONMENT = os.getenv("VULNTRACKER_ENV", "development").lower()

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./vulntracker.db")

_env_secret_key = os.getenv("SECRET_KEY")
if not _env_secret_key:
    if ENVIRONMENT == "production":
        raise RuntimeError("SECRET_KEY environment variable must be set in production")
    # Ephemeral key for local development and automated tests; never hardcoded.
    _env_secret_key = secrets.token_urlsafe(32)

SECRET_KEY: str = _env_secret_key
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "30"))
SHARE_LINK_EXPIRE_HOURS = int(os.getenv("SHARE_LINK_EXPIRE_HOURS", "24"))
SHARE_BASE_URL = os.getenv("SHARE_BASE_URL", "").rstrip("/")

NOTIFY_SERVICE_URL = os.getenv("NOTIFY_SERVICE_URL", "http://localhost:3001")

ALLOWED_ORIGINS = [
    origin.strip()
    for origin in os.getenv(
        "ALLOWED_ORIGINS", "http://localhost:3000,http://localhost:8000"
    ).split(",")
    if origin.strip()
]
