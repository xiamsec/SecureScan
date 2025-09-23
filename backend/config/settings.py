from pydantic_settings import BaseSettings, SettingsConfigDict
from pydantic import AnyHttpUrl, field_validator
from typing import List, Optional
import json

class Settings(BaseSettings):
    # required
    DATABASE_URL: str
    SECRET_KEY: str
    ALGORITHM: str
    ACCESS_TOKEN_EXPIRE_MINUTES: int
    VITE_API_URL: str

    # optional / lists
    CORS_ORIGINS: List[AnyHttpUrl] = []

    # 🔧 new: add fields used elsewhere
    REDIS_URL: Optional[str] = None               # for RQ/Redis (scanner/core.py)
    HTTP_TIMEOUT_SECONDS: int = 12                # used by crawler
    MAX_RESPONSE_SIZE_BYTES: int = 300_000        # used by crawler (≈300 KB)

    @field_validator("CORS_ORIGINS", mode="before")
    def parse_cors(cls, v):
        if isinstance(v, str):
            try:
                return json.loads(v)     # if given as JSON array in .env
            except Exception:
                return [i.strip() for i in v.split(",")]  # fallback: comma-separated
        return v

    # pydantic v2-style config
    model_config = SettingsConfigDict(
        env_file=".env",
        extra="ignore",   # future extra keys won't crash
    )

settings = Settings()
