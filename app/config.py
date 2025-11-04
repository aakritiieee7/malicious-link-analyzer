import os
from pydantic import BaseModel
from typing import List, Optional


class AppConfig(BaseModel):
    gemini_api_key: Optional[str] = os.getenv("GEMINI_API_KEY")
    gemini_model: str = os.getenv("GEMINI_MODEL", "gemini-1.5-flash")
    analysis_timeout_seconds: int = int(os.getenv("ANALYSIS_TIMEOUT_SECONDS", "40"))

    allow_domains: List[str] = []
    deny_domains: List[str] = []

    log_sample_rate: float = float(os.getenv("LOG_SAMPLE_RATE", "1.0"))

    rate_limit_requests: int = int(os.getenv("RATE_LIMIT_REQUESTS", "30"))
    rate_limit_window_seconds: int = int(os.getenv("RATE_LIMIT_WINDOW_SECONDS", "60"))

    allow_private_ips: bool = os.getenv("ALLOW_PRIVATE_IPS", "false").lower() in ("1", "true", "yes")
    block_punycode: bool = os.getenv("BLOCK_PUNYCODE", "true").lower() in ("1", "true", "yes")

    @classmethod
    def from_env(cls) -> "AppConfig":
        allow = [d.strip().lower() for d in os.getenv("ALLOW_DOMAINS", "").split(",") if d.strip()]
        deny = [d.strip().lower() for d in os.getenv("DENY_DOMAINS", "").split(",") if d.strip()]
        return cls(allow_domains=allow, deny_domains=deny)
