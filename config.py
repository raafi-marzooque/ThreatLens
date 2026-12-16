import os
import secrets
from dotenv import load_dotenv

# Load environment variables from .env if present
load_dotenv()


class Config:
    """Base application configuration for ThreatLens."""

    BASE_DIR = os.path.abspath(os.path.dirname(__file__))
    APP_NAME = "ThreatLens"
    APP_SUBTITLE = "Threat Intelligence Enrichment Platform"
    SECRET_KEY = os.getenv("SECRET_KEY") or secrets.token_hex(32)
    DEBUG = os.getenv("FLASK_DEBUG", "False").lower() in ("true", "1", "yes")
    HOST = os.getenv("FLASK_HOST", "127.0.0.1")
    PORT = int(os.getenv("FLASK_PORT", "5000"))
    DATABASE_PATH = os.getenv(
        "DATABASE_PATH", os.path.join(BASE_DIR, "database", "threatlens.db")
    )

    # Hardened session cookie defaults
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"

    # Basic request size limit (16 KB) to protect against oversized payloads
    MAX_CONTENT_LENGTH = 16 * 1024

    # External threat intelligence provider credentials (loaded from .env)
    VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
    ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "").strip()
    OTX_API_KEY = os.getenv("OTX_API_KEY", "").strip()
    API_TIMEOUT_SECONDS = int(os.getenv("API_TIMEOUT_SECONDS", "10"))

    # Supported Indicator of Compromise (IOC) selector options
    SUPPORTED_IOC_TYPES = [
        {
            "id": "auto",
            "label": "Auto-Detect",
            "placeholder": "e.g., 8.8.8.8, example.com, https://example.com, or SHA-256 hash",
        },
        {
            "id": "ip",
            "label": "IPv4 Address",
            "placeholder": "e.g., 8.8.8.8",
        },
        {
            "id": "domain",
            "label": "Domain",
            "placeholder": "e.g., example-threat.com",
        },
        {
            "id": "url",
            "label": "URL",
            "placeholder": "e.g., https://suspicious.example/payload",
        },
        {
            "id": "hash",
            "label": "File Hash",
            "placeholder": "e.g., MD5 (32), SHA-1 (40), or SHA-256 (64) hex hash",
        },
    ]
