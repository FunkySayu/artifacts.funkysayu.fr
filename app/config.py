"""Settings, all read from environment variables."""

import os
import secrets

from starlette.requests import Request


AUTH_MODE = os.environ.get("AUTH_MODE", "authentik").lower()  # "authentik" | "mock"
SECRET_KEY = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
BASE_URL = os.environ.get("BASE_URL", "").rstrip("/")
DATA_DIR = os.environ.get("DATA_DIR", "./data")
MAX_UPLOAD_MB = int(os.environ.get("MAX_UPLOAD_MB", 25))
SESSION_SECONDS = int(os.environ.get("SESSION_HOURS", 12)) * 3600

ISSUER = os.environ.get("AUTHENTIK_ISSUER", "").rstrip("/")
CLIENT_ID = os.environ.get("AUTHENTIK_CLIENT_ID", "")
CLIENT_SECRET = os.environ.get("AUTHENTIK_CLIENT_SECRET", "")
DISCOVERY_URL = os.environ.get("AUTHENTIK_DISCOVERY_URL") or f"{ISSUER}/.well-known/openid-configuration"
USERINFO_URL = os.environ.get("AUTHENTIK_USERINFO_URL", "")
POST_LOGOUT_REDIRECT = os.environ.get("POST_LOGOUT_REDIRECT", "")

MCP_RESOURCE_URL = os.environ.get("MCP_RESOURCE_URL", "").rstrip("/")
MCP_APP_MAX_BYTES = int(os.environ.get("MCP_APP_MAX_KB", 5120)) * 1024


def problems() -> list[str]:
    required = ["SECRET_KEY"]
    if AUTH_MODE != "mock":
        required += ["AUTHENTIK_ISSUER", "AUTHENTIK_CLIENT_ID", "AUTHENTIK_CLIENT_SECRET"]
    return [f"{name} is not set" for name in required if not os.environ.get(name)]


def base_url(request: Request) -> str:
    return BASE_URL or str(request.base_url).rstrip("/")
