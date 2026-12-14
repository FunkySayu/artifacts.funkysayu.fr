"""Configuration for the ai-artifacts service (all via environment variables)."""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field


def _bool(name: str, default: bool = False) -> bool:
    return os.environ.get(name, str(default)).strip().lower() in ("1", "true", "yes", "on")


def _int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


@dataclass
class Settings:
    # --- core ---
    secret_key: str = field(default_factory=lambda: os.environ.get("SECRET_KEY", ""))
    base_url: str = os.environ.get("BASE_URL", "")          # e.g. https://artifacts.example.com
    data_dir: str = os.environ.get("DATA_DIR", "./data")
    host: str = os.environ.get("HOST", "0.0.0.0")
    port: int = _int("PORT", 8080)
    max_upload_mb: int = _int("MAX_UPLOAD_MB", 25)
    session_hours: int = _int("SESSION_HOURS", 12)

    # --- auth ---
    # "authentik" (production) or "mock" (local dev, no Authentik required)
    auth_mode: str = os.environ.get("AUTH_MODE", "authentik").lower()

    # Authentik OIDC. ISSUER is the provider's issuer URL, e.g.
    #   https://sso.example.com/application/o/ai-artifacts/
    authentik_issuer: str = os.environ.get("AUTHENTIK_ISSUER", "").rstrip("/")
    authentik_client_id: str = os.environ.get("AUTHENTIK_CLIENT_ID", "")
    authentik_client_secret: str = os.environ.get("AUTHENTIK_CLIENT_SECRET", "")
    # Optional explicit discovery URL (defaults to <issuer>/.well-known/openid-configuration)
    authentik_discovery_url: str = os.environ.get("AUTHENTIK_DISCOVERY_URL", "")
    # Comma-separated dot-paths to the group claim in the ID token, tried in order.
    # Authentik OAuth2 "groups" scope puts group names in "groups";
    # a flow provider may instead emit "memberOf" or custom claims.
    group_claim_paths: list[str] = field(
        default_factory=lambda: [
            p.strip() for p in os.environ.get("AUTHENTIK_GROUP_CLAIMS", "groups,memberOf").split(",") if p.strip()
        ]
    )
    # Comma-separated list of groups allowed to access the service.
    allowed_groups: list[str] = field(
        default_factory=lambda: [
            g.strip().lower() for g in os.environ.get("ALLOWED_GROUP", "ai-lab").split(",") if g.strip()
        ]
    )
    # Members of this group bypass the group check (empty disables).
    admin_group: str = os.environ.get("ADMIN_GROUP", "").strip().lower()

    # Only used in mock mode: groups granted to the dev user.
    mock_groups: list[str] = field(
        default_factory=lambda: [
            g.strip().lower() for g in os.environ.get("MOCK_GROUPS", "ai-lab").split(",") if g.strip()
        ]
    )

    # --- optional: trust a signed header injected by Open WebUI (or any proxy) ---
    # When OPENWEBUI_HMAC_SECRET is set, requests carrying
    #   X-Owui-User: <username>
    #   X-Owui-Timestamp: <unix seconds>
    #   X-Owui-Signature: hex(hmac_sha256(secret, "<user>\n<timestamp>"))
    # are accepted as that user (user is auto-created on first sight).
    owui_hmac_secret: str = os.environ.get("OPENWEBUI_HMAC_SECRET", "")
    owui_user_header: str = os.environ.get("OPENWEBUI_USER_HEADER", "X-Owui-User")
    owui_timestamp_header: str = os.environ.get("OPENWEBUI_TIMESTAMP_HEADER", "X-Owui-Timestamp")
    owui_signature_header: str = os.environ.get("OPENWEBUI_SIGNATURE_HEADER", "X-Owui-Signature")
    # Groups granted to header-authenticated Open WebUI users (comma separated).
    owui_groups: list[str] = field(
        default_factory=lambda: [
            g.strip().lower() for g in os.environ.get("OPENWEBUI_GROUPS", "ai-lab").split(",") if g.strip()
        ]
    )
    owui_max_skew_seconds: int = _int("OPENWEBUI_MAX_SKEW_SECONDS", 120)

    def resolved_session_secret(self) -> bytes:
        if self.secret_key:
            return self.secret_key.encode()
        # Not fatal for dev, but warn loudly in logs.
        return secrets.token_bytes(32)

    @property
    def discovery_url(self) -> str:
        if self.authentik_discovery_url:
            return self.authentik_discovery_url
        return f"{self.authentik_issuer}/.well-known/openid-configuration"

    @property
    def max_upload_bytes(self) -> int:
        return self.max_upload_mb * 1024 * 1024

    def validate(self) -> list[str]:
        problems = []
        if self.auth_mode == "authentik":
            if not self.authentik_issuer:
                problems.append("AUTHENTIK_ISSUER is not set")
            if not self.authentik_client_id:
                problems.append("AUTHENTIK_CLIENT_ID is not set")
            if not self.authentik_client_secret:
                problems.append("AUTHENTIK_CLIENT_SECRET is not set")
            elif self.authentik_client_secret.strip() in ("change-me", "changeme", "placeholder", ""):
                problems.append(
                    "AUTHENTIK_CLIENT_SECRET is still the placeholder value — copy the real secret "
                    "from the Authentik provider (Providers -> <your provider> -> 'Client Secret' / "
                    "the 'Show advanced options' section)"
                )
        if not self.secret_key:
            problems.append("SECRET_KEY is not set (sessions will not survive restarts)")
        return problems


settings = Settings()

# URL path segments that can never be used as a short-name.
RESERVED_SLUGS = {
    "login", "callback", "logout", "mock", "tokens", "api", "static", "a", "s",
    "healthz", "favicon.ico", "favicon.svg", "robots.txt", "docs", "openapi.json",
    "redoc", "admin", "upload", "search", "about",
}
