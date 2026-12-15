"""Unified identity resolution for both auth surfaces (browser sessions + MCP bearer).

One vocabulary, two admission points:

* ``SURFACE_BROWSER`` — signed session cookie only (HTML routes). Bearer
  tokens are never accepted here, so a forwarded OAuth token can never
  accidentally satisfy a page request.
* ``SURFACE_MCP`` — ``Authorization: Bearer`` token only (the /mcp route).
  Validated against Authentik (userinfo endpoint, JWKS fallback) and mapped
  to the same user record the browser session uses.

Both paths collapse to the same external-id vocabulary (``authentik:<sub>``
for IdP users, ``mock-<username>`` for dev logins), so a bearer call and a
browser session can never resolve to two different user records.

The group allow-list check and the first-seen-user rejection are defined
once, here.
"""

from __future__ import annotations

import base64
import json as _json
from dataclasses import dataclass

import httpx
import jwt
from fastapi import Request

from .auth import Auth, AuthError, DiscoveryError
from .config import settings
from .store import Store, User


class Surface:
    BROWSER = "browser"   # session cookie only
    MCP = "mcp"           # bearer token only


@dataclass
class Identity:
    """The resolved caller, whatever credential admitted them."""
    user: User
    groups: list[str]
    surface: str          # Surface.BROWSER | Surface.MCP
    method: str           # "session" | "bearer"

    @property
    def is_allowed(self) -> bool:
        lowered = {g.lower() for g in self.groups}
        if settings.admin_group and settings.admin_group in lowered:
            return True
        return any(g in lowered for g in settings.allowed_groups)


class IdentityResolver:
    """Resolves a request to an Identity on the given surface.

    Seeded with the store and an Auth instance (which owns the OIDC flow and
    the bearer-token validation machinery).
    """

    def __init__(self, store: Store, auth: Auth):
        self.store = store
        self.auth = auth

    # ---------------- public API ----------------

    def resolve_browser(self, request: Request) -> Identity | None:
        """Session-cookie identity for HTML routes. Never accepts bearer tokens."""
        user = self.auth.session_user(request)
        if user is None:
            return None
        return Identity(user=user, groups=user.groups, surface=Surface.BROWSER, method="session")

    async def resolve_mcp(self, request: Request) -> Identity:
        """Bearer-token identity for /mcp. Never accepts session cookies.

        Raises AuthError when the token is missing, invalid, for an unknown
        user, or outside the allowed groups.
        """
        token = bearer_token(request)
        if not token:
            raise AuthError("Missing bearer token")
        user, groups = await self.auth.user_for_bearer_token(token)
        return Identity(user=user, groups=groups, surface=Surface.MCP, method="bearer")

    # ---------------- bearer token validation ----------------
    # (Moved here from Auth: this is identity resolution, not the OAuth flow.)

    async def user_for_bearer_token(self, token: str) -> tuple[User, list[str]]:
        """Validate a forwarded OAuth access token and map it to a user.

        Strategy: try the IdP userinfo endpoint first (works regardless of the
        token type Authentik issued to the OAuth client); fall back to JWT
        verification against the discovery JWKS when userinfo is unavailable
        or the token is not an access token that userinfo accepts.

        Raises AuthError for anything that is not a valid, authorized identity.
        """
        auth = self.auth
        token = (token or "").strip()
        if not token:
            raise AuthError("Missing bearer token")

        claims: dict | None = None
        errors: list[str] = []

        # 1) userinfo endpoint (preferred: covers opaque tokens too)
        try:
            doc = await auth.discovery()
        except DiscoveryError as exc:
            doc = {}
            errors.append(str(exc))

        userinfo_url = settings.userinfo_url or doc.get("userinfo_endpoint")
        if userinfo_url:
            try:
                async with httpx.AsyncClient(timeout=10) as client:
                    r = await client.get(userinfo_url, headers={"Authorization": f"Bearer {token}"})
                if r.status_code == 200:
                    claims = r.json()
                else:
                    errors.append(f"userinfo returned HTTP {r.status_code}")
            except Exception as exc:  # noqa: BLE001
                errors.append(f"userinfo request failed: {exc}")

        # 2) fallback: verify as a JWT against the IdP's JWKS
        if claims is None:
            if not doc.get("jwks_uri"):
                raise AuthError("Cannot validate bearer token: " + "; ".join(errors) if errors
                                else "bearer token validation is not configured")
            try:
                signing_key = auth.jwk_client_for(doc["jwks_uri"]).get_signing_key_from_jwt(token)
                claims = jwt.decode(
                    token,
                    signing_key.key,
                    algorithms=["RS256", "RS384", "RS512", "ES256", "ES512", "HS256"],
                    audience=settings.authentik_client_id,
                    options={"require": ["exp", "iat"]},
                    verify_aud=_aud_claim_present(token),
                )
            except jwt.PyJWTError as exc:
                raise AuthError(f"Bearer token validation failed: {exc}") from exc
            except Exception as exc:  # noqa: BLE001
                raise AuthError(f"Bearer token validation failed: {exc}") from exc

        return self.user_from_verified_claims(claims)

    def user_from_verified_claims(self, claims: dict) -> tuple[User, list[str]]:
        """Map verified bearer claims to a user. First-seen users are NOT auto-created.

        The caller must be an existing identity (the user has signed in to the
        gallery at least once); unknown users are rejected, never created.
        """
        from .auth import extract_groups, normalize_username

        groups = extract_groups(claims, settings.group_claim_paths)
        external_id = claims.get("sub") or claims.get("uid") or claims.get("preferred_username")
        if not external_id:
            raise AuthError("Token has no 'sub' claim; cannot identify the user")
        username = normalize_username(
            claims.get("preferred_username") or claims.get("upn") or claims.get("email") or str(external_id)
        )
        ext = f"authentik:{external_id}"

        user = self.store.get_user_by_external_id(ext)
        if user is None:
            user = self.store.get_user_by_username(username)
        if user is None:
            raise AuthError(
                f"Unknown user '{username}'. Sign in to the artifacts gallery once via the browser "
                "so the account exists, then retry."
            )
        if user.external_id != ext:
            # Username collision with a different Authentik subject: trust the sub.
            raise AuthError(
                f"Username '{username}' belongs to a different identity; refusing MCP access."
            )
        # Refresh profile info from the IdP.
        email = claims.get("email") or user.email
        name = claims.get("name") or claims.get("given_name") or user.display_name
        if groups:
            self.store.update_user_profile(user.id, email=email, display_name=name, groups=groups)
            user = self.store.get_user(user.id) or user
            groups = user.groups
        if not self.auth.is_allowed(groups):
            raise AuthError(
                f"Forbidden: you must be a member of '{'/'.join(settings.allowed_groups)}'."
            )
        return user, groups


def bearer_token(request: Request | None) -> str:
    """Extract the bearer token from an Authorization header ("" when absent)."""
    if request is None:
        return ""
    header = request.headers.get("authorization", "")
    if header.lower().startswith("bearer "):
        return header[7:].strip()
    return ""


def _aud_claim_present(token: str) -> bool:
    """Only enforce audience when the token actually carries an aud claim."""
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        return "aud" in _json.loads(base64.urlsafe_b64decode(payload))
    except Exception:  # noqa: BLE001
        return False