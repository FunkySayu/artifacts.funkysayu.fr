"""Authentication: Authentik OIDC flow (browser sessions) + session cookies.

This module owns the OAuth *flow*: discovery, the login redirect, the token
exchange, ID-token verification and the signed session cookie. "Who is this
request" lives in ``app.identity`` (shared by the browser session surface and
the MCP bearer surface); ``Auth.user_for_bearer_token`` delegates there.

The old manual push mechanisms (per-user API keys and the shared HMAC header
mode) were removed in favour of MCP with per-user OAuth 2.1 sign-in.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import re
import secrets
from urllib.parse import urlencode

import httpx
import jwt
from fastapi import HTTPException, Request
from itsdangerous import BadSignature, URLSafeTimedSerializer

from cryptography.fernet import Fernet

from .config import Settings, settings
from .store import Store, User

log = logging.getLogger("ai-artifacts.auth")

SESSION_COOKIE = "ai_artifacts_session"
# Retained OAuth tokens for the signed-in session. Stored ENCRYPTED (Fernet,
# derived from the session secret) because the access token is a bearer
# credential and the cookie is HttpOnly but readable by any XSS. Kept only so
# logout can revoke the tokens at the IdP (RFC 7009) and end the IdP session;
# nothing else in the app ever reads them.
TOKENS_COOKIE = "ai_artifacts_tokens"

_USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,62}$")


def normalize_username(raw: str) -> str:
    u = (raw or "").strip().lower()
    if "@" in u:
        u = u.split("@", 1)[0]
    u = re.sub(r"[^a-z0-9._-]+", "-", u).strip("-.") or "user"
    if not _USERNAME_RE.match(u):
        u = "user-" + secrets.token_hex(3)
    return u


class DiscoveryError(Exception):
    """Raised for any OIDC configuration / protocol failure."""


class AuthError(Exception):
    """Raised when a bearer token cannot be turned into an authorized user."""


class Auth:
    def __init__(self, store: Store, settings: Settings):
        self.store = store
        self.settings = settings
        self._serializer = URLSafeTimedSerializer(settings.resolved_session_secret(), salt="session")
        self._state_serializer = URLSafeTimedSerializer(settings.resolved_session_secret(), salt="oauth-state")
        secret = settings.resolved_session_secret()
        self._fernet = Fernet(base64.urlsafe_b64encode(secret[:32].rjust(32, b"\0")))
        self._jwk_clients: dict[str, jwt.PyJWKClient] = {}
        self._identity = None  # lazily-built IdentityResolver (avoids an import cycle)

    # ---------------- sessions ----------------
    def create_session_cookie(self, response, user: User) -> None:
        token = self._serializer.dumps({"uid": user.id})
        response.set_cookie(
            SESSION_COOKIE, token,
            max_age=self.settings.session_hours * 3600,
            httponly=True,
            samesite="lax",
            secure=self.settings.base_url.startswith("https://"),
            path="/",
        )

    def clear_session_cookie(self, response) -> None:
        response.delete_cookie(SESSION_COOKIE, path="/")

    def session_user(self, request: Request) -> User | None:
        cookie = request.cookies.get(SESSION_COOKIE)
        if not cookie:
            return None
        try:
            data = self._serializer.loads(cookie, max_age=self.settings.session_hours * 3600)
        except (BadSignature, ValueError):
            return None
        return self.store.get_user(data.get("uid", -1))

    # ---------------- retained OAuth tokens (logout revocation) ----------------
    def store_tokens_cookie(self, response, tokens: dict) -> None:
        """Persist the token response (encrypted) alongside the session cookie.

        Only access/refresh tokens are kept — the id_token was already verified
        and is not needed. Best-effort: a failure here never breaks login; it
        only means logout cannot revoke server-side.
        """
        keep = {k: tokens[k] for k in ("access_token", "refresh_token", "token_type", "expires_in")
                if tokens.get(k)}
        if not keep:
            return
        try:
            blob = self._fernet.encrypt(json.dumps(keep).encode())
        except Exception:  # noqa: BLE001
            log.exception("could not encrypt token cookie")
            return
        response.set_cookie(
            TOKENS_COOKIE, blob.decode("ascii"),
            max_age=self.settings.session_hours * 3600,
            httponly=True,
            samesite="lax",
            secure=self.settings.base_url.startswith("https://"),
            path="/",
        )

    def clear_tokens_cookie(self, response) -> None:
        response.delete_cookie(TOKENS_COOKIE, path="/")

    def retained_tokens(self, request: Request) -> dict:
        """Decrypt the retained token cookie; {} when absent/tampered/expired."""
        blob = request.cookies.get(TOKENS_COOKIE)
        if not blob:
            return {}
        try:
            data = json.loads(self._fernet.decrypt(blob.encode("ascii")))
            return data if isinstance(data, dict) else {}
        except Exception:  # noqa: BLE001  (InvalidToken, bad JSON, ...)
            return {}

    # ---------------- logout: revoke at the IdP + end the IdP session ----------------
    async def revoke_tokens(self, tokens: dict) -> list[str]:
        """RFC 7009 token revocation against the IdP's revocation endpoint.

        Revokes every retained token (access + refresh) with client-secret
        basic auth. Returns the list of revoked token types; logs and returns
        [] on any failure (revocation is best-effort — a revoked/unknown token
        must not trap the user in a logged-in state).
        """
        revoked: list[str] = []
        if not tokens:
            return revoked
        try:
            doc = await self.discovery()
        except DiscoveryError as exc:
            log.warning("logout: cannot revoke tokens (%s)", exc)
            return revoked
        endpoint = doc.get("revocation_endpoint")
        if not endpoint:
            log.info("logout: IdP advertises no revocation_endpoint; skipping token revocation")
            return revoked
        auth = (self.settings.authentik_client_id, self.settings.authentik_client_secret)
        async with httpx.AsyncClient(timeout=10) as client:
            for key in ("refresh_token", "access_token"):
                token = tokens.get(key)
                if not token:
                    continue
                try:
                    r = await client.post(endpoint, data={"token": token, "token_type_hint": key}, auth=auth)
                except Exception as exc:  # noqa: BLE001
                    log.warning("logout: revoking %s failed: %s", key, exc)
                    continue
                # RFC 7009: the server responds 200 even for invalid tokens.
                if r.status_code < 300:
                    revoked.append(key)
                else:
                    log.warning("logout: revoking %s returned HTTP %s", key, r.status_code)
        return revoked

    async def build_logout_redirect(self, request: Request) -> str | None:
        """RP-initiated logout URL (IdP end_session_endpoint), or None when the
        IdP does not advertise one (or discovery fails).

        post_logout_redirect_uri is only sent when POST_LOGOUT_REDIRECT is
        configured AND the IdP's provider allows that URI (Authentik rejects
        unregistered post-logout URIs with an error page, so we must not send
        one by default). Without the param the IdP shows its own post-logout
        page, which is the safe default.
        """
        try:
            doc = await self.discovery()
        except DiscoveryError:
            return None
        endpoint = doc.get("end_session_endpoint")
        if not endpoint:
            return None
        params: dict[str, str] = {}
        post_logout = self.settings.post_logout_redirect
        if post_logout:
            params["post_logout_redirect_uri"] = post_logout
        sep = "&" if "?" in endpoint else "?"
        return f"{endpoint}{sep}{urlencode(params)}" if params else endpoint

    # ---------------- OIDC discovery ----------------
    async def discovery(self) -> dict:
        url = self.settings.discovery_url
        try:
            async with httpx.AsyncClient(timeout=10) as client:
                r = await client.get(url)
                r.raise_for_status()
                doc = r.json()
        except Exception as exc:  # noqa: BLE001
            raise DiscoveryError(f"Could not fetch OIDC discovery document from {url}: {exc}") from exc
        for key in ("authorization_endpoint", "token_endpoint", "jwks_uri", "issuer"):
            if key not in doc:
                raise DiscoveryError(f"Discovery document at {url} is missing '{key}'")
        return doc

    def absolute_base(self, request: Request) -> str:
        if self.settings.base_url:
            return self.settings.base_url.rstrip("/")
        return str(request.base_url).rstrip("/")

    def issuer_for_browser(self, request: Request) -> str:
        """Authentik issuer as seen by the browser ({SCHEME} placeholders supported)."""
        issuer = self.settings.authentik_issuer
        if issuer.startswith("{scheme}://"):
            issuer = issuer.replace("{scheme}", request.url.scheme, 1)
        elif issuer.startswith("//"):
            issuer = f"{request.url.scheme}:{issuer}"
        return issuer.rstrip("/")

    async def build_login_redirect(self, request: Request, next_path: str = "/") -> tuple[str, str]:
        verifier = secrets.token_urlsafe(48)
        nonce = secrets.token_urlsafe(16)
        state = self._state_serializer.dumps({"next": next_path, "nonce": nonce, "verifier": verifier})
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
        # Use the authorization_endpoint from discovery — appending params to the
        # issuer URL is NOT a valid OIDC endpoint and IdPs reject it (404).
        doc = await self.discovery()
        endpoint = doc["authorization_endpoint"]
        issuer = self.issuer_for_browser(request)
        # Honour the {scheme} placeholder if the operator set it on the endpoint too.
        if endpoint.startswith("{scheme}://"):
            endpoint = endpoint.replace("{scheme}", request.url.scheme, 1)
        params = {
            "response_type": "code",
            "client_id": self.settings.authentik_client_id,
            "redirect_uri": self.absolute_base(request) + "/callback",
            "scope": "openid profile email groups",
            "state": state,
            "nonce": nonce,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
        sep = "&" if "?" in endpoint else "?"
        return f"{endpoint}{sep}{urlencode(params)}", state

    def parse_state(self, state: str) -> dict:
        try:
            return self._state_serializer.loads(state, max_age=600)
        except (BadSignature, ValueError):
            raise DiscoveryError("invalid or expired OAuth2 state") from None

    async def exchange_code(self, request: Request, code: str, verifier: str, nonce: str) -> tuple[dict, dict]:
        """Exchange the authorization code. Returns (claims, token_response):
        the verified ID-token claims plus the raw token response (kept so the
        caller can retain the access/refresh tokens for logout revocation)."""
        doc = await self.discovery()
        data = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": self.absolute_base(request) + "/callback",
            "client_id": self.settings.authentik_client_id,
            "client_secret": self.settings.authentik_client_secret,
            "code_verifier": verifier,
        }
        async with httpx.AsyncClient(timeout=15) as client:
            r = await client.post(doc["token_endpoint"], data=data,
                                  headers={"Content-Type": "application/x-www-form-urlencoded"})
        if r.status_code != 200:
            raise DiscoveryError(f"Token exchange failed ({r.status_code}): {r.text[:400]}")
        tokens = r.json()
        id_token = tokens.get("id_token")
        if not id_token:
            raise DiscoveryError("Token response contained no id_token")
        claims = await self.verify_id_token(doc, id_token, nonce)
        return claims, tokens

    def _jwk_client_for(self, jwks_uri: str) -> jwt.PyJWKClient:
        client = self._jwk_clients.get(jwks_uri)
        if client is None:
            client = jwt.PyJWKClient(jwks_uri, cache_keys=True, lifespan=3600)
            self._jwk_clients[jwks_uri] = client
        return client

    async def verify_id_token(self, doc: dict, id_token: str, nonce: str) -> dict:
        try:
            signing_key = self._jwk_client_for(doc["jwks_uri"]).get_signing_key_from_jwt(id_token)
            claims = jwt.decode(
                id_token,
                signing_key.key,
                algorithms=["RS256", "RS384", "RS512", "ES256", "ES512", "HS256"],
                audience=self.settings.authentik_client_id,
                options={"require": ["exp", "iat", "aud"]},
            )
        except jwt.PyJWKClientError as exc:
            # The JWKS URI from discovery may live on a different host than the issuer;
            # PyJWKClient needs it to be fetchable.
            raise DiscoveryError(f"Could not fetch signing keys from {doc.get('jwks_uri')}: {exc}") from exc
        except jwt.PyJWTError as exc:
            raise DiscoveryError(f"ID token validation failed: {exc}") from exc
        if doc.get("issuer") and claims.get("iss") != doc["issuer"]:
            raise DiscoveryError(f"ID token issuer mismatch ({claims.get('iss')})")
        if nonce and claims.get("nonce") != nonce:
            raise DiscoveryError("ID token nonce mismatch")
        return claims

    def jwk_client_for(self, jwks_uri: str) -> jwt.PyJWKClient:
        """Shared JWKS client cache (used by the identity layer's bearer validation)."""
        return self._jwk_client_for(jwks_uri)

    # ---------------- bearer tokens (delegated to the identity layer) ----------------
    @property
    def identity(self):
        """The shared IdentityResolver (built lazily to avoid an import cycle)."""
        if self._identity is None:
            from .identity import IdentityResolver
            self._identity = IdentityResolver(self.store, self)
        return self._identity

    async def user_for_bearer_token(self, token: str) -> tuple[User, list[str]]:
        """Validate a forwarded OAuth access token and map it to a user.

        Delegates to the shared identity layer (``app.identity``), which tries
        the IdP userinfo endpoint first and falls back to JWKS verification.
        Raises AuthError for anything that is not a valid, authorized identity.
        """
        return await self.identity.user_for_bearer_token(token)

    # ---------------- claims -> user (browser login) ----------------
    def user_from_claims(self, claims: dict) -> tuple[User, list[str]]:
        groups = extract_groups(claims, self.settings.group_claim_paths)
        external_id = claims.get("sub") or claims.get("uid") or claims.get("preferred_username")
        if not external_id:
            raise DiscoveryError("ID token has no 'sub' claim; cannot identify the user")
        username = normalize_username(
            claims.get("preferred_username") or claims.get("upn") or claims.get("email") or str(external_id)
        )
        name = claims.get("name") or claims.get("given_name")
        email = claims.get("email")
        ext = f"authentik:{external_id}"
        user = self.store.upsert_user(ext, username, email, name, groups)
        return user, groups

    def is_allowed(self, groups: list[str]) -> bool:
        lowered = {g.lower() for g in groups}
        s = self.settings
        if s.admin_group and s.admin_group in lowered:
            return True
        return any(g in lowered for g in s.allowed_groups)


def extract_groups(claims: dict, paths: list[str]) -> list[str]:
    """Look up a group claim via dot paths like 'roles.groups' or 'memberOf'."""
    for path in paths:
        node = claims
        ok = True
        for part in path.split("."):
            if isinstance(node, dict) and part in node:
                node = node[part]
            else:
                ok = False
                break
        if not ok:
            continue
        if isinstance(node, str):
            return [node]
        if isinstance(node, (list, tuple)):
            out = []
            for item in node:
                if isinstance(item, str):
                    out.append(item)
                elif isinstance(item, dict):
                    v = item.get("name") or item.get("id")
                    if v:
                        out.append(str(v))
            return out
    return []


# ---------------- FastAPI dependencies ----------------

def get_auth(request: Request) -> Auth:
    return request.app.state.auth


def get_store(request: Request) -> Store:
    return request.app.state.store


def current_user_or_none(request: Request) -> User | None:
    """Session cookie (browser) only — agents use the MCP route now."""
    auth: Auth = get_auth(request)
    return auth.session_user(request)


def require_browser_user(request: Request) -> User:
    """Session-cookie auth only (browser pages)."""
    auth: Auth = get_auth(request)
    user = auth.session_user(request)
    if user is None:
        raise HTTPException(status_code=401, detail="Not authenticated")
    return user