"""Authentication: Authentik OIDC (browser sessions) + per-request bearer validation for MCP.

Two credential paths remain:

* Browser sign-in via Authentik (authorization code + PKCE, signed session
  cookie) — unchanged.
* Bearer access tokens forwarded by Open WebUI on every MCP tool call. These
  are validated against the IdP (userinfo endpoint, falling back to ID-token
  style JWT verification) and mapped to the same user identity the web UI uses.

The old manual push mechanisms (per-user API keys and the shared HMAC header
mode) were removed in favour of MCP with per-user OAuth 2.1 sign-in.
"""

from __future__ import annotations

import base64
import hashlib
import re
import secrets
from urllib.parse import urlencode

import httpx
import jwt
from fastapi import HTTPException, Request
from itsdangerous import BadSignature, URLSafeTimedSerializer

from .config import Settings, settings
from .store import Store, User

SESSION_COOKIE = "ai_artifacts_session"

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
        self._jwk_clients: dict[str, jwt.PyJWKClient] = {}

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

    async def exchange_code(self, request: Request, code: str, verifier: str, nonce: str) -> dict:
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
        return await self.verify_id_token(doc, id_token, nonce)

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

    # ---------------- bearer tokens for MCP tool calls ----------------
    async def user_for_bearer_token(self, token: str) -> tuple[User, list[str]]:
        """Validate a forwarded OAuth access token and map it to a user.

        Strategy: try the IdP userinfo endpoint first (works regardless of the
        token type Authentik issued to the OAuth client); fall back to JWT
        verification against the discovery JWKS when userinfo is unavailable
        or the token is not an access token that userinfo accepts.

        Raises AuthError for anything that is not a valid, authorized identity.
        """
        token = (token or "").strip()
        if not token:
            raise AuthError("Missing bearer token")

        claims: dict | None = None
        errors: list[str] = []

        # 1) userinfo endpoint (preferred: covers opaque tokens too)
        try:
            doc = await self.discovery()
        except DiscoveryError as exc:
            doc = {}
            errors.append(str(exc))

        userinfo_url = self.settings.userinfo_url or doc.get("userinfo_endpoint")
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
                signing_key = self._jwk_client_for(doc["jwks_uri"]).get_signing_key_from_jwt(token)
                claims = jwt.decode(
                    token,
                    signing_key.key,
                    algorithms=["RS256", "RS384", "RS512", "ES256", "ES512", "HS256"],
                    audience=self.settings.authentik_client_id,
                    options={"require": ["exp", "iat"]},
                    verify_aud=self._aud_claim_present(token),
                )
            except jwt.PyJWTError as exc:
                raise AuthError(f"Bearer token validation failed: {exc}") from exc
            except Exception as exc:  # noqa: BLE001
                raise AuthError(f"Bearer token validation failed: {exc}") from exc

        return self._user_from_verified_claims(claims)

    @staticmethod
    def _aud_claim_present(token: str) -> bool:
        """Only enforce audience when the token actually carries an aud claim."""
        try:
            payload = token.split(".")[1]
            payload += "=" * (-len(payload) % 4)
            import json as _json
            return "aud" in _json.loads(base64.urlsafe_b64decode(payload))
        except Exception:  # noqa: BLE001
            return False

    def _user_from_verified_claims(self, claims: dict) -> tuple[User, list[str]]:
        """Map verified claims to a user. First-seen users are NOT auto-created.

        The caller must be an existing identity (the user has signed in to the
        gallery at least once, or is covered by an admin grant); unknown users
        are rejected, never created implicitly.
        """
        groups = extract_groups(claims, self.settings.group_claim_paths)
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
        if not self.is_allowed(groups):
            raise AuthError(
                f"Forbidden: you must be a member of '{'/'.join(self.settings.allowed_groups)}'."
            )
        return user, groups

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