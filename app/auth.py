"""Authentication: Authentik OIDC (authorization code + PKCE), mock mode, and API tokens."""

from __future__ import annotations

import base64
import hashlib
import re
import secrets
import time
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

    # ---------------- OIDC ----------------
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
            detail = r.text[:400]
            hint = ""
            if r.status_code == 400 and "invalid_client" in r.text:
                hint = (
                    " — Authentik rejected the client credentials. Check that "
                    "AUTHENTIK_CLIENT_SECRET in .env is the provider's current secret "
                    "(Providers -> your provider -> Client Secret); regenerate the secret in "
                    "Authentik if it was ever rotated, then restart the container."
                )
            raise DiscoveryError(f"Token exchange failed ({r.status_code}): {detail}{hint}")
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

    # ---------------- claims -> user ----------------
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
        # If this username first appeared via an Open WebUI signed header, adopt
        # that row so artifacts pushed earlier stay visible after real login.
        existing = self.store.get_user_by_username(username)
        if existing is not None and existing.external_id.startswith("owui:"):
            self.store.adopt_user(existing.id, ext, email, name, groups)
            user = self.store.get_user(existing.id)
        else:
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
    """Session cookie (browser), Bearer API token (agent), or signed Open WebUI header."""
    auth: Auth = get_auth(request)
    user = auth.session_user(request)
    if user is not None:
        return user
    header = request.headers.get("authorization", "")
    if header.lower().startswith("bearer "):
        user = auth.store.authenticate_token(header[7:].strip())
        if user is not None:
            return user
    return owui_header_user(request, auth) or None


def owui_header_user(request: Request, auth: "Auth") -> User | None:
    """Authenticate from an HMAC-signed header injected by Open WebUI middleware.

    The caller (e.g. an Open WebUI custom function / reverse proxy) must send:
      X-Owui-User: <username>
      X-Owui-Timestamp: <unix seconds>
      X-Owui-Signature: hex(hmac_sha256(secret, "<username>\\n<timestamp>"))
    """
    import hashlib
    import hmac
    import time

    s = auth.settings
    if not s.owui_hmac_secret:
        return None
    username = request.headers.get(s.owui_user_header, "").strip()
    timestamp = request.headers.get(s.owui_timestamp_header, "").strip()
    signature = request.headers.get(s.owui_signature_header, "").strip()
    if not (username and timestamp and signature):
        return None
    try:
        ts = int(timestamp)
    except ValueError:
        return None
    if abs(time.time() - ts) > s.owui_max_skew_seconds:
        return None
    expected = hmac.new(s.owui_hmac_secret.encode(), f"{username}\n{timestamp}".encode(),
                        hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature):
        return None
    uname = normalize_username(username)
    existing = auth.store.get_user_by_username(uname)
    if existing is not None and existing.external_id.startswith("authentik:"):
        # A real Authentik identity exists for this username: honour it.
        return existing
    groups = list(s.owui_groups)
    return auth.store.upsert_user(f"owui:{uname}", uname, f"{uname}@openwebui.local", uname, groups)


def require_browser_user(request: Request) -> User:
    """Session-cookie auth only (browser pages)."""
    auth: Auth = get_auth(request)
    user = auth.session_user(request)
    if user is None:
        raise HTTPException(status_code=401, detail="Not authenticated")
    return user
