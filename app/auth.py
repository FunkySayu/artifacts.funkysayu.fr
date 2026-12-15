"""Authentication: Authentik OIDC sessions for the browser, OAuth bearer tokens for /mcp."""

import base64
import hashlib
import json
import re

import httpx
from cryptography.fernet import Fernet, InvalidToken
from fastapi import Depends, HTTPException, Request
from fastapi.responses import Response

from . import config
from .store import User, store

fernet = Fernet(base64.urlsafe_b64encode(hashlib.sha256(config.SECRET_KEY.encode()).digest()))
SESSION, FLOW = "ai_artifacts_session", "ai_artifacts_flow"


# ---- encrypted cookies and tokens

def seal(data: dict) -> str:
    return fernet.encrypt(json.dumps(data).encode()).decode()


def unseal(sealed: str, max_age: int | None = None) -> dict:
    try:
        return json.loads(fernet.decrypt(sealed, ttl=max_age))
    except InvalidToken:
        return {}


def set_cookie(request: Request, response: Response, name: str, data: dict, max_age: int) -> None:
    response.set_cookie(name, seal(data), max_age=max_age, httponly=True,
                        samesite="lax", secure=config.base_url(request).startswith("https://"))


def read_cookie(request: Request, name: str, max_age: int) -> dict:
    return unseal(request.cookies.get(name, ""), max_age)


# ---- identity provider

def idp(method: str, url: str, **kwargs) -> httpx.Response:
    try:
        return httpx.request(method, url, timeout=10, **kwargs)
    except httpx.HTTPError as exc:
        raise HTTPException(502, f"Identity provider unreachable: {exc}") from exc


_discovery: dict = {}


def discovery() -> dict:
    if not _discovery:
        r = idp("GET", config.DISCOVERY_URL)
        if r.status_code != 200:
            raise HTTPException(502, f"OIDC discovery failed (HTTP {r.status_code}).")
        _discovery.update(r.json())
    return _discovery


def userinfo(token: str) -> dict:
    url = config.USERINFO_URL or discovery()["userinfo_endpoint"]
    r = idp("GET", url, headers={"Authorization": f"Bearer {token}"})
    if r.status_code != 200:
        raise HTTPException(502 if r.status_code >= 500 else 401, f"Token rejected (HTTP {r.status_code}).")
    return r.json()


# ---- users

def external_id(claims: dict) -> str:
    return f"authentik:{claims['sub']}"


def sync_user(claims: dict) -> User:
    name = claims.get("preferred_username") or claims.get("email") or claims["sub"]
    username = re.sub(r"[^a-z0-9._-]+", "-", name.split("@")[0].lower()).strip("-.") or "user"
    return store.upsert_user(external_id(claims), username, claims.get("email"), claims.get("name"))


def session_id(request: Request) -> str | None:
    return read_cookie(request, SESSION, config.SESSION_SECONDS).get("id")


def session_user(request: Request) -> User | None:
    return store.session_user(session_id(request))


def require_user(user: User | None = Depends(session_user)) -> User:
    if user is None:
        raise HTTPException(401, "Not signed in.")
    return user


def bearer_user(request: Request) -> User:
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "bearer" or not token:
        raise HTTPException(401, "Send 'Authorization: Bearer <oauth access token>'.")
    claims = userinfo(token)
    if store.user_by_external_id(external_id(claims)) is None:
        raise HTTPException(403, "Unknown user: sign in to the gallery once from a browser, then retry.")
    return sync_user(claims)
