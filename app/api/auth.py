"""/_/auth: browser sign-in."""

import base64
import hashlib
import logging
import re
import secrets
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response

from .. import auth, config
from ..store import User, store

log = logging.getLogger("ai-artifacts")
router = APIRouter(prefix="/auth")


def sign_in(request: Request, claims: dict, next: str, tokens: dict) -> Response:
    response = RedirectResponse(next, 302)
    session = store.create_session(auth.sync_user(claims), auth.seal(tokens), config.SESSION_SECONDS)
    auth.set_cookie(request, response, auth.SESSION, {"id": session}, config.SESSION_SECONDS)
    response.delete_cookie(auth.FLOW)
    return response


@router.get("/login")
def login(request: Request, next: str = "/", username: str = "dev"):
    if not re.match(r"/(?![/\\])", next):  # local paths only
        next = "/"
    if config.AUTH_MODE == "mock":
        return sign_in(request, {"sub": username, "name": username.title()}, next, {})
    flow = {"state": secrets.token_urlsafe(16), "verifier": secrets.token_urlsafe(48), "next": next}
    challenge = base64.urlsafe_b64encode(hashlib.sha256(flow["verifier"].encode()).digest()).decode().rstrip("=")
    response = RedirectResponse(auth.discovery()["authorization_endpoint"] + "?" + urlencode({
        "response_type": "code", "client_id": config.CLIENT_ID, "scope": "openid profile email",
        "redirect_uri": f"{config.base_url(request)}/_/auth/callback", "state": flow["state"],
        "code_challenge": challenge, "code_challenge_method": "S256"}), 302)
    auth.set_cookie(request, response, auth.FLOW, flow, 600)
    return response


@router.get("/callback")
def callback(request: Request, code: str = "", state: str = "", error: str = "", error_description: str = ""):
    if error:
        raise HTTPException(401, f"Sign-in failed: {error} {error_description}")
    flow = auth.read_cookie(request, auth.FLOW, 600)
    if not state or state != flow.get("state"):
        raise HTTPException(400, "Sign-in expired, please try again.")
    r = auth.idp("POST", auth.discovery()["token_endpoint"], data={
        "grant_type": "authorization_code", "code": code, "code_verifier": flow["verifier"],
        "redirect_uri": f"{config.base_url(request)}/_/auth/callback",
        "client_id": config.CLIENT_ID, "client_secret": config.CLIENT_SECRET})
    if r.status_code != 200:
        raise HTTPException(502, f"Token exchange failed (HTTP {r.status_code}): {r.text[:400]}")
    tokens = {k: v for k, v in r.json().items() if k in ("access_token", "refresh_token")}
    return sign_in(request, auth.userinfo(tokens["access_token"]), flow["next"], tokens)


@router.post("/logout")
def logout(request: Request):
    """End our session, revoke its tokens, and have the browser end the IdP's (which would sign it right back in)."""
    tokens = auth.unseal(store.end_session(auth.session_id(request)) or "")
    redirect = "/_/auth/login"
    if config.AUTH_MODE != "mock":
        try:
            if end_session := auth.discovery().get("end_session_endpoint"):
                redirect = end_session
                if config.POST_LOGOUT_REDIRECT:
                    redirect += "?" + urlencode({"post_logout_redirect_uri": config.POST_LOGOUT_REDIRECT})
            if revoke := auth.discovery().get("revocation_endpoint"):
                for hint, token in tokens.items():
                    r = auth.idp("POST", revoke, data={"token": token, "token_type_hint": hint},
                                 auth=(config.CLIENT_ID, config.CLIENT_SECRET))
                    if r.status_code >= 300:
                        log.warning("revoking %s failed: HTTP %s", hint, r.status_code)
        except HTTPException as exc:
            log.warning("logout: %s", exc.detail)
    response = JSONResponse({"redirect": redirect})
    response.delete_cookie(auth.SESSION)
    return response


@router.get("/me")
def me(user: User | None = Depends(auth.session_user)):
    return user and {"username": user.username, "name": user.display_name or user.username}
