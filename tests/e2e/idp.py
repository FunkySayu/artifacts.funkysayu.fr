"""A strict in-memory OIDC provider: login page, SSO session, PKCE, userinfo, revocation, logout."""

import base64
import hashlib
import secrets
import threading
import time
from typing import Annotated
from urllib.parse import urlencode

import uvicorn
from fastapi import Depends, FastAPI, Form, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials

CLIENT_ID, CLIENT_SECRET = "artifacts", "client-secret"
LOGIN_PAGE = """<!doctype html><title>Mock IdP</title><h1>Mock IdP</h1><p role="alert">{error}</p>
<form method="post"><label>Username <input name="username"></label>
<label>Password <input name="password" type="password"></label>
<button>Log in</button><button name="deny" value="1">Deny</button></form>"""


class IdP:
    def __init__(self, port: int, redirect_uri: str):
        self.url, self.redirect_uri = f"http://localhost:{port}", redirect_uri
        self.sessions: dict[str, str] = {}  # cookie -> username
        self.codes: dict[str, dict] = {}
        self.tokens: dict[str, str] = {}  # live token -> username
        self.token_endpoint_down = self.revocation_endpoint_down = False
        self.server = uvicorn.Server(uvicorn.Config(self._app(), host="localhost", port=port, log_level="warning"))

    def __enter__(self):
        threading.Thread(target=self.server.run, daemon=True).start()
        while not self.server.started:
            time.sleep(0.05)
        return self

    def __exit__(self, *_):
        self.server.should_exit = True

    def issue_token(self, username: str) -> str:
        token = secrets.token_urlsafe(1500)  # as long as a real JWT
        self.tokens[token] = username
        return token

    def _app(self) -> FastAPI:
        app = FastAPI()

        @app.get("/.well-known/openid-configuration")
        def discovery():
            return {"issuer": self.url, "authorization_endpoint": f"{self.url}/authorize",
                    "token_endpoint": f"{self.url}/token", "userinfo_endpoint": f"{self.url}/userinfo",
                    "revocation_endpoint": f"{self.url}/revoke", "end_session_endpoint": f"{self.url}/logout"}

        def grant(request: Request, **result):
            return RedirectResponse(f"{self.redirect_uri}?{urlencode(result | {'state': request.query_params['state']})}", 302)

        def code_for(request: Request, username: str):
            code = secrets.token_urlsafe(16)
            self.codes[code] = {"username": username, "challenge": request.query_params["code_challenge"]}
            return grant(request, code=code)

        @app.get("/authorize")
        def authorize(request: Request):
            query = request.query_params
            assert query["response_type"] == "code" and query["code_challenge_method"] == "S256"
            assert query["client_id"] == CLIENT_ID and "openid" in query["scope"].split()
            if query["redirect_uri"] != self.redirect_uri:
                raise HTTPException(400, "redirect_uri is not registered")
            username = self.sessions.get(request.cookies.get("idp_session"))
            return code_for(request, username) if username else HTMLResponse(LOGIN_PAGE.format(error=""))

        @app.post("/authorize")
        def submit(request: Request, username: str = Form(""), password: str = Form(""), deny: bool = Form(False)):
            if deny:
                return grant(request, error="access_denied", error_description="The user said no")
            if not username or password != f"{username}-password":
                return HTMLResponse(LOGIN_PAGE.format(error="Invalid credentials"), 401)
            response, session = code_for(request, username), secrets.token_urlsafe(16)
            self.sessions[session] = username
            response.set_cookie("idp_session", session, httponly=True)
            return response

        @app.post("/token")
        def token(grant_type: Annotated[str, Form()], code: Annotated[str, Form()],
                  code_verifier: Annotated[str, Form()], redirect_uri: Annotated[str, Form()],
                  client_id: Annotated[str, Form()], client_secret: Annotated[str, Form()]):
            if self.token_endpoint_down:
                raise HTTPException(503, "down")
            issued = self.codes.pop(code, None)  # single use
            challenge = base64.urlsafe_b64encode(hashlib.sha256(code_verifier.encode()).digest()).decode().rstrip("=")
            if (grant_type, redirect_uri, client_id, client_secret) != (
                    "authorization_code", self.redirect_uri, CLIENT_ID, CLIENT_SECRET
            ) or not issued or issued["challenge"] != challenge:
                raise HTTPException(400, "invalid_grant")
            return {"token_type": "Bearer", "access_token": self.issue_token(issued["username"]),
                    "refresh_token": self.issue_token(issued["username"])}

        @app.get("/userinfo")
        def userinfo(authorization: Annotated[str, Header()]):
            username = self.tokens.get(authorization.removeprefix("Bearer "))
            if username is None:
                raise HTTPException(401, "invalid_token")
            return {"sub": f"sub-{username}", "preferred_username": username, "name": username.title(),
                    "email": f"{username}@example.com"}

        @app.post("/revoke")
        def revoke(token: Annotated[str, Form()], client: HTTPBasicCredentials = Depends(HTTPBasic())):
            if self.revocation_endpoint_down:
                raise HTTPException(503, "down")
            if (client.username, client.password) != (CLIENT_ID, CLIENT_SECRET):
                raise HTTPException(401, "invalid_client")
            self.tokens.pop(token, None)

        @app.get("/logout")
        def logout(request: Request):
            self.sessions.pop(request.cookies.get("idp_session"), None)
            return HTMLResponse("<title>Mock IdP</title><h1>Signed out of the IdP</h1>")

        return app
