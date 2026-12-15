"""ai-artifacts — store & present AI-agent artifacts, Authentik-protected."""

from __future__ import annotations

import json
import logging
import re
from pathlib import Path
from urllib.parse import quote_plus

import markdown as md
from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from . import artifacts as art
from .artifacts import ArtifactError, SLUG_RE
from .auth import Auth, DiscoveryError, current_user_or_none
from .config import RESERVED_SLUGS, settings
from .identity import IdentityResolver
from .mcp import install_mcp
from .permissions import Permission, permission
from .sanitize import sanitize_html
from .store import Store, User
from .validation import INLINE_MIME_TYPES, ValidationError, detect_and_validate

log = logging.getLogger("ai-artifacts")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

BASE_DIR = Path(__file__).resolve().parent
app = FastAPI(title="ai-artifacts", docs_url=None, redoc_url=None)
store = Store(settings.data_dir)
auth = Auth(store, settings)
identity = IdentityResolver(store, auth)
app.state.store = store
app.state.auth = auth
app.state.identity = identity

templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))
templates.env.filters["basename"] = lambda p: Path(p).name
app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")


@app.get("/healthz")
async def healthz():
    problems = settings.validate()
    if settings.auth_mode == "mock":
        problems = [p for p in problems if "AUTHENTIK" not in p]
    return {"status": "ok" if not problems else "degraded", "problems": problems}


# ---------------------------------------------------------------- access control

# /mcp is public in the sense that the browser session middleware does not
# guard it — it carries its own per-request OAuth bearer auth (see app/mcp.py).
# The /.well-known/ OAuth discovery paths (RFC 9728 protected-resource
# metadata, RFC 8414 authorization-server metadata) must also be reachable
# unauthenticated: MCP clients fetch them before they have any credentials.
# /logout is public too: signing out must work even with an expired or
# invalid session cookie (otherwise the middleware bounces the POST to
# /login and the logout route — token revocation + IdP end-session — never
# runs).
PUBLIC_PREFIXES = ("/login", "/callback", "/logout", "/mock/", "/static/", "/healthz", "/favicon",
                   "/mcp", "/.well-known/")

_UID_PATH_RE = re.compile(r"^[a-f0-9]{4,64}$")


def _anonymous_viewable(path: str) -> bool:
    """GET paths the @permission decorator can serve to anonymous visitors.

    These are the artifact-view routes only (/a/{uid}[+/raw|/iframe] and the
    single-segment short-name catch-all). The middleware lets them through
    unauthenticated so the decorator can check the artifact's visibility: a
    PUBLIC artifact renders for anyone; a PRIVATE one raises 401, which the
    exception handler turns into the /login?next=... redirect. Everything else
    (gallery index, uploads, deletes, ...) keeps the hard login gate.
    """
    parts = [p for p in path.split("/") if p]
    if len(parts) >= 2 and parts[0] == "a" and _UID_PATH_RE.match(parts[1]):
        return len(parts) == 2 or (len(parts) == 3 and parts[2] in ("raw", "iframe"))
    if len(parts) == 1 and parts[0] not in RESERVED_SLUGS and SLUG_RE.match(parts[0].lower()):
        return True
    return False


@app.middleware("http")
async def csp_headers(request: Request, call_next):
    response = await call_next(request)
    # Our own pages: no inline scripts (app.js is external); images may load
    # same-origin raw blobs; frames embed same-origin sandboxed iframe.
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "frame-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'",
    )
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "same-origin")
    return response


@app.middleware("http")
async def access_control(request: Request, call_next):
    path = request.url.path
    if any(path.startswith(p) for p in PUBLIC_PREFIXES) or settings.auth_mode == "off":
        return await call_next(request)

    user = current_user_or_none(request)
    if user is None:
        if request.method == "GET" and _anonymous_viewable(path):
            # Artifact-view route: the decorator decides per visibility
            # (public renders, private 401 -> /login?next=... redirect).
            return await call_next(request)
        next_url = path + (f"?{request.url.query}" if request.url.query else "")
        return RedirectResponse(f"/login?next={quote_plus(next_url)}", status_code=302)

    groups = user.groups
    if not auth.is_allowed(groups):
        # Public artifact views stay world-readable even for session holders
        # outside the allow-list (the decorator enforces per-artifact privacy;
        # private artifacts still 403 for them). Everything else is gated.
        # The session identity IS published on request.state.user so the
        # permission decorator can attribute ownership (e.g. a wrong-group
        # user's own private artifact must 403, not 401); the decorator
        # enforces the group allow-list itself for everything non-public.
        if request.method == "GET" and _anonymous_viewable(path):
            request.state.user = user
            return await call_next(request)
        return templates.TemplateResponse(request, "forbidden.html",
                                          {"user": user, "groups": groups,
                                           "allowed": settings.allowed_groups}, status_code=403)

    request.state.user = user
    return await call_next(request)


def user_required(request: Request) -> User:
    user = getattr(request.state, "user", None) or current_user_or_none(request)
    if user is None:
        raise HTTPException(status_code=401)
    return user


# ---------------------------------------------------------------- login / logout

@app.get("/login")
async def login(request: Request, next: str = "/"):
    # Landing point after an IdP end-session redirect (and the target of every
    # 401). Drop any stale local session/token cookies FIRST so a visitor who
    # just signed out is never re-admitted by their old app cookie; the fresh
    # OIDC flow below then re-establishes a new session if they sign in.
    if settings.auth_mode == "mock":
        target = f"/mock/login?next={quote_plus(next)}"
        resp = RedirectResponse(target, status_code=302)
    elif settings.auth_mode == "off":
        resp = RedirectResponse(next, status_code=302)
    else:
        try:
            url, _ = await auth.build_login_redirect(request, next_path=next or "/")
        except Exception as exc:  # noqa: BLE001
            return _auth_error_page(request, f"Cannot start login: {exc}", status=500)
        resp = RedirectResponse(url, status_code=302)
    auth.clear_session_cookie(resp)
    auth.clear_tokens_cookie(resp)
    return resp


@app.get("/callback")
async def oidc_callback(request: Request, code: str = "", state: str = "",
                        error: str = "", error_description: str = ""):
    if error:
        return _auth_error_page(request, f"Authentik returned an error: {error} {error_description}", status=401)
    try:
        state_data = auth.parse_state(state)
        claims, token_response = await auth.exchange_code(
            request, code, state_data["verifier"], state_data["nonce"])
        user, groups = auth.user_from_claims(claims)
    except DiscoveryError as exc:
        return _auth_error_page(request, str(exc), status=401)
    except Exception as exc:  # noqa: BLE001
        log.exception("Unexpected error during OIDC callback")
        return _auth_error_page(request, f"Unexpected error during login: {exc}", status=500)

    if not auth.is_allowed(groups):
        return templates.TemplateResponse(request, "forbidden.html",
                                          {"user": user, "groups": groups,
                                           "allowed": settings.allowed_groups}, status_code=403)
    resp = RedirectResponse(state_data.get("next", "/"), status_code=302)
    auth.create_session_cookie(resp, user)
    # Retain the OAuth tokens (encrypted, HttpOnly) so logout can revoke them
    # at the IdP (RFC 7009) and end the IdP session. Best-effort: a missing
    # token response only downgrades logout to local-cookie clearing.
    auth.store_tokens_cookie(resp, token_response)
    log.info("login ok: %s groups=%s", user.username, groups)
    return resp


@app.post("/logout")
async def logout(request: Request):
    """Sign out end-to-end:

    1. Revoke the user's retained OAuth tokens at the IdP (RFC 7009) — this
       kills the access/refresh tokens, including any bearer token issued to
       MCP clients for the same grant.
    2. Redirect the browser to the IdP's end_session_endpoint (RP-initiated
       logout) so Authentik's own session cookie dies too. Without this, a
       subsequent /login is silently re-authenticated by the still-live IdP
       session and the user lands back inside the app.
    3. /login (the post_logout_redirect_uri target) clears the local session
       and token cookies before starting a fresh flow.
    """
    tokens = auth.retained_tokens(request)
    revoked = await auth.revoke_tokens(tokens)
    user = getattr(request.state, "user", None)
    if revoked:
        log.info("logout: revoked %s (%s)", ",".join(revoked), user.username if user else "?")
    logout_url = await auth.build_logout_redirect(request)
    if logout_url:
        return RedirectResponse(logout_url, status_code=302)
    # No end_session_endpoint advertised (or discovery failed): local logout only.
    resp = RedirectResponse("/login", status_code=302)
    auth.clear_session_cookie(resp)
    auth.clear_tokens_cookie(resp)
    return resp


# ---- mock auth (dev only; enabled with AUTH_MODE=mock) ----

@app.get("/mock/login")
async def mock_login(request: Request, next: str = "/", username: str = "dev",
                     groups: str = ""):
    if settings.auth_mode != "mock":
        raise HTTPException(status_code=404)
    group_list = [g.strip().lower() for g in (groups or ",".join(settings.mock_groups)).split(",") if g.strip()]
    from .auth import normalize_username
    uname = normalize_username(username)
    user = store.upsert_user(f"mock-{uname}", uname, f"{uname}@local.dev", uname.title(), group_list)
    if not auth.is_allowed(user.groups):
        return templates.TemplateResponse(request, "forbidden.html",
                                          {"user": user, "groups": user.groups,
                                           "allowed": settings.allowed_groups}, status_code=403)
    resp = RedirectResponse(next or "/", status_code=302)
    auth.create_session_cookie(resp, user)
    return resp


# ---------------------------------------------------------------- helpers

def _auth_error_page(request: Request, message: str, status: int = 400) -> HTMLResponse:
    return templates.TemplateResponse(request, "error.html",
                                      {"user": getattr(request.state, "user", None),
                                       "title": "Authentication error", "message": message},
                                      status_code=status)


def _abs_url(request: Request, path: str) -> str:
    return auth.absolute_base(request) + path


def _artifact_payload(meta, request: Request) -> dict:
    payload = art.payload(meta, _abs_url(request, ""))
    payload["content_url"] = _abs_url(request, f"/a/{meta.uid}/raw")
    return payload


def _resolve_or_404(ident: str):
    try:
        return art.resolve(store, ident)
    except ArtifactError:
        raise HTTPException(status_code=404, detail="Artifact not found")


# ---------------------------------------------------------------- browser: list + views

@app.get("/", response_class=HTMLResponse)
async def index(request: Request, q: str = "", scope: str = "mine",
                user: User = Depends(user_required)):
    owner_id = None if scope == "all" else user.id
    artifacts = store.list_artifacts(owner_id=owner_id, viewer_id=user.id, query=q)
    return templates.TemplateResponse(request, "index.html", {
        "user": user, "artifacts": artifacts, "q": q, "scope": scope,
        "allowed_groups": settings.allowed_groups,
    })


@app.get("/a/{uid}", response_class=HTMLResponse)
@permission(Permission.VIEW, resolve="uid")
async def view_uid(request: Request, uid: str):
    # The permission decorator resolved + checked the artifact already.
    meta = request.state.meta
    user = request.state.user
    return await _render_view(request, meta, user)


def _load_text(meta) -> str | None:
    try:
        path = store.blob_abs_path(meta)
        if meta.size_bytes > 3 * 1024 * 1024:
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


async def _render_view(request: Request, meta, user: User | None) -> HTMLResponse:
    # Callers are guarded by @permission(Permission.VIEW); this is a
    # defense-in-depth check for any future non-decorated caller.
    # Anonymous visitors only ever reach here with a public artifact.
    if not art.can_view(meta, user):
        return _auth_error_page(request, "This artifact is private.", status=403)
    raw_url = f"/a/{meta.uid}/raw"
    body_text = _load_text(meta) if meta.mime_type.startswith(("text/", "application/json")) else None
    rendered_markdown = None
    pretty_json = None
    if meta.mime_type == "text/markdown" and body_text is not None:
        rendered_markdown = sanitize_html(
            md.markdown(body_text, extensions=["fenced_code", "tables", "toc", "nl2br"]))
    elif meta.mime_type == "application/json" and body_text is not None:
        try:
            pretty_json = json.dumps(json.loads(body_text), indent=2, ensure_ascii=False)
        except json.JSONDecodeError:
            pretty_json = None
    iframe_url = f"/a/{meta.uid}/iframe"
    return templates.TemplateResponse(request, "view.html", {
        "user": user, "meta": meta, "raw_url": raw_url, "body_text": body_text,
        "rendered_markdown": rendered_markdown, "pretty_json": pretty_json,
        "iframe_url": iframe_url, "app_url": _abs_url(request, f"/a/{meta.uid}"),
        "origin": auth.absolute_base(request),
        "too_large_to_preview": body_text is None and meta.mime_type.startswith(("text/", "application/json")),
    })


@app.get("/a/{uid}/raw")
@permission(Permission.VIEW, resolve="uid")
async def raw(request: Request, uid: str):
    meta = request.state.meta
    # Read query params directly: the permission decorator pins the wrapper
    # signature, so extra handler params are not forwarded.
    download = request.query_params.get("download", "").lower() in ("1", "true", "yes")
    path = store.blob_abs_path(meta)
    if meta is None:  # pragma: no cover - defensive
        raise HTTPException(status_code=404, detail="Artifact not found")
    if not path.exists():
        raise HTTPException(status_code=410, detail="Blob missing from storage.")
    content = path.read_bytes()
    headers = {}
    if download or meta.mime_type not in INLINE_MIME_TYPES:
        safe_title = re.sub(r"[^a-zA-Z0-9._-]+", "_", meta.title)[:80] or meta.uid
        headers["Content-Disposition"] = f'attachment; filename="{safe_title}"'
    else:
        # Serve raw artifact content in a locked-down sandbox so HTML artifacts
        # can never read this site's cookies or call its API.
        headers["Content-Security-Policy"] = "default-src 'none'; img-src data: blob:; style-src 'unsafe-inline'; sandbox"
        headers["X-Content-Type-Options"] = "nosniff"
        headers["X-Robots-Tag"] = "noindex"
    return Response(content=content, media_type=meta.mime_type, headers=headers)


@app.get("/a/{uid}/iframe")
@permission(Permission.VIEW, resolve="uid")
async def iframe(request: Request, uid: str):
    """Sandboxed frame used by the HTML viewer."""
    meta = request.state.meta
    # Read query params directly: the permission decorator pins the wrapper
    # signature, so extra handler params are not forwarded.
    scripts = request.query_params.get("scripts", "").lower() in ("1", "true", "yes")
    if not meta.mime_type.startswith("text/html"):
        raise HTTPException(status_code=400, detail="iframe view only available for HTML artifacts")
    path = store.blob_abs_path(meta)
    sandbox = "allow-scripts allow-popups allow-forms" if scripts else "allow-popups"
    headers = {
        "Content-Security-Policy": f"sandbox {sandbox}; default-src 'none'; img-src data: blob: https: http:; style-src 'unsafe-inline'",
        "X-Content-Type-Options": "nosniff",
        "X-Robots-Tag": "noindex",
        "X-Frame-Options": "SAMEORIGIN",
    }
    return Response(content=path.read_bytes(), media_type="text/html; charset=utf-8", headers=headers)


_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{2,62}$")


# ---------------------------------------------------------------- browser: uploads (UI form)

@app.post("/upload")
async def ui_upload(request: Request, file: UploadFile = File(...), title: str = Form(""),
                    short_name: str = Form(""), tags: str = Form(""),
                    description: str = Form(""), visibility: str = Form("public"),
                    user: User = Depends(user_required)):
    q = request.query_params.get("q", "")
    scope = request.query_params.get("scope", "mine")

    def back(msg: str, status: int = 302) -> RedirectResponse:
        return RedirectResponse(f"/?upload_error={quote_plus(msg)}&scope={scope}&q={quote_plus(q)}", status_code=status)

    content = await file.read()
    try:
        mime, warning = detect_and_validate(content, file.filename, file.content_type)
        meta = art.create_artifact(store=store, user=user, content=content,
                                   filename=file.filename, mime=mime,
                                   title=title or (file.filename or "Untitled artifact"),
                                   short_name=short_name, tags=tags, description=description,
                                   visibility=visibility)
    except (ValidationError, ValueError) as exc:
        return back(str(exc))
    log.info("ui upload: %s (%s) by %s", meta.title, meta.uid, user.username)
    return RedirectResponse(f"/a/{meta.uid}", status_code=302)


@app.post("/a/{uid}/delete")
@permission(Permission.OWNER, resolve="uid")
async def ui_delete(request: Request, uid: str):
    # The permission decorator already verified ownership.
    store.delete_artifact(request.state.meta.id)
    return RedirectResponse("/", status_code=302)


# ---------------------------------------------------------------- short-name route
# Registered LAST on purpose: it is a catch-all for single path segments and
# must not shadow the routes above.

@app.get("/{slug}")
@permission(Permission.VIEW, resolve="slug")
async def view_short(request: Request, slug: str):
    """Short-name route: /<short-name> resolves to the artifact (same view as /a/{uid})."""
    slug = slug.lower().strip("/")
    if slug in RESERVED_SLUGS or not SLUG_RE.match(slug):
        raise HTTPException(status_code=404, detail="Not found")
    # The permission decorator resolved + checked the artifact via the slug.
    meta = request.state.meta
    user = request.state.user
    return await _render_view(request, meta, user)


# ---------------------------------------------------------------- error handlers

# ------------------------------------------------- OAuth discovery (RFC 9728)

# MCP clients (Open WebUI, Claude, ...) discover how to authorize against this
# server via the Protected Resource Metadata document. Without it they fall
# back to guessing well-known URLs, get the browser-login redirect, and fail
# to connect. Registered BEFORE the catch-all slug route so /.well-known/* is
# never treated as a short name.


@app.get("/.well-known/oauth-protected-resource")
@app.get("/.well-known/oauth-protected-resource/mcp")
async def oauth_protected_resource(request: Request):
    """RFC 9728 Protected Resource Metadata for the /mcp resource."""
    base = auth.absolute_base(request)
    resource = (settings.mcp_resource_url or base).rstrip("/")
    doc = {
        "resource": resource,
        "authorization_servers": [settings.authentik_issuer.rstrip("/")] if settings.authentik_issuer else [],
        "bearer_methods_supported": ["header"],
        "scopes_supported": ["openid", "profile", "email", "groups", "offline_access"],
        # We do NOT support Client ID Metadata Documents; clients should use
        # static registration or DCR against the authorization server.
        "client_id_metadata_document_supported": False,
    }
    return JSONResponse(doc, headers={"Cache-Control": "public, max-age=300"})


@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException):
    if exc.status_code == 401:
        # Preserve the requested location so the visitor lands back on the
        # private artifact after signing in (mirrors the middleware's gate).
        next_url = request.url.path + (f"?{request.url.query}" if request.url.query else "")
        return RedirectResponse(f"/login?next={quote_plus(next_url)}", status_code=302)
    return templates.TemplateResponse(request, "error.html",
                                      {"user": getattr(request.state, "user", None),
                                       "title": f"Error {exc.status_code}", "message": exc.detail},
                                      status_code=exc.status_code)


# ---------------------------------------------------------------- MCP mount

# The MCP endpoint (/mcp, Streamable HTTP, per-user OAuth bearer auth) is the
# only push surface; it also starts the MCP session manager's task group via
# the app lifespan. Identity resolution is shared with the browser surface
# (app/identity.py), so both admit the same user records.
install_mcp(app, store, identity)


# ---------------------------------------------------------------- startup banner

@app.on_event("startup")
async def startup() -> None:
    problems = settings.validate()
    if settings.auth_mode == "mock":
        problems = [p for p in problems if "AUTHENTIK" not in p]
        log.warning("AUTH_MODE=mock — fake login enabled. Do not use in production.")
    for p in problems:
        log.warning("config: %s", p)
    log.info("ai-artifacts ready (auth=%s, allowed_groups=%s, data=%s)",
             settings.auth_mode, settings.allowed_groups, settings.data_dir)
