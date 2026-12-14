"""ai-artifacts — store & present AI-agent artifacts, Authentik-protected."""

from __future__ import annotations

import base64
import json
import logging
import re
import time
from pathlib import Path
from urllib.parse import quote_plus

import markdown as md
from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel

from .auth import Auth, DiscoveryError, current_user_or_none
from .config import RESERVED_SLUGS, settings
from .sanitize import sanitize_html
from .store import Store, User, valid_short_name
from .validation import INLINE_MIME_TYPES, ValidationError, detect_and_validate

log = logging.getLogger("ai-artifacts")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

BASE_DIR = Path(__file__).resolve().parent
app = FastAPI(title="ai-artifacts", docs_url=None, redoc_url=None)
store = Store(settings.data_dir)
auth = Auth(store, settings)
app.state.store = store
app.state.auth = auth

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

PUBLIC_PREFIXES = ("/login", "/callback", "/mock/", "/static/", "/healthz", "/favicon")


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
        if path.startswith("/api/"):
            return JSONResponse({"ok": False, "error": "Not authenticated. Send 'Authorization: Bearer <api token>'."},
                                status_code=401)
        next_url = path + (f"?{request.url.query}" if request.url.query else "")
        return RedirectResponse(f"/login?next={next_url}", status_code=302)

    groups = user.groups
    if not auth.is_allowed(groups):
        if path.startswith("/api/"):
            return JSONResponse({"ok": False, "error": f"Forbidden: you must be a member of "
                                                       f"'{'/'.join(settings.allowed_groups)}'."}, status_code=403)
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
    if settings.auth_mode == "mock":
        target = f"/mock/login?next={quote_plus(next)}"
        return RedirectResponse(target, status_code=302)
    if settings.auth_mode == "off":
        return RedirectResponse(next, status_code=302)
    try:
        url, _ = await auth.build_login_redirect(request, next_path=next or "/")
    except Exception as exc:  # noqa: BLE001
        return _auth_error_page(request, f"Cannot start login: {exc}", status=500)
    return RedirectResponse(url, status_code=302)


@app.get("/callback")
async def oidc_callback(request: Request, code: str = "", state: str = "",
                        error: str = "", error_description: str = ""):
    if error:
        return _auth_error_page(request, f"Authentik returned an error: {error} {error_description}", status=401)
    try:
        state_data = auth.parse_state(state)
        claims = await auth.exchange_code(request, code, state_data["verifier"], state_data["nonce"])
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
    log.info("login ok: %s groups=%s", user.username, groups)
    return resp


@app.post("/logout")
async def logout(request: Request):
    resp = RedirectResponse("/login", status_code=302)
    auth.clear_session_cookie(resp)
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
    return {
        "uid": meta.uid,
        "short_name": meta.short_name,
        "title": meta.title,
        "description": meta.description,
        "mime_type": meta.mime_type,
        "tags": meta.tags,
        "visibility": meta.visibility,
        "size_bytes": meta.size_bytes,
        "checksum": meta.checksum,
        "owner": meta.owner_username,
        "created_at": meta.created_at,
        "updated_at": meta.updated_at,
        "url": _abs_url(request, f"/a/{meta.uid}"),
        "short_url": _abs_url(request, f"/{meta.short_name}") if meta.short_name else None,
        "content_url": _abs_url(request, f"/a/{meta.uid}/raw"),
    }


def _resolve_or_404(ident: str):
    meta = None
    if re.fullmatch(r"[a-f0-9]{4,64}", ident or ""):
        meta = store.get_artifact_by_uid(ident)
        if meta is None:  # maybe prefix match like paste sites
            pass
    if meta is None:
        meta = store.get_artifact_by_short_name(ident.lower())
    if meta is None:
        raise HTTPException(status_code=404, detail="Artifact not found")
    return meta


def _can_view(meta, user: User) -> bool:
    return meta.visibility == "public" or meta.owner_id == user.id


def _parse_tags(raw) -> list[str]:
    if raw is None:
        return []
    if isinstance(raw, str):
        parts = re.split(r"[,\s]+", raw)
    elif isinstance(raw, list):
        parts = [str(p) for p in raw]
    else:
        parts = []
    tags = []
    for p in parts:
        p = re.sub(r"^#+", "", p.strip()).lower()
        if p and re.fullmatch(r"[a-z0-9._-]{1,40}", p) and p not in tags:
            tags.append(p)
    return tags[:20]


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
async def view_uid(request: Request, uid: str, user: User = Depends(user_required)):
    meta = _resolve_or_404(uid)
    return await _render_view(request, meta, user)


def _load_text(meta) -> str | None:
    try:
        path = store.blob_abs_path(meta)
        if meta.size_bytes > 3 * 1024 * 1024:
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


async def _render_view(request: Request, meta, user: User) -> HTMLResponse:
    if not _can_view(meta, user):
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
async def raw(request: Request, uid: str, download: bool = False,
              user: User = Depends(user_required)):
    meta = _resolve_or_404(uid)
    if not _can_view(meta, user):
        raise HTTPException(status_code=403, detail="This artifact is private.")
    path = store.blob_abs_path(meta)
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
async def iframe(request: Request, uid: str, scripts: bool = False,
                 user: User = Depends(user_required)):
    """Sandboxed frame used by the HTML viewer."""
    meta = _resolve_or_404(uid)
    if not _can_view(meta, user):
        raise HTTPException(status_code=403, detail="This artifact is private.")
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
        meta = _create_artifact(user=user, content=content, filename=file.filename,
                                mime=mime, title=title or (file.filename or "Untitled artifact"),
                                short_name=short_name, tags=tags, description=description,
                                visibility=visibility)
    except (ValidationError, ValueError) as exc:
        return back(str(exc))
    log.info("ui upload: %s (%s) by %s", meta.title, meta.uid, user.username)
    return RedirectResponse(f"/a/{meta.uid}", status_code=302)


def _create_artifact(*, user: User, content: bytes, filename: str | None, mime: str,
                     title: str, short_name: str, tags, description: str,
                     visibility: str):
    sn = (short_name or "").strip().lower()
    if sn:
        if not valid_short_name(sn):
            raise ValueError("short_name must be at least 3 characters: lowercase letters, digits, '-' or '_', starting with a letter or digit.")
        if sn in RESERVED_SLUGS:
            raise ValueError(f"short_name '{sn}' is reserved.")
        if store.short_name_exists(sn):
            raise ValueError(f"short_name '{sn}' is already taken.")
    vis = visibility if visibility in ("public", "private") else "public"
    meta = store.create_artifact(
        title=(title or filename or "Untitled artifact")[:200],
        description=(description or "")[:2000],
        mime_type=mime, owner_id=user.id, tags=_parse_tags(tags),
        visibility=vis, content=content, short_name=sn or None,
    )
    return meta


# ---------------------------------------------------------------- browser: tokens page

@app.get("/tokens", response_class=HTMLResponse)
async def tokens_page(request: Request, user: User = Depends(user_required),
                      new_token: str = ""):
    tokens = store.list_api_tokens(user.id)
    return templates.TemplateResponse(request, "tokens.html",
                                      {"user": user, "tokens": tokens, "new_token": new_token,
                                       "api_base": _abs_url(request, "/api")})


@app.post("/tokens/create")
async def tokens_create(request: Request, name: str = Form("agent"),
                        user: User = Depends(user_required)):
    token_id, plaintext = store.create_api_token(user.id, name[:60] or "agent")
    return RedirectResponse(f"/tokens?new_token={quote_plus(plaintext)}", status_code=302)


@app.post("/tokens/revoke")
async def tokens_revoke(token_id: int = Form(...), user: User = Depends(user_required)):
    store.revoke_api_token(token_id, user.id)
    return RedirectResponse("/tokens", status_code=302)


@app.post("/a/{uid}/delete")
async def ui_delete(uid: str, request: Request, user: User = Depends(user_required)):
    meta = _resolve_or_404(uid)
    if meta.owner_id != user.id:
        raise HTTPException(status_code=403, detail="Only the owner can delete an artifact.")
    store.delete_artifact(meta.id)
    return RedirectResponse("/", status_code=302)


# ---------------------------------------------------------------- API (agent-facing)

class ArtifactJSON(BaseModel):
    content: str | None = None
    content_base64: str | None = None
    filename: str | None = None
    mime_type: str | None = None
    title: str | None = None
    description: str | None = None
    short_name: str | None = None
    tags: list[str] | str | None = None
    visibility: str = "public"


@app.get("/api/artifacts")
async def api_list(request: Request, scope: str = "mine", q: str = "",
                   user: User = Depends(user_required)):
    arts = store.list_artifacts(owner_id=None if scope == "all" else user.id,
                                 viewer_id=user.id, query=q)
    return {"ok": True, "artifacts": [_artifact_payload(a, request) for a in arts]}


@app.get("/api/whoami")
async def api_whoami(user: User = Depends(user_required)):
    return {"ok": True, "username": user.username, "display_name": user.display_name,
            "groups": user.groups, "allowed_groups": settings.allowed_groups}


@app.post("/api/artifacts")
async def api_create(request: Request, user: User = Depends(user_required)):
    warnings: list[str] = []
    content_type = (request.headers.get("content-type") or "").lower()

    if content_type.startswith("multipart/form-data"):
        form = await request.form()
        upload = form.get("file")
        if upload is None or not hasattr(upload, "read"):
            return _api_error(400, "multipart upload requires a 'file' field")
        content = await upload.read()
        filename = upload.filename
        declared = (upload.content_type or "") or str(form.get("mime_type") or "")
        title = str(form.get("title") or filename or "Untitled artifact")
        description = str(form.get("description") or "")
        short_name = str(form.get("short_name") or "")
        tags = form.get("tags")
        visibility = str(form.get("visibility") or "public")
    elif content_type.startswith("application/json"):
        try:
            body = ArtifactJSON(**(await request.json()))
        except Exception as exc:  # noqa: BLE001
            return _api_error(400, f"Invalid JSON body: {exc}")
        if body.content is not None and body.content_base64 is not None:
            return _api_error(400, "Provide only one of content / content_base64")
        if body.content is not None:
            content = body.content.encode("utf-8")
        elif body.content_base64 is not None:
            try:
                content = base64.b64decode(body.content_base64, validate=True)
            except Exception as exc:  # noqa: BLE001
                return _api_error(400, f"Invalid base64 content: {exc}")
        else:
            return _api_error(400, "Missing 'content' (or 'content_base64' for binary) field")
        filename = body.filename
        declared = body.mime_type or ""
        title = body.title or filename or "Untitled artifact"
        description = body.description or ""
        short_name = body.short_name or ""
        tags = body.tags
        visibility = body.visibility
    else:
        # Raw body push: POST content with a Content-Type header.
        content = await request.body()
        filename = request.query_params.get("filename")
        declared = request.headers.get("content-type") or ""
        title = request.query_params.get("title") or filename or "Untitled artifact"
        description = request.query_params.get("description") or ""
        short_name = request.query_params.get("short_name") or ""
        tags = request.query_params.get("tags")
        visibility = request.query_params.get("visibility") or "public"

    if len(content) > settings.max_upload_bytes:
        return _api_error(413, f"Artifact exceeds the {settings.max_upload_mb} MB limit")

    try:
        mime, warning = detect_and_validate(content, filename, declared or None)
        if warning:
            warnings.append(warning)
        meta = _create_artifact(user=user, content=content, filename=filename, mime=mime,
                                title=title, short_name=short_name, tags=tags,
                                description=description, visibility=visibility)
    except ValidationError as exc:
        return _api_error(422, exc.message)
    except ValueError as exc:
        return _api_error(400, str(exc))

    log.info("api upload: %s (%s) by %s", meta.title, meta.uid, user.username)
    payload = _artifact_payload(meta, request)
    return JSONResponse({"ok": True, "warnings": warnings, "artifact": payload}, status_code=201)


@app.get("/api/artifacts/{ident}")
async def api_get(ident: str, request: Request, user: User = Depends(user_required)):
    meta = _resolve_or_404(ident)
    if not _can_view(meta, user):
        return _api_error(403, "This artifact is private.")
    return {"ok": True, "artifact": _artifact_payload(meta, request)}


@app.get("/api/artifacts/{ident}/content")
async def api_content(ident: str, user: User = Depends(user_required)):
    meta = _resolve_or_404(ident)
    if not _can_view(meta, user):
        return _api_error(403, "This artifact is private.")
    path = store.blob_abs_path(meta)
    if not path.exists():
        return _api_error(410, "Blob missing from storage.")
    return Response(content=path.read_bytes(), media_type=meta.mime_type)


@app.delete("/api/artifacts/{ident}")
async def api_delete(ident: str, user: User = Depends(user_required)):
    meta = _resolve_or_404(ident)
    if meta.owner_id != user.id:
        return _api_error(403, "Only the owner can delete an artifact.")
    store.delete_artifact(meta.id)
    return {"ok": True, "deleted": meta.uid}


@app.post("/api/artifacts/{ident}/update")
async def api_update(ident: str, request: Request, user: User = Depends(user_required)):
    meta = _resolve_or_404(ident)
    if meta.owner_id != user.id:
        return _api_error(403, "Only the owner can update an artifact.")
    body = await request.json()
    kwargs: dict = {}
    if "title" in body:
        kwargs["title"] = str(body["title"])[:200]
    if "description" in body:
        kwargs["description"] = str(body["description"])[:2000]
    if "tags" in body:
        kwargs["tags"] = _parse_tags(body["tags"])
    if "visibility" in body and str(body["visibility"]) in ("public", "private"):
        kwargs["visibility"] = str(body["visibility"])
    if "short_name" in body:
        sn = str(body["short_name"] or "").strip().lower()
        if sn == "":
            kwargs["short_name"] = None
        else:
            if not valid_short_name(sn) or sn in RESERVED_SLUGS:
                return _api_error(400, "Invalid short_name")
            other = store.get_artifact_by_short_name(sn)
            if other and other.id != meta.id:
                return _api_error(409, f"short_name '{sn}' is already taken")
            kwargs["short_name"] = sn
    updated = store.update_artifact(meta.id, **kwargs)
    return {"ok": True, "artifact": _artifact_payload(updated, request)}


@app.get("/api/check-short")
async def api_check_short(name: str, user: User = Depends(user_required)):
    name = name.strip().lower()
    if not valid_short_name(name):
        return {"ok": True, "available": False, "reason": "at least 3 chars, lowercase letters/digits/-/_"}
    if name in RESERVED_SLUGS:
        return {"ok": True, "available": False, "reason": "reserved"}
    return {"ok": True, "available": not store.short_name_exists(name)}


# ---------------------------------------------------------------- short-name route
# Registered LAST on purpose: it is a catch-all for single path segments and
# must not shadow the routes above.

@app.get("/{slug}")
async def view_short(request: Request, slug: str, user: User = Depends(user_required)):
    """Short-name route: /<short-name> resolves to the artifact."""
    slug = slug.lower().strip("/")
    if slug in RESERVED_SLUGS or not _SLUG_RE.match(slug):
        raise HTTPException(status_code=404, detail="Not found")
    meta = store.get_artifact_by_short_name(slug)
    if meta is None:
        raise HTTPException(status_code=404, detail=f"No artifact with short-name '{slug}'")
    return await _render_view(request, meta, user)


def _api_error(status: int, message: str) -> JSONResponse:
    return JSONResponse({"ok": False, "error": message}, status_code=status)


# ---------------------------------------------------------------- error handlers

@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException):
    if request.url.path.startswith("/api/"):
        return JSONResponse({"ok": False, "error": exc.detail}, status_code=exc.status_code)
    if exc.status_code == 401:
        return RedirectResponse("/login", status_code=302)
    return templates.TemplateResponse(request, "error.html",
                                      {"user": getattr(request.state, "user", None),
                                       "title": f"Error {exc.status_code}", "message": exc.detail},
                                      status_code=exc.status_code)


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
