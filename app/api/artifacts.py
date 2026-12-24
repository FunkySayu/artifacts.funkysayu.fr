"""/_/artifacts"""

import re
from dataclasses import asdict
from typing import Literal

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, Response

from ..artifacts import EXTENSIONS, publish
from ..auth import require_user, session_user
from ..config import base_url
from ..render import markdown_document, pretty_json
from ..store import Artifact, User, store

router = APIRouter(prefix="/artifacts")


def visible(uid: str, user: User | None = Depends(session_user)) -> Artifact:
    artifact = store.artifact(uid)
    if artifact is None:
        raise HTTPException(404, "Artifact not found.")
    if artifact.visibility != "public" and not artifact.visible_to(require_user(user)):
        raise HTTPException(403, "This artifact is private.")
    return artifact


def owned(artifact: Artifact = Depends(visible), user: User = Depends(require_user)) -> Artifact:
    if artifact.owner_id != user.id:
        raise HTTPException(403, "Only the owner can do this.")
    return artifact


@router.get("")
def list_artifacts(request: Request, q: str = "", mine: bool = False, user: User = Depends(require_user)):
    return [a.payload(base_url(request)) for a in store.list_artifacts(user, q, mine)]


@router.post("", status_code=201)
def upload(request: Request, file: UploadFile = File(), title: str = Form(""), short_name: str = Form(""),
           tags: str = Form(""), description: str = Form(""), visibility: str = Form("private"),
           user: User = Depends(require_user)):
    try:
        artifact = publish(user, file.file.read(), filename=file.filename or "", mime_type=file.content_type or "",
                           title=title, short_name=short_name, tags=tags, description=description,
                           visibility=visibility)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return artifact.payload(base_url(request))


@router.get("/{uid}")
def get(request: Request, artifact: Artifact = Depends(visible)):
    return artifact.payload(base_url(request))


@router.patch("/{uid}", status_code=204)
def set_visibility(visibility: Literal["public", "private"] = Form(), artifact: Artifact = Depends(owned)):
    store.set_visibility(artifact, visibility)


@router.delete("/{uid}", status_code=204)
def delete(artifact: Artifact = Depends(owned)):
    store.delete_artifact(artifact)


@router.get("/{uid}/comments")
def comments(artifact: Artifact = Depends(visible)):
    return [asdict(c) for c in store.list_comments(artifact)]


@router.get("/{uid}/raw")
def raw(artifact: Artifact = Depends(visible), download: bool = False, render: bool = False):
    """The stored bytes; `render` turns Markdown into HTML and indents JSON."""
    # Artifacts are single-file pages: inline scripts/styles and libraries from any https CDN must load.
    # Isolation comes from the sandbox (no allow-same-origin: opaque origin, no cookies/storage/API)
    # and from never granting connect-src, which falls back to default-src 'none' (no fetch/exfil).
    csp = ("sandbox allow-scripts allow-forms allow-popups allow-popups-to-escape-sandbox; default-src 'none'; "
           "script-src 'self' https: 'unsafe-inline'; style-src 'self' https: 'unsafe-inline'; "
           "font-src 'self' https: data: blob:; img-src 'self' https: data: blob:; "
           "media-src 'self' https: data: blob:; frame-src 'none'; object-src 'none'; "
           "base-uri 'none'; form-action 'none'")
    headers = {"Content-Security-Policy": csp, "X-Robots-Tag": "noindex"}
    path, mime = store.blob(artifact), artifact.mime_type
    if render and mime == "text/markdown":
        return HTMLResponse(markdown_document(path.read_text("utf-8")), headers=headers)
    if render and mime == "application/json":
        return Response(pretty_json(path.read_bytes()), media_type="text/plain", headers=headers)
    name = re.sub(r"[^\w.-]+", "_", artifact.title).removesuffix(f".{EXTENSIONS[mime]}")
    return FileResponse(path, media_type=mime, headers=headers, filename=f"{name}.{EXTENSIONS[mime]}",
                        content_disposition_type="attachment" if download else "inline")
