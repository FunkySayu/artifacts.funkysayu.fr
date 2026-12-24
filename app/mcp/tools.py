"""The MCP server and its tools."""

import base64
from dataclasses import asdict
from pathlib import Path
from typing import Any

from mcp.server.fastmcp import Context, FastMCP
from mcp.server.transport_security import TransportSecuritySettings

from .. import config
from ..artifacts import publish, remove, update
from ..render import SELECTABLE_KINDS, document_payload
from ..store import Artifact, store

mcp = FastMCP(
    "ai-artifacts",
    instructions="The team artifacts gallery. Use publish_artifact to save a deliverable, list_artifacts to see "
                 "what exists, get_artifact to retrieve one, and update_artifact/delete_artifact to revise or remove "
                 "your own. get_artifact opens a document app in which readers comment on passages; comments "
                 "persist across versions, so revise with update_artifact when a reader asks. "
                 "Every call acts as the signed-in user.",
    stateless_http=True, json_response=True,
    # The bearer token protects the route; the Host header is the reverse proxy's business.
    transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False))
mcp.streamable_http_app()  # creates mcp.session_manager

APP_MIME_TYPE = "text/html;profile=mcp-app"
APP_RESOURCE_URI = "ui://artifact"
STATIC = Path(__file__).resolve().parent.parent / "static"
QUOTE_MAX_CHARS = 4000
COMMENT_MAX_CHARS = 4000


@mcp.resource(APP_RESOURCE_URI, name="Artifact document app",
              description="Document viewer and comment flow for get_artifact results.",
              mime_type=APP_MIME_TYPE, meta={"ui": {"csp": {}}})
def artifact_app() -> str:
    """The MCP app HTML, served as one self-contained document."""
    return (STATIC / "app.html").read_text("utf-8")


def _tool(visibility: tuple[str, ...] = ("model",), **ui):
    # visibility must be a list, Open WebUI hides the tool otherwise.
    return mcp.tool(meta={"ui": {"visibility": list(visibility), **ui}})


@_tool()
def publish_artifact(content: str, ctx: Context, title: str = "", description: str = "", filename: str = "",
                     mime_type: str = "", short_name: str = "", tags: list[str] | str | None = None,
                     visibility: str = "private") -> dict[str, Any]:
    """Publish a deliverable (HTML, Markdown, text, JSON or image) to the team gallery.

    Args:
        content: The full content as text; for binary, '__base64__' followed by the base64 data.
        title: Defaults to the filename.
        description: One line about the artifact.
        filename: Used to detect the type, e.g. "report.html".
        mime_type: Detected when omitted.
        short_name: Optional. Omit it and the artifact only gets its uid URL. If given: a stable slug,
            4-63 characters among a-z, 0-9, '-', '_', unique; use update_artifact to revise one.
        tags: List or comma-separated string.
        visibility: "private" (default, only you) or "public" (anyone with the link).

    Returns:
        {"artifact": {...}} with the new artifact's uid, url and short_url.

    Raises:
        ValueError: Invalid or truncated content, or the short name is taken.
    """
    request = ctx.request_context.request
    if content.startswith("__base64__"):
        blob = base64.b64decode(content.removeprefix("__base64__"), validate=True)
    else:
        blob = content.encode()
    artifact = publish(request.state.user, blob, title=title, description=description, filename=filename,
                       mime_type=mime_type, short_name=short_name, tags=tags, visibility=visibility)
    return {"artifact": artifact.payload(config.base_url(request))}


@_tool()
def list_artifacts(ctx: Context, query: str = "", limit: int = 100) -> dict[str, Any]:
    """List your artifacts and everyone's public ones.

    Args:
        query: Matches titles, tags, uids and short names.
        limit: At most 500.

    Returns:
        {"count": n, "artifacts": [...]} ordered newest first.
    """
    request = ctx.request_context.request
    found = store.list_artifacts(request.state.user, query, limit=max(1, min(limit, 500)))
    return {"count": len(found), "artifacts": [a.payload(config.base_url(request)) for a in found]}


@_tool(resourceUri=APP_RESOURCE_URI)
def get_artifact(reference: str, ctx: Context, version: int = 0) -> dict[str, Any]:
    """Fetch an artifact's metadata and content, rendered for the document MCP app.

    Args:
        reference: The artifact's uid or short name.
        version: 0 (default) for the current content, or 1..versions for an older one.

    Returns:
        {"artifact": {...}, "document": {...}, "comments": [...], "selectable": bool}.
        `document` has `kind` (html, markdown, text, json, image or other), `size_bytes` and
        `truncated`, plus `html`, `source` (Markdown), `text` (JSON, text) or `data_url`
        (images) when the content fits. `comments` lists every comment on the artifact as
        {id, version, author, quote, body, created_at}; `selectable` is false when the
        document cannot be displayed for commenting.

    Raises:
        ValueError: No visible artifact, or that version does not exist.
    """
    request = ctx.request_context.request
    artifact = _visible(reference, request)
    path = store.version_blob(artifact, version) if version else store.blob(artifact)
    if version and path is None:
        raise ValueError(f"Version {version} does not exist; the artifact has {artifact.versions} older versions.")
    document = document_payload(artifact.mime_type, path.read_bytes(), config.MCP_APP_MAX_BYTES)
    return {"artifact": artifact.payload(config.base_url(request)), "document": document,
            "comments": _comments(artifact),
            "selectable": document["kind"] in SELECTABLE_KINDS and not document["truncated"]}


@_tool(visibility=("app",))
def create_comment(reference: str, quote: str, comment: str, ctx: Context,
                   version: int = 0) -> dict[str, Any]:
    """Save a reader's comment on a quoted passage. Called by the document app, not the model.

    Args:
        reference: The artifact's uid or short name.
        quote: The passage the reader selected in the document.
        comment: The reader's comment.
        version: The version the passage was read at; 0 (default) means the current version.

    Returns:
        {"comment": {...}, "comments": [...]}: the saved comment and the artifact's full list,
        each {id, version, author, quote, body, created_at}.

    Raises:
        ValueError: No visible artifact, an unknown version, or an empty or oversized field.
    """
    request = ctx.request_context.request
    artifact = _visible(reference, request)
    quote, comment = quote.strip(), comment.strip()
    if not quote:
        raise ValueError("The quoted selection is empty.")
    if len(quote) > QUOTE_MAX_CHARS:
        raise ValueError(f"The quoted selection exceeds {QUOTE_MAX_CHARS} characters.")
    if not comment:
        raise ValueError("The comment is empty.")
    if len(comment) > COMMENT_MAX_CHARS:
        raise ValueError(f"The comment exceeds {COMMENT_MAX_CHARS} characters.")
    if not version:
        version = artifact.version
    elif not 1 <= version <= artifact.version:
        raise ValueError(f"Version {version} does not exist; this artifact has versions 1..{artifact.version}.")
    saved = store.add_comment(artifact, request.state.user, version, quote, comment)
    return {"comment": asdict(saved), "comments": _comments(artifact)}


def _comments(artifact: Artifact) -> list[dict[str, Any]]:
    return [asdict(c) for c in store.list_comments(artifact)]


def _visible(reference: str, request) -> Artifact:
    """Resolve a uid or slug and require that the caller may see it."""
    artifact = store.artifact(reference) or store.artifact_by_slug(reference)
    if artifact is None or not artifact.visible_to(request.state.user):
        raise ValueError(f"No artifact matching '{reference}', or it is private.")
    return artifact


@_tool()
def update_artifact(reference: str, ctx: Context, title: str | None = None, description: str | None = None,
                    tags: list[str] | str | None = None, short_name: str | None = None,
                    visibility: str | None = None, content: str | None = None) -> dict[str, Any]:
    """Update your own artifact. New content replaces the file and bumps its version.

    Args:
        reference: The artifact's uid or short name.
        title: Omitted: unchanged.
        description: Omitted: unchanged; "" clears it.
        tags: List or comma-separated string; "" clears them.
        short_name: Omitted: unchanged; "" releases the slug.
        visibility: "public" or "private"; omitted: unchanged.
        content: New content ('__base64__' prefix for binary), replaces the file as a new version.

    Returns:
        {"artifact": {...}} of the updated artifact, with its new `version`.

    Raises:
        ValueError: Not the owner, invalid content, or the short name is taken.
    """
    request = ctx.request_context.request
    artifact = _owned(reference, request)
    blob = None
    if content is not None:
        blob = (base64.b64decode(content.removeprefix("__base64__"), validate=True)
                if content.startswith("__base64__") else content.encode())
    artifact = update(request.state.user, artifact, title=title, description=description, tags=tags,
                      short_name=short_name, visibility=visibility, content=blob)
    return {"artifact": artifact.payload(config.base_url(request))}


@_tool()
def delete_artifact(reference: str, ctx: Context) -> dict[str, Any]:
    """Permanently delete your own artifact, including its older versions.

    Args:
        reference: The artifact's uid or short name.

    Returns:
        {"deleted": uid}.

    Raises:
        ValueError: Not the owner, or no visible artifact.
    """
    request = ctx.request_context.request
    artifact = _owned(reference, request)
    remove(request.state.user, artifact)
    return {"deleted": artifact.uid}


def _owned(reference: str, request) -> Artifact:
    """Resolve a uid or slug and require ownership."""
    artifact = store.artifact(reference) or store.artifact_by_slug(reference)
    if artifact is None or not artifact.visible_to(request.state.user):
        raise ValueError(f"No artifact matching '{reference}', or it is private.")
    if artifact.owner_id != request.state.user.id:
        raise ValueError("Only the owner can update or delete this artifact.")
    return artifact
