"""The MCP server and its tools."""

import base64
from typing import Any

from mcp.server.fastmcp import Context, FastMCP
from mcp.server.transport_security import TransportSecuritySettings

from .. import config
from ..artifacts import publish, remove, update
from ..store import Artifact, store

mcp = FastMCP(
    "ai-artifacts",
    instructions="The team artifacts gallery. Use publish_artifact to save a deliverable, list_artifacts to see "
                 "what exists, get_artifact to retrieve one, and update_artifact/delete_artifact to revise or remove "
                 "your own. Every call acts as the signed-in user.",
    stateless_http=True, json_response=True,
    # The bearer token protects the route; the Host header is the reverse proxy's business.
    transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False))
mcp.streamable_http_app()  # creates mcp.session_manager


def _tool(**ui):
    # visibility must be a list, Open WebUI hides the tool otherwise.
    return mcp.tool(meta={"ui": {"visibility": ["model"], **ui}})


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
    """
    request = ctx.request_context.request
    found = store.list_artifacts(request.state.user, query, limit=max(1, min(limit, 500)))
    return {"count": len(found), "artifacts": [a.payload(config.base_url(request)) for a in found]}


@_tool(resourceUri="ui://artifact")
def get_artifact(ident: str, ctx: Context, version: int = 0) -> dict[str, Any]:
    """Fetch an artifact's metadata and content. HTML comes back as an inline MCP App.

    Args:
        ident: The artifact uid or short name.
        version: 0 (default) for the current content, or 1..versions for an older one.
    """
    request = ctx.request_context.request
    artifact = store.artifact(ident) or store.artifact_by_slug(ident)
    if artifact is None or not artifact.visible_to(request.state.user):
        raise ValueError(f"No artifact matching '{ident}', or it is private.")
    path = store.version_blob(artifact, version) if version else store.blob(artifact)
    if version and path is None:
        raise ValueError(f"Version {version} does not exist; the artifact has {artifact.versions} older versions.")
    blob = path.read_bytes()
    result = {"artifact": artifact.payload(config.base_url(request))}
    if artifact.mime_type == "text/html" and len(blob) <= config.MCP_APP_MAX_BYTES:
        result["ui_resource"] = {"uri": "ui://artifact", "mime_type": "text/html;profile=mcp-app",
                                 "title": artifact.title, "html": blob.decode(), "size_bytes": len(blob)}
    elif artifact.mime_type.startswith("image/"):
        result["content_base64"] = base64.b64encode(blob).decode()
    else:
        result["content"] = blob.decode()
    return result


@_tool()
def update_artifact(ident: str, ctx: Context, title: str | None = None, description: str | None = None,
                    tags: list[str] | str | None = None, short_name: str | None = None,
                    visibility: str | None = None, content: str | None = None) -> dict[str, Any]:
    """Update your own artifact. New content replaces the file and bumps its version.

    Args:
        ident: The artifact uid or short name.
        title: Omitted: unchanged.
        description: Omitted: unchanged; "" clears it.
        tags: List or comma-separated string; "" clears them.
        short_name: Omitted: unchanged; "" releases the slug.
        visibility: "public" or "private"; omitted: unchanged.
        content: New content ('__base64__' prefix for binary), replaces the file as a new version.
    """
    request = ctx.request_context.request
    artifact = _owned(ident, request)
    blob = None
    if content is not None:
        blob = (base64.b64decode(content.removeprefix("__base64__"), validate=True)
                if content.startswith("__base64__") else content.encode())
    artifact = update(request.state.user, artifact, title=title, description=description, tags=tags,
                      short_name=short_name, visibility=visibility, content=blob)
    return {"artifact": artifact.payload(config.base_url(request))}


@_tool()
def delete_artifact(ident: str, ctx: Context) -> dict[str, Any]:
    """Permanently delete your own artifact, including its older versions.

    Args:
        ident: The artifact uid or short name.
    """
    request = ctx.request_context.request
    artifact = _owned(ident, request)
    remove(request.state.user, artifact)
    return {"deleted": artifact.uid}


def _owned(ident: str, request) -> Artifact:
    """Resolve a uid or slug and require ownership."""
    artifact = store.artifact(ident) or store.artifact_by_slug(ident)
    if artifact is None or not artifact.visible_to(request.state.user):
        raise ValueError(f"No artifact matching '{ident}', or it is private.")
    if artifact.owner_id != request.state.user.id:
        raise ValueError("Only the owner can update or delete this artifact.")
    return artifact
