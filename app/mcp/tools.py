"""MCP tools: artifact manipulation (publish / list / get).

Each tool resolves the calling user through the shared identity layer
(bearer token -> IdentityResolver) and expresses visibility rules with the
shared ``artifacts`` vocabulary, so the MCP surface and the browser routes
enforce the same rules from the same code.
"""

from __future__ import annotations

import base64
import logging
from typing import Any

from mcp.server.fastmcp import Context
from starlette.requests import Request as StarletteRequest

from .. import artifacts as art
from ..config import settings
from ..identity import IdentityResolver
from ..store import Store
from ..validation import ValidationError, detect_and_validate
from .auth import McpAuthError

log = logging.getLogger("ai-artifacts.mcp.tools")

BASE_TEXT = ("The artifact is published at {url} (also viewable in the gallery under "
             "'{short_url}').")


def _ctx_request(ctx) -> StarletteRequest | None:
    """Best-effort access to the underlying Starlette request of an MCP call."""
    try:
        request = ctx.request_context.request
        if request is not None:
            return request
    except Exception:  # noqa: BLE001
        pass
    return None


def _base_url(request: StarletteRequest | None) -> str:
    if settings.base_url:
        return settings.base_url.rstrip("/")
    if request is not None:
        return str(request.base_url).rstrip("/")
    return f"http://localhost:{settings.port}"


async def _current_user(ctx, resolver: IdentityResolver):
    """Resolve the calling user from the request stashed by the /mcp route.

    The route validated the bearer token up front and stashed the user on the
    request scope; this reads that back (robust path) and falls back to
    validating the bearer token directly.
    """
    request = _ctx_request(ctx)
    user = getattr(request.state, "mcp_user", None) if request is not None else None
    if user is not None:
        return user
    from ..identity import bearer_token
    from ..auth import AuthError
    token = bearer_token(request)
    if not token:
        raise McpAuthError("Missing bearer token")
    try:
        identity = await resolver.resolve_mcp(request)
        return identity.user
    except AuthError as exc:
        raise McpAuthError(str(exc)) from exc


def make_tools(store: Store, resolver: IdentityResolver) -> dict[str, Any]:
    """Build the three artifact tool callables bound to store + identity resolver."""

    async def publish_artifact(content: str,
                               title: str = "",
                               description: str = "",
                               filename: str = "",
                               mime_type: str = "",
                               short_name: str = "",
                               tags: list[str] | str | None = None,
                               visibility: str = "public",
                               ctx: Context | None = None) -> dict[str, Any]:
        """Publish a deliverable to the team artifacts gallery.

        The artifact is stored under your own identity and appears in the
        shared gallery immediately. HTML and Markdown are the usual types;
        images, JSON and plain text also work.

        Args:
            content: The full artifact content (text; prefix with '__base64__' for binary).
            title: Human-readable title (defaults to filename or "Untitled artifact").
            description: Optional one-line description shown in the gallery.
            filename: Optional filename hint, used for MIME sniffing (e.g. "report.html").
            mime_type: Optional declared MIME type (e.g. "text/html"). Sniffed when omitted.
            short_name: Optional stable URL slug, >=3 chars matching [a-z0-9][a-z0-9_-]{2,62}.
            tags: Optional tags (list or comma-separated string).
            visibility: "public" (default) or "private" (only you can view it).
        """
        user = await _current_user(ctx, resolver)
        base = _base_url(_ctx_request(ctx))
        content_b64 = content.startswith("__base64__")
        if content_b64:
            content = content[len("__base64__"):]
            try:
                blob = base64.b64decode(content, validate=True)
            except Exception as exc:  # noqa: BLE001
                return {"ok": False, "error": f"Invalid base64 content: {exc}"}
        else:
            blob = content.encode("utf-8")
        if len(blob) > settings.max_upload_bytes:
            return {"ok": False,
                    "error": f"Artifact exceeds the {settings.max_upload_mb} MB upload limit."}
        try:
            mime, warning = detect_and_validate(blob, filename or None, mime_type or None)
        except ValidationError as exc:
            return {"ok": False, "error": exc.message}
        try:
            meta = art.create_artifact(store=store, user=user, content=blob,
                                       filename=filename or None, mime=mime, title=title,
                                       short_name=short_name, tags=tags,
                                       description=description, visibility=visibility)
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
        log.info("mcp publish: %s (%s) by %s", meta.title, meta.uid, user.username)
        payload = art.payload(meta, base)
        result: dict[str, Any] = {"ok": True, "artifact": payload}
        if warning:
            result["warnings"] = [warning]
        result["message"] = BASE_TEXT.format(url=payload["url"],
                                             short_url=payload["short_url"] or payload["url"])
        return result

    async def list_artifacts(query: str = "",
                             limit: int = 100,
                             ctx: Context | None = None) -> dict[str, Any]:
        """List artifacts in the gallery.

        Returns your own artifacts plus everyone's public artifacts. Use `query`
        to search titles, tags, uids and short names.

        Args:
            query: Optional search term (title, tag, uid or short-name substring).
            limit: Maximum number of artifacts to return (default 100, max 500).
        """
        user = await _current_user(ctx, resolver)
        base = _base_url(_ctx_request(ctx))
        limit = max(1, min(int(limit), 500))
        arts = store.list_artifacts(viewer_id=user.id, query=query, limit=limit)
        return {"ok": True, "count": len(arts),
                "artifacts": [art.payload(a, base) for a in arts]}

    async def get_artifact(ident: str, ctx: Context | None = None) -> dict[str, Any]:
        """Fetch one artifact's metadata and content.

        For HTML artifacts the result additionally includes a self-contained
        MCP App resource (ui:// URI, text/html;profile=mcp-app) with the full
        document inlined — Open WebUI renders that inline in the chat. The
        resource is capped at the 5 MB MCP Apps limit; oversized HTML is
        returned as text with a note instead.

        Args:
            ident: The artifact uid (e.g. "a1b2c3...") or short name (e.g. "q3-report").
        """
        user = await _current_user(ctx, resolver)
        base = _base_url(_ctx_request(ctx))
        try:
            meta = art.resolve(store, ident)
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
        if not art.can_view(meta, user):
            return {"ok": False, "error": "This artifact is private."}
        path = store.blob_abs_path(meta)
        if not path.exists():
            return {"ok": False, "error": "Blob missing from storage."}
        blob = path.read_bytes()
        payload: dict[str, Any] = {"ok": True, "artifact": art.payload(meta, base)}
        if meta.mime_type == "text/html":
            cap = settings.mcp_app_max_bytes
            if len(blob) <= cap:
                payload["ui_resource"] = {
                    "uri": "ui://artifact",
                    "mime_type": "text/html;profile=mcp-app",
                    "title": meta.title,
                    "html": blob.decode("utf-8", errors="replace"),
                    "size_bytes": len(blob),
                }
            else:
                payload["warnings"] = [
                    f"HTML artifact is {len(blob) // 1024} KB, over the "
                    f"{cap // (1024 * 1024)} MB MCP Apps limit — returning text only."
                ]
                payload["content"] = blob.decode("utf-8", errors="replace")
        elif meta.mime_type.startswith(("text/", "application/json")):
            payload["content"] = blob.decode("utf-8", errors="replace")
        else:
            payload["content_base64"] = base64.b64encode(blob).decode()
        return payload

    return {
        "publish_artifact": publish_artifact,
        "list_artifacts": list_artifacts,
        "get_artifact": get_artifact,
    }