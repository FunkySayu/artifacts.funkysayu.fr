"""MCP server for agents, mounted at /mcp on the FastAPI app (Streamable HTTP).

This is the only push surface: every tool call carries the real user's OAuth
access token (forwarded by Open WebUI on each request), which is validated
against Authentik and mapped to the same identity the browser sessions use.
First-seen users are rejected, never auto-created.

Tools:
  * publish_artifact — same validation + storage path as the old push API.
  * list_artifacts   — the caller's own artifacts + public ones (+ optional query).
  * get_artifact     — metadata + content; for HTML artifacts also returns a
                        self-contained ``ui://`` MCP App resource (inline HTML,
                        capped at the Open WebUI 5 MB limit) via
                        ``_meta.ui.resourceUri`` (MCP Apps).

Transport: stateless Streamable HTTP with JSON responses — no session IDs, no
server-initiated streams. The MCP session manager's task group runs for the
lifetime of the ASGI app (see ``install_mcp``); every HTTP request gets a
fresh transport. Auth failures are returned as plain HTTP JSON (401/403)
before any MCP machinery runs, so clients see a normal OAuth-style error
instead of a JSON-RPC crash.
"""

from __future__ import annotations

import base64
import contextlib
import json
import logging
import re
from typing import Any

import mcp.types as types
from fastapi import Request, Response
from fastapi.responses import JSONResponse
from mcp.server.fastmcp import Context, FastMCP
from mcp.server.fastmcp.tools.base import Tool
from mcp.server.fastmcp.utilities.func_metadata import func_metadata
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import create_model
from starlette.requests import Request as StarletteRequest
from starlette.types import Receive, Scope, Send

from .auth import Auth, AuthError
from .config import RESERVED_SLUGS, settings
from .store import Store, User, valid_short_name
from .validation import ValidationError, detect_and_validate

log = logging.getLogger("ai-artifacts.mcp")

BASE_TEXT = ("The artifact is published at {url} (also viewable in the gallery under "
             "'{short_url}').")

_MCP_TOOL_META = {
    # Open WebUI renders HTML artifacts as inline MCP Apps; the resource URI is
    # declared per tool via _meta.ui.resourceUri (design doc section 3).
    "publish_artifact": {"ui": {"visibility": "model"}},
    "list_artifacts": {"ui": {"visibility": "model"}},
    "get_artifact": {"ui": {"resourceUri": "ui://artifact", "visibility": "model"}},
}

_MCP_SERVER_INSTRUCTIONS = (
    "The ai-artifacts gallery MCP server. Every tool call acts as the signed-in user. "
    "Use publish_artifact to save a deliverable (HTML/Markdown/text/images/JSON) to the "
    "team gallery, list_artifacts to see what exists, and get_artifact to retrieve one. "
    "For HTML artifacts get_artifact returns an inline MCP App resource with the full "
    "document (CSS/JS inlined), capped at 5 MB."
)


class McpAuthError(AuthError):
    """Raised when the bearer token is missing/invalid/forbidden."""


def _parse_tags(raw: Any) -> list[str]:
    if raw is None:
        return []
    if isinstance(raw, str):
        parts = re.split(r"[,\s]+", raw)
    elif isinstance(raw, (list, tuple)):
        parts = [str(p) for p in raw]
    else:
        parts = []
    tags: list[str] = []
    for p in parts:
        p = re.sub(r"^#+", "", p.strip()).lower()
        if p and re.fullmatch(r"[a-z0-9._-]{1,40}", p) and p not in tags:
            tags.append(p)
    return tags[:20]


def _artifact_payload(meta, base: str) -> dict:
    short_url = f"{base}/{meta.short_name}" if meta.short_name else None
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
        "url": f"{base}/a/{meta.uid}",
        "short_url": short_url,
    }


def _resolve_or_raise(store: Store, ident: str):
    ident = (ident or "").strip()
    if not ident:
        raise ValueError("Missing artifact identifier (uid or short name).")
    if re.fullmatch(r"[a-f0-9]{4,64}", ident):
        meta = store.get_artifact_by_uid(ident)
        if meta is not None:
            return meta
    meta = store.get_artifact_by_short_name(ident.lower())
    if meta is None:
        raise ValueError(f"No artifact matching '{ident}' (uid or short name).")
    return meta


def _can_view(meta, user: User) -> bool:
    return meta.visibility == "public" or meta.owner_id == user.id


def _create_artifact(*, store: Store, user: User, content: bytes, filename: str | None,
                     mime: str, title: str, short_name: str, tags: Any,
                     description: str, visibility: str):
    sn = (short_name or "").strip().lower()
    if sn:
        if not valid_short_name(sn):
            raise ValueError("short_name must be at least 3 characters: lowercase letters, "
                             "digits, '-' or '_', starting with a letter or digit.")
        if sn in RESERVED_SLUGS:
            raise ValueError(f"short_name '{sn}' is reserved.")
        if store.short_name_exists(sn):
            raise ValueError(f"short_name '{sn}' is already taken.")
    vis = visibility if visibility in ("public", "private") else "public"
    return store.create_artifact(
        title=(title or filename or "Untitled artifact")[:200],
        description=(description or "")[:2000],
        mime_type=mime, owner_id=user.id, tags=_parse_tags(tags),
        visibility=vis, content=content, short_name=sn or None,
    )


def _base_url(request: StarletteRequest | None) -> str:
    if settings.base_url:
        return settings.base_url.rstrip("/")
    if request is not None:
        return str(request.base_url).rstrip("/")
    return f"http://localhost:{settings.port}"


def _ctx_request(ctx) -> StarletteRequest | None:
    """Best-effort access to the underlying Starlette request of an MCP call."""
    try:
        request = ctx.request_context.request
        if request is not None:
            return request
    except Exception:  # noqa: BLE001
        pass
    return None


async def _current_user(ctx, auth: Auth) -> tuple[User, list[str]]:
    """Resolve the calling user from the forwarded bearer token.

    The /mcp route validates the token up front and stashes the user on the
    request scope; this reads that back (robust path) and falls back to
    validating the bearer token directly.
    """
    request = _ctx_request(ctx)
    user = getattr(request.state, "mcp_user", None) if request is not None else None
    if user is not None:
        return user, user.groups
    token = _bearer_token(request)
    if not token:
        raise McpAuthError("Missing bearer token")
    try:
        return await auth.user_for_bearer_token(token)
    except AuthError as exc:
        raise McpAuthError(str(exc)) from exc


def _bearer_token(request: StarletteRequest | None) -> str:
    if request is None:
        return ""
    header = request.headers.get("authorization", "")
    if header.lower().startswith("bearer "):
        return header[7:].strip()
    return ""


def build_mcp_asgi_app(store: Store, auth: Auth) -> Any:
    """Build the ASGI app serving the MCP endpoint.

    The returned callable must be invoked inside the MCP session manager's
    run() context — ``install_mcp`` takes care of that. The endpoint lives at
    the mount root ("/"), so mounting at /mcp exposes /mcp.
    """

    # ---------------------------------------------------------------- tools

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
        user, _groups = await _current_user(ctx, auth)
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
            meta = _create_artifact(store=store, user=user, content=blob, filename=filename or None,
                                    mime=mime, title=title, short_name=short_name, tags=tags,
                                    description=description, visibility=visibility)
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
        log.info("mcp publish: %s (%s) by %s", meta.title, meta.uid, user.username)
        payload = _artifact_payload(meta, base)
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
        user, _groups = await _current_user(ctx, auth)
        base = _base_url(_ctx_request(ctx))
        limit = max(1, min(int(limit), 500))
        arts = store.list_artifacts(viewer_id=user.id, query=query, limit=limit)
        return {"ok": True, "count": len(arts),
                "artifacts": [_artifact_payload(a, base) for a in arts]}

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
        user, _groups = await _current_user(ctx, auth)
        base = _base_url(_ctx_request(ctx))
        try:
            meta = _resolve_or_raise(store, ident)
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
        if not _can_view(meta, user):
            return {"ok": False, "error": "This artifact is private."}
        path = store.blob_abs_path(meta)
        if not path.exists():
            return {"ok": False, "error": "Blob missing from storage."}
        blob = path.read_bytes()
        payload: dict[str, Any] = {"ok": True, "artifact": _artifact_payload(meta, base)}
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

    # ---------------------------------------------------------------- FastMCP wiring

    mcp = FastMCP(
        name="ai-artifacts",
        instructions=_MCP_SERVER_INSTRUCTIONS,
        stateless_http=True,
        json_response=True,
        # Host/Origin checks are handled by the reverse proxy + our own auth;
        # the bearer-token check on the route is what actually protects it.
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
    )

    _publish_out = {
        "type": "object",
        "properties": {
            "ok": {"type": "boolean"},
            "message": {"type": "string"},
            "warnings": {"type": "array", "items": {"type": "string"}},
            "error": {"type": "string"},
            "artifact": {"type": "object"},
        },
        "required": ["ok"],
    }
    _list_out = {
        "type": "object",
        "properties": {
            "ok": {"type": "boolean"},
            "count": {"type": "integer"},
            "artifacts": {"type": "array", "items": {"type": "object"}},
        },
        "required": ["ok", "count"],
    }
    _get_out = {
        "type": "object",
        "properties": {
            "ok": {"type": "boolean"},
            "error": {"type": "string"},
            "warnings": {"type": "array", "items": {"type": "string"}},
            "content": {"type": "string"},
            "content_base64": {"type": "string"},
            "artifact": {"type": "object"},
            "ui_resource": {"type": "object"},
        },
        "required": ["ok"],
    }

    # The MCP SDK 1.12.4 context-detection loop (Tool.from_function) crashes
    # on `X | None` annotations, so build the Tool objects directly with
    # context_kwarg set explicitly.
    def _make_tool(fn, name: str) -> Tool:
        meta = func_metadata(fn, skip_names=["ctx"], structured_output=False)
        return Tool(
            fn=fn,
            name=name,
            title=None,
            description=fn.__doc__ or "",
            parameters=meta.arg_model.model_json_schema(by_alias=True),
            fn_metadata=meta,
            is_async=True,
            context_kwarg="ctx",
            annotations=None,
        )

    # Lenient output schemas (only "ok" required): the low-level handler
    # validates structuredContent against them on every call.
    _schemas = {"publish_artifact": _publish_out, "list_artifacts": _list_out, "get_artifact": _get_out}

    for _fn, _name in ((publish_artifact, "publish_artifact"),
                       (list_artifacts, "list_artifacts"),
                       (get_artifact, "get_artifact")):
        _tool = _make_tool(_fn, _name)
        # Give the tool a permissive output model so Tool.run()'s
        # convert_result() passes our dict through as structured content
        # (without an output_model the dict would be flattened to text only).
        _tool.fn_metadata.output_model = create_model(
            f"{_name}Output", **{"ok": (bool, ...), "model_config": {"extra": "allow"}}
        )
        _tool.fn_metadata.output_schema = _schemas[_name]
        mcp._tool_manager._tools[_name] = _tool

    # Override list_tools to (a) attach _meta (incl. ui.resourceUri) and
    # (b) stamp output schemas — FastMCP 1.12.4 drops both from list_tools.
    _orig_list_tools = mcp._mcp_server.request_handlers[types.ListToolsRequest]

    async def _list_tools_with_meta(_: Any):
        result = await _orig_list_tools(_)
        for tool in result.root.tools:
            tool.meta = _MCP_TOOL_META.get(tool.name, {"ui": {"visibility": "model"}})
            if tool.name in _schemas:
                tool.outputSchema = _schemas[tool.name]
            # Keep the low-level tool cache consistent (used for input/output
            # validation on tool calls).
            mcp._mcp_server._tool_cache[tool.name] = tool
        return result

    mcp._mcp_server.request_handlers[types.ListToolsRequest] = _list_tools_with_meta

    # ---------------------------------------------------------------- ASGI app
    # One Starlette app exposing the streamable-HTTP endpoint at "/" so it can
    # be mounted under /mcp by the main FastAPI app.
    starlette_app = mcp.streamable_http_app()

    async def _asgi(scope: Scope, receive: Receive, send: Send) -> None:
        await starlette_app(scope, receive, send)

    return _asgi, mcp


def _bearer_header(request: Request) -> str:
    header = request.headers.get("authorization", "")
    if header.lower().startswith("bearer "):
        return header[7:].strip()
    return ""


async def _auth_mcp_request(request: Request, auth: Auth) -> tuple[User | None, Response | None]:
    """Validate the bearer token of an MCP request. Returns (user, error_response)."""
    token = _bearer_header(request)
    if not token:
        return None, JSONResponse(
            {"error": "authentication required",
             "error_description": "Send 'Authorization: Bearer <oauth access token>'."},
            status_code=401,
            headers={"WWW-Authenticate": 'Bearer realm="ai-artifacts"'},
        )
    try:
        user, _groups = await auth.user_for_bearer_token(token)
    except AuthError as exc:
        message = str(exc)
        status = 403 if message.startswith(("Forbidden", "Unknown user", "Username")) else 401
        return None, JSONResponse({"error": "access denied", "error_description": message},
                                  status_code=status)
    return user, None


def install_mcp(app, store: Store, auth: Auth) -> None:
    """Mount the MCP route on the FastAPI app.

    Starts the MCP session manager's task group as part of the app's lifespan
    and adds /mcp (GET/POST/DELETE). Auth runs first on every request; on
    success the user is stashed on the request state and the request is
    forwarded to the MCP ASGI app.
    """
    asgi_app, mcp = build_mcp_asgi_app(store, auth)

    async def mcp_endpoint(request: Request) -> Response:
        user, error = await _auth_mcp_request(request, auth)
        if error is not None:
            return error
        request.state.mcp_user = user
        scope = request.scope
        scope["state"] = scope.get("state", {})
        scope["state"]["mcp_user"] = user

        status_code = 500
        headers: list[tuple[bytes, bytes]] = []
        body = bytearray()

        async def receive_impl():
            return await request.receive()

        async def send_impl(message):
            nonlocal status_code, headers
            if message["type"] == "http.response.start":
                status_code = message["status"]
                headers = list(message.get("headers", []))
            elif message["type"] == "http.response.body":
                body.extend(message.get("body", b""))

        await asgi_app(scope, receive_impl, send_impl)
        resp = Response(content=bytes(body), status_code=status_code)
        for k, v in headers:
            resp.headers[k.decode()] = v.decode()
        return resp

    # Run the session manager's task group for the lifetime of the app.
    # StreamableHTTPSessionManager.run() may only be entered once per instance,
    # so this must live in the lifespan, not per-request. The existing lifespan
    # may be an async generator function (decorated with @asynccontextmanager)
    # or an async context manager — enter it generically.
    session_manager = mcp.session_manager
    _existing_lifespan = app.router.lifespan_context

    @contextlib.asynccontextmanager
    async def _combined_lifespan(app):
        async with session_manager.run():
            log.info("MCP session manager started (stateless streamable HTTP)")
            manager = _existing_lifespan(app)
            # Normalize both shapes to an aenter/awithexit pair.
            if hasattr(manager, "__aenter__"):
                async with manager:
                    yield
            else:
                stack = contextlib.AsyncExitStack()
                await stack.enter_async_context(manager)
                try:
                    yield
                finally:
                    await stack.aclose()

    # Stash for _mcp_session() below (tests drive this in-process).
    app.state.mcp_session_manager = session_manager

    app.router.lifespan_context = _combined_lifespan
    app.add_route("/mcp", mcp_endpoint, methods=["GET", "POST", "DELETE"])
    log.info("MCP endpoint mounted at /mcp (streamable HTTP, stateless, bearer auth)")


@contextlib.asynccontextmanager
async def _mcp_session():
    """Test/dev helper: run the app's lifespan (which starts the MCP session
    manager) for as long as the context is open.

    Normal deployments never call this — uvicorn runs the lifespan. Use it when
    driving the ASGI app directly from an in-process test harness.
    """
    from .main import app as _app
    async with _app.router.lifespan_context(_app):
        yield