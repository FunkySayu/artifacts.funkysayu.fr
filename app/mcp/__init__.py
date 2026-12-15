"""MCP package for ai-artifacts: the /mcp endpoint and its tools.

Layout:
  * ``tools.py``  — the artifact manipulation tools (publish/list/get), built
                    on the shared ``app.artifacts`` + ``app.identity`` layers.
  * ``server.py`` — FastMCP instance, tool registration, _meta/outputSchema plumbing.
  * ``auth.py``   — bearer-token admission for the route (401/403 before MCP).
  * ``__init__``  — ``install_mcp``: mounts the endpoint on the FastAPI app and
                    runs the MCP session manager's task group for the app's
                    lifetime (this module).

Transport: stateless Streamable HTTP with JSON responses — no session IDs, no
server-initiated streams. Auth failures are returned as plain HTTP JSON
(401/403) before any MCP machinery runs, so clients see a normal OAuth-style
error instead of a JSON-RPC crash.
"""

from __future__ import annotations

import contextlib
import logging

from fastapi import Request, Response

from ..identity import IdentityResolver
from ..store import Store
from .auth import McpAuthError, authenticate
from .server import build_mcp_server

log = logging.getLogger("ai-artifacts.mcp")

__all__ = ["install_mcp", "McpAuthError", "_mcp_session"]


def install_mcp(app, store: Store, resolver: IdentityResolver) -> None:
    """Mount the MCP route on the FastAPI app.

    Starts the MCP session manager's task group as part of the app's lifespan
    and adds /mcp (GET/POST/DELETE). Bearer auth runs first on every request;
    on success the user is stashed on the request state and the request is
    forwarded to the MCP ASGI app.
    """
    mcp = build_mcp_server(store, resolver)
    starlette_app = mcp.streamable_http_app()

    async def mcp_endpoint(request: Request) -> Response:
        user, error = await authenticate(request, resolver)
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

        await starlette_app(scope, receive_impl, send_impl)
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
    from ..main import app as _app
    async with _app.router.lifespan_context(_app):
        yield