"""Bearer-token admission for the /mcp route.

Validates the forwarded OAuth access token through the shared identity layer
and turns failures into OAuth-style HTTP errors (401/403 with
WWW-Authenticate) before any MCP machinery runs.
"""

from __future__ import annotations

from fastapi import Request, Response
from fastapi.responses import JSONResponse

from ..auth import AuthError
from ..identity import IdentityResolver, bearer_token


class McpAuthError(AuthError):
    """Raised when the bearer token is missing/invalid/forbidden."""


def unauthorized_response() -> Response:
    return JSONResponse(
        {"error": "authentication required",
         "error_description": "Send 'Authorization: Bearer <oauth access token>'."},
        status_code=401,
        headers={"WWW-Authenticate": 'Bearer realm="ai-artifacts"'},
    )


async def authenticate(request: Request, resolver: IdentityResolver) -> tuple[object, Response | None]:
    """Validate the bearer token of an MCP request. Returns (user, error_response)."""
    token = bearer_token(request)
    if not token:
        return None, unauthorized_response()
    try:
        identity = await resolver.resolve_mcp(request)
    except AuthError as exc:
        message = str(exc)
        status = 403 if message.startswith(("Forbidden", "Unknown user", "Username")) else 401
        return None, JSONResponse({"error": "access denied", "error_description": message},
                                  status_code=status)
    return identity.user, None