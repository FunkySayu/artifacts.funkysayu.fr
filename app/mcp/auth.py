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


def unauthorized_response(resource_metadata_url: str | None = None) -> Response:
    """401 with a WWW-Authenticate challenge. When we know the RFC 9728
    protected-resource metadata URL, point at it (resource_metadata=...) so
    MCP clients discover the authorization server without guessing."""
    challenge = 'Bearer realm="ai-artifacts"'
    if resource_metadata_url:
        challenge += f', resource_metadata="{resource_metadata_url}"'
    return JSONResponse(
        {"error": "authentication required",
         "error_description": "Send 'Authorization: Bearer <oauth access token>'."},
        status_code=401,
        headers={"WWW-Authenticate": challenge},
    )


async def authenticate(request: Request, resolver: IdentityResolver) -> tuple[object, Response | None]:
    """Validate the bearer token of an MCP request. Returns (user, error_response)."""
    token = bearer_token(request)
    if not token:
        # Point clients at our RFC 9728 metadata document (absolute URL from
        # the configured BASE_URL when set, else from the request itself).
        base = resolver.auth.absolute_base(request)
        prm_url = f"{base}/.well-known/oauth-protected-resource/mcp"
        return None, unauthorized_response(prm_url)
    try:
        identity = await resolver.resolve_mcp(request)
    except AuthError as exc:
        message = str(exc)
        status = 403 if message.startswith(("Forbidden", "Unknown user", "Username")) else 401
        return None, JSONResponse({"error": "access denied", "error_description": message},
                                  status_code=status)
    return identity.user, None