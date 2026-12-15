"""/mcp: stateless Streamable HTTP, every call acting as the user behind the bearer token."""

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

from .. import config
from ..auth import bearer_user
from .tools import mcp

router = APIRouter()


class Endpoint:
    """Authenticates, then hands the request over to the MCP session manager."""

    async def __call__(self, scope, receive, send):
        request = Request(scope)
        try:
            request.state.user = await run_in_threadpool(bearer_user, request)
        except HTTPException as exc:
            metadata = f"{config.base_url(request)}/.well-known/oauth-protected-resource/mcp"
            challenge = {"WWW-Authenticate": f'Bearer realm="ai-artifacts", resource_metadata="{metadata}"'}
            response = JSONResponse({"error": "access denied", "error_description": exc.detail}, exc.status_code,
                                    headers=challenge if exc.status_code == 401 else None)
            return await response(scope, receive, send)
        await mcp.session_manager.handle_request(scope, receive, send)


@router.get("/.well-known/oauth-protected-resource")
@router.get("/.well-known/oauth-protected-resource/mcp")
def protected_resource_metadata(request: Request):
    """RFC 9728: how MCP clients find the authorization server."""
    return {"resource": config.MCP_RESOURCE_URL or config.base_url(request),
            "authorization_servers": [config.ISSUER] if config.ISSUER else [],
            "bearer_methods_supported": ["header"],
            "scopes_supported": ["openid", "profile", "email", "offline_access"],
            "client_id_metadata_document_supported": False}
