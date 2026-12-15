"""FastMCP instance and tool registration for the ai-artifacts MCP server.

Builds the three artifact tools (see tools.py) as FastMCP ``Tool`` objects
with structured output schemas and ``_meta`` UI metadata.

Known SDK constraints (mcp 1.12.4) handled here:
  * ``Tool.from_function`` crashes on ``X | None`` annotations, so the Tool
    objects are built directly with ``context_kwarg`` set explicitly.
  * FastMCP drops ``_meta`` and ``outputSchema`` from ``list_tools`` results,
    so the ListTools handler is overridden to stamp them (and keep the
    low-level tool cache in sync).
"""

from __future__ import annotations

import logging
from typing import Any

import mcp.types as types
from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.tools.base import Tool
from mcp.server.fastmcp.utilities.func_metadata import func_metadata
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import ConfigDict, create_model

from ..identity import IdentityResolver
from ..store import Store
from .tools import make_tools

log = logging.getLogger("ai-artifacts.mcp.server")

_MCP_TOOL_META = {
    # Open WebUI renders HTML artifacts as inline MCP Apps; the resource URI is
    # declared per tool via _meta.ui.resourceUri (design doc section 3).
    "publish_artifact": {"ui": {"visibility": ["model"]}},
    "list_artifacts": {"ui": {"visibility": ["model"]}},
    "get_artifact": {"ui": {"resourceUri": "ui://artifact", "visibility": ["model"]}},
}

_MCP_SERVER_INSTRUCTIONS = (
    "The ai-artifacts gallery MCP server. Every tool call acts as the signed-in user. "
    "Use publish_artifact to save a deliverable (HTML/Markdown/text/images/JSON) to the "
    "team gallery, list_artifacts to see what exists, and get_artifact to retrieve one. "
    "For HTML artifacts get_artifact returns an inline MCP App resource with the full "
    "document (CSS/JS inlined), capped at 5 MB."
)

_PUBLISH_OUT = {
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
_LIST_OUT = {
    "type": "object",
    "properties": {
        "ok": {"type": "boolean"},
        "count": {"type": "integer"},
        "artifacts": {"type": "array", "items": {"type": "object"}},
    },
    "required": ["ok", "count"],
}
_GET_OUT = {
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

_OUTPUT_SCHEMAS = {
    "publish_artifact": _PUBLISH_OUT,
    "list_artifacts": _LIST_OUT,
    "get_artifact": _GET_OUT,
}


def build_mcp_server(store: Store, resolver: IdentityResolver) -> FastMCP:
    """Create the FastMCP instance with the artifact tools registered."""
    mcp = FastMCP(
        name="ai-artifacts",
        instructions=_MCP_SERVER_INSTRUCTIONS,
        stateless_http=True,
        json_response=True,
        # Host/Origin checks are handled by the reverse proxy + our own auth;
        # the bearer-token check on the route is what actually protects it.
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
    )

    tools = make_tools(store, resolver)

    # The MCP SDK 1.12.4 context-detection loop (Tool.from_function) crashes
    # on `X | None` annotations, so build the Tool objects directly with
    # context_kwarg set explicitly.
    for name, fn in tools.items():
        meta = func_metadata(fn, skip_names=["ctx"], structured_output=False)
        tool = Tool(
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
        # Give the tool a permissive output model so Tool.run()'s
        # convert_result() passes our dict through as structured content
        # (without an output_model the dict would be flattened to text only).
        # NB: pydantic >= 2.13 rejects a "model_config" *field* name, so the
        # config is passed via the config= keyword instead.
        tool.fn_metadata.output_model = create_model(
            f"{name}Output", __config__=ConfigDict(extra="allow"), **{"ok": (bool, ...)}
        )
        tool.fn_metadata.output_schema = _OUTPUT_SCHEMAS[name]
        mcp._tool_manager._tools[name] = tool

    # Override list_tools to (a) attach _meta (incl. ui.resourceUri) and
    # (b) stamp output schemas — FastMCP 1.12.4 drops both from list_tools.
    _orig_list_tools = mcp._mcp_server.request_handlers[types.ListToolsRequest]

    async def _list_tools_with_meta(_: Any):
        result = await _orig_list_tools(_)
        for tool in result.root.tools:
            tool.meta = _MCP_TOOL_META.get(tool.name, {"ui": {"visibility": ["model"]}})
            if tool.name in _OUTPUT_SCHEMAS:
                tool.outputSchema = _OUTPUT_SCHEMAS[tool.name]
            # Keep the low-level tool cache consistent (used for input/output
            # validation on tool calls).
            mcp._mcp_server._tool_cache[tool.name] = tool
        return result

    mcp._mcp_server.request_handlers[types.ListToolsRequest] = _list_tools_with_meta
    return mcp