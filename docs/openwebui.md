# Open WebUI integration

Open WebUI is the only way in for agents: the artifacts service serves an MCP
endpoint at `/mcp` and every tool call carries the signed-in user's own OAuth
2.1 token, forwarded by Open WebUI. There are no API keys and no shared
service account — identity, group checks and artifact permissions all run
against the real user (design: `docs/design/artifacts-mcp-auth.md` in the
workspace docs).

Requirements: Open WebUI **0.13.1+** (0.13.0 had an app-remount bug causing
connection storms, fixed in 0.13.1) and a **stable `WEBUI_SECRET_KEY`** — MCP
OAuth tokens and MCP Apps bindings are encrypted with it, so rotating it logs
every connected user out of the artifacts connector.

## 1. One-time admin setup — the MCP connector

In Open WebUI: **Admin Settings → Integrations → Add MCP Connector** (or
Settings → Integrations for a personal connection):

| Field | Value |
|---|---|
| Type | **MCP (Streamable HTTP)** |
| URL | `https://artifacts.funkysayu.fr/mcp` |
| Auth | **OAuth 2.1 (CIMD)** |
| Connection ID | `artifacts` |
| Access | restricted to the `ai-lab` group |

The redirect URI Open WebUI will use is:

```
<WEBUI_URL>/oauth/clients/mcp:artifacts/callback
```

`WEBUI_URL` must be the public HTTPS address Open WebUI is reachable at
(*before* you click Register Client). Do **not** add the connector to any
model's default tools: the first use triggers the sign-in redirect, which
cannot happen mid-request — users must connect from their own chat first.

## 2. Authentik side

New provider (or add scopes to the existing one) for the artifacts OAuth app:

- Scopes: `openid`, `profile`, `email`, `groups`, **`offline_access`**
  (offline_access gives Open WebUI a refresh token; tokens then renew
  automatically and users sign in once).
- Redirect URI: `<WEBUI_URL>/oauth/clients/mcp:artifacts/callback`.
- CIMD (Client-Initiated Metadata Discovery): Open WebUI serves its client
  metadata document from its own origin, and the authorization server must
  accept that reference. If your Authentik version does not support CIMD, use
  **static registration** instead: create an OAuth2 provider with that exact
  redirect URI, put the Client ID/Secret where Open WebUI's connector expects
  them, and keep the same scopes.

The group claim must be present in the tokens (`groups` scope above). The
service checks it against `ALLOWED_GROUP` on every call.

## 3. Per-user sign-in

The first time a user enables the artifacts tools in a chat, Open WebUI
redirects them to Authentik. They approve, and a per-user token is stored
against their Open WebUI account and refreshed automatically afterwards.

The artifacts service **rejects first-seen users** (403 "Unknown user"): a
user must have signed in to the gallery via the browser at least once so the
identity exists. After that, every tool call acts as that user.

## 4. MCP Apps — inline artifact rendering

`get_artifact` on an HTML artifact declares `_meta.ui.resourceUri` pointing at
a self-contained `ui://` resource (`text/html;profile=mcp-app`, capped at the
5 MB Open WebUI limit; tune with `MCP_APP_MAX_KB` on the service). Open WebUI
renders it inline in the chat in a `srcdoc` iframe with an opaque origin: no
cookies, no browser storage, no fetch back to the gallery. The artifact is
read-only by construction — anything it wants to do goes through an MCP tool
call, which the user confirms.

## Tools

| Tool | What it does |
|---|---|
| `publish_artifact` | Store a deliverable (HTML/Markdown/text/JSON/images) under the caller's identity; same validation as the web upload. |
| `list_artifacts` | The caller's own artifacts plus everyone's public ones, optional search `query`. |
| `get_artifact` | Metadata + content by uid or short name; HTML artifacts come back as an inline MCP App resource. |

Errors come back as JSON results (`{"ok": false, "error": "..."}`) — the agent
should surface the message to the user rather than retrying blindly.

## Troubleshooting

- **401 from /mcp**: the forwarded token is missing or invalid — reconnect the
  connector; verify `WEBUI_SECRET_KEY` hasn't changed.
- **403 "Unknown user"**: the user has never signed in to the gallery in a
  browser; they need to do that once.
- **403 "Forbidden"**: the user is not in the allowed group (`ALLOWED_GROUP`,
  default `ai-lab`).
- **App doesn't render**: check Open WebUI ≥ 0.13.1, stable `WEBUI_SECRET_KEY`,
  and that the artifact HTML is ≤ 5 MB.