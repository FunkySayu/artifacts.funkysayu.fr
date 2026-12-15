# Open WebUI integration

Open WebUI forwards each user's own OAuth token to `/mcp`, so every tool call acts as that user.
Requires Open WebUI 0.13.1+ and a stable `WEBUI_SECRET_KEY` (rotating it disconnects everyone).

## 1. Authentik

Create a second confidential OAuth2 provider, separate from the gallery's, and its application:

- Slug: `artifacts-mcp`
- Redirect URI: `<WEBUI_URL>/oauth/clients/mcp:artifacts/callback`
- Scopes: `openid profile email offline_access` (the last one lets tokens refresh)

## 2. Open WebUI

Admin Settings → Integrations → Add MCP Connector:

| Field | Value |
|---|---|
| Type | MCP (Streamable HTTP) |
| URL | `https://artifacts.example.com/mcp` |
| Auth | OAuth 2.1 (Static) |
| Connection ID | `artifacts` |
| Client ID / Secret | from step 1 |
| OAuth Server URL | `https://sso.example.com/application/o/artifacts-mcp/` |

Pick Static, not CIMD: Authentik [does not support CIMD](https://github.com/goauthentik/authentik/issues/27431).
Don't add the connector to a model's default tools: the first use redirects to sign-in, which can't happen mid-request.

## 3. Users

Each user signs in to the gallery from a browser once, then connects the tools from a chat.

## Troubleshooting

- **401**: missing or expired token. Reconnect the connector.
- **403 Unknown user**: they never signed in to the gallery.
- **Every token is rejected**: tokens are checked against the gallery provider's userinfo endpoint; point
  `AUTHENTIK_USERINFO_URL` at the MCP provider's instead.
- **HTML doesn't render inline**: it must be under 5 MB.
