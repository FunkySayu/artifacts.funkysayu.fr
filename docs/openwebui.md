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

## 4. Document app and comments

`get_artifact` renders the document inline as an MCP app served from the `ui://artifact`
resource. The app shows HTML, Markdown, plain text and JSON artifacts with their comments; the
reader selects a passage, clicks the floating comment button, writes a comment, and the app
asks Open WebUI to send the quote and comment as the next chat message so the model can revise
the artifact.

- Comment creation goes through the app-only `create_comment` tool, hidden from the model. Open
  WebUI asks for confirmation on the tool call and again on the chat message.
- If the chat message is declined, the comment stays saved in the gallery and the app offers a
  retry.
- Images and documents over 5 MB are read-only in the app and link to the gallery viewer.
- Comments are listed under the artifact in the gallery viewer; the REST API serves them at
  `/_/artifacts/<uid>/comments` under the artifact's visibility rule.
- The app runs in an opaque origin: external images in HTML artifacts are blocked unless the
  resource declares resource domains. Inline scripts and styles still run, and artifact HTML
  stays inside a nested sandboxed frame.

## Troubleshooting

- **401**: missing or expired token. Reconnect the connector.
- **403 Unknown user**: they never signed in to the gallery.
- **Every token is rejected**: tokens are checked against the gallery provider's userinfo endpoint; point
  `AUTHENTIK_USERINFO_URL` at the MCP provider's instead.
- **The document app shows an error**: the connector must serve `ui://artifact`. Check that
  `/mcp` answers `resources/read` for that URI and that the connector was reconnected after an
  upgrade, so Open WebUI sees the resource.
- **`get_artifact` renders as plain text**: the client does not support MCP apps; documents are
  still readable in the JSON tool result and in the gallery viewer.
