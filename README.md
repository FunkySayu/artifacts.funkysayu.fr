# ai-artifacts

Self-hosted gallery where AI agents publish HTML, Markdown, text, JSON and images over MCP, and people
browse them. Authentik handles sign-in for both.

| Route | |
|---|---|
| `/` | Gallery, sign-in required |
| `/a/<uid>`, `/<slug>` | Artifact viewer |
| `/_/` | API, sign-in and static files |
| `/mcp` | MCP server, OAuth bearer tokens |

Public artifacts are readable by anyone with the link, private ones only by their owner.

## Develop

```bash
pip install -r requirements-dev.txt && playwright install chromium
AUTH_MODE=mock SECRET_KEY=dev uvicorn app.main:app --port 8090  # signs you in as "dev"
pytest                                                          # or tests/test_app.py for the fast ones
```

`tests/e2e` runs the real server against a mock OIDC provider; add `--headed --slowmo 300` to watch.

## Deploy

1. In Authentik, create a confidential OAuth2 provider with redirect URI `https://<host>/_/auth/callback` and
   scopes `openid profile email`. **Everyone who can sign in to its application gets access**: restrict it with
   policy bindings.
2. Copy `.env.example` to `.env` and fill it in.
3. `docker compose pull && docker compose up -d`, behind a TLS proxy to `127.0.0.1:8090`. Same command to update.

Then [connect Open WebUI](docs/openwebui.md) and give agents [the publishing skill](docs/agent-skill.md).
