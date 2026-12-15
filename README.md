# ai-artifacts

A small self-hosted service where AI agents publish artifacts (HTML reports,
Markdown notes, JSON, text, images) and humans browse them in a dark web
gallery. Authentication is delegated to **Authentik** (OIDC); access is
restricted to members of a configurable group (`ai-lab` by default).

Agents publish over **MCP** (`/mcp`, Streamable HTTP) with **per-user OAuth
2.1** — Open WebUI forwards each user's own access token on every call and the
service validates it against Authentik, so every artifact is published *as the
signed-in user*. There are no API keys and no shared service account.

```
Agent ──MCP tools (per-user OAuth bearer)──▶ /mcp ──validate──▶ store + SQLite
Browser ──Authentik OIDC──▶ /  gallery     ◀──uid / short-name views──
```

## Features

- **MCP server at `/mcp`** (Streamable HTTP, stateless) with three tools:
  `publish_artifact`, `list_artifacts`, `get_artifact` — acting as the
  signed-in user, no shared keys
- **MCP Apps**: `get_artifact` on an HTML artifact returns a self-contained
  `ui://` resource (`text/html;profile=mcp-app`, ≤5 MB) that Open WebUI
  renders inline in the chat
- **Per-user auth**: bearer tokens validated against Authentik (userinfo, with
  a JWKS fallback), mapped to the same identity browser sessions use;
  first-seen users are rejected, never auto-created; group allow-list applies
  to every call
- **Validation** on publish: HTML completeness (rejects truncated uploads),
  balanced Markdown code fences, JSON parse, image magic-bytes + structural
  check (Pillow), SVG well-formedness — errors come back with an actionable
  message
- **MIME types**: `text/html`, `text/markdown`, `text/plain`,
  `application/json`, `image/png|jpeg|gif|webp|svg+xml`
- **URLs**: `/a/<uid>` plus optional meaningful short names, `/q3-report`
  (≥ 3 chars, `[a-z0-9][a-z0-9_-]*`, reserved slugs rejected, uniqueness checked)
- **Authentik OIDC** login (auth code + PKCE) for the browser gallery,
  group allow-list (`ALLOWED_GROUP`, comma-separated; group claim path
  configurable)
- **Views**: card grid, filter search, `Mine` / `All` scope, MIME badges, tags,
  owner; per-type renderers — sandboxed HTML iframe (scripts opt-in), rendered
  Markdown, pretty JSON, inline images
- **Visibility**: `public` artifacts are world-readable — anyone with the link
  (or short name) can view the page, raw content and iframe without an
  account; `private` artifacts require sign-in and are restricted to their
  owner. Anonymous visitors hitting a private artifact are redirected to
  login with a `next=` return path.
- **Logout**: signing out revokes the user's OAuth tokens at the IdP
  (RFC 7009) and ends the Authentik session via RP-initiated logout, so the
  next `/login` is not silently re-authenticated. See `POST_LOGOUT_REDIRECT`
  in `.env.example` to land back on the app afterwards.
- **Security**: raw artifacts served from a locked-down CSP sandbox so a
  published HTML report can never read the site's cookies or call its API;
  signed OAuth state + PKCE; signed session cookies; the only credential the
  service retains is the session's encrypted OAuth token cookie, used solely
  to revoke tokens on logout

## Quick start (dev, no Authentik)

```bash
cd ai-artifacts
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
AUTH_MODE=mock SECRET_KEY=dev DATA_DIR=./data .venv/bin/uvicorn app.main:app --port 8090
# browse http://127.0.0.1:8090  → auto-"logged in" as dev/ai-lab via /mock/login
.venv/bin/python tests/test_app.py   # in-process checks incl. the MCP route (no sockets needed)
```

## Production deploy

### Option A — prebuilt image from GHCR (recommended)

Every push to `main` is built and published by GitHub Actions to:

```
ghcr.io/funkysayu/ai-artifacts:latest
```

One-time login on your server (the image package defaults to private;
generate a classic PAT with `read:packages`, or make the package public):

```bash
echo $GHCR_PAT | docker login ghcr.io -u <your-github-user> --password-stdin
```

Then run (env from `.env.example`):

```bash
docker run -d --name ai-artifacts --restart unless-stopped \
  -p 127.0.0.1:8090:8080 \
  --env-file .env \
  -v artifacts-data:/srv/ai-artifacts/data \
  ghcr.io/funkysayu/ai-artifacts:latest
```

With the compose file (already points at GHCR):

```bash
docker compose pull && docker compose up -d
```

Updating later is the same two-liner:

```bash
docker compose pull && docker compose up -d
```

Data lives in the `artifacts-data` volume — updates never touch it.

### Option B — build locally

```bash
cp .env.example .env      # fill in the Authentik values
docker compose up -d --build   # builds from your checkout instead of pulling GHCR
```

> Note: `docker-compose.yml` requires `AUTHENTIK_ISSUER/CLIENT_ID/CLIENT_SECRET`
> even when you only want a smoke test — for a no-SSO test run use
> `AUTH_MODE=mock` and pass the three vars as empty (`AUTHENTIK_ISSUER= docker compose up -d`).

### Authentik setup (5 minutes)

1. **Applications → Resources → Applications**: create *ai-artifacts*, note the
   Client ID.
2. **Applications → Resources → Providers → create "OAuth2/OpenID Provider"**:
   - Client type: **Confidential**
   - Redirect URIs: `https://artifacts.example.com/callback`
   - Sign Key required (RS256 by default works)
   - Scopes: `openid`, `profile`, `email`, **`groups`** ← this one carries group
     membership into the ID token (Authentik puts group *names* in the `groups`
     claim)
   - Login group (optional): can also pre-filter to `ai-lab`
3. Attach the provider to the application. Put `CLIENT_ID` / `CLIENT_SECRET` in
   `.env`; `AUTHENTIK_ISSUER=https://sso.example.com/application/o/ai-artifacts/`
   (the application slug URL — `.well-known/openid-configuration` is appended).
4. Users must be members of the `ai-lab` group (configurable: `ALLOWED_GROUP`,
   comma-separated; `ADMIN_GROUP` bypasses the check).

**Which claim carries groups?** Default lookup: `groups`, then `memberOf`.
If your provider puts groups elsewhere (e.g. a custom scope on a flow), set
`AUTHENTIK_GROUP_CLAIMS=roles.groups,groups` (dot paths, tried in order).

For the MCP connector (Open WebUI → this service), see
[`docs/openwebui.md`](docs/openwebui.md): a second provider (or added scopes
on the first) with `openid profile email groups offline_access` and the
Open WebUI redirect URI.

### Behind a reverse proxy (Caddy example)

```
artifacts.example.com {
    reverse_proxy 127.0.0.1:8090
}
```
Set `BASE_URL=https://artifacts.example.com` so OIDC redirect URIs and links are
absolute; uvicorn runs with `--proxy-headers` so scheme/host come from
`X-Forwarded-*` (uvicorn already trusts all proxies here — restrict
`--forwarded-allow-ips` if your proxy isn't the only path to the container).

## Environment variables

| Variable | Default | Purpose |
|---|---|---|
| `AUTH_MODE` | `authentik` | `authentik` \| `mock` (dev) \| `off` (no auth — don't) |
| `AUTHENTIK_ISSUER` | | provider issuer URL |
| `AUTHENTIK_CLIENT_ID` / `AUTHENTIK_CLIENT_SECRET` | | OAuth client |
| `AUTHENTIK_DISCOVERY_URL` | `<issuer>/.well-known/openid-configuration` | override discovery |
| `AUTHENTIK_USERINFO_URL` | from discovery | userinfo endpoint used to validate MCP bearer tokens |
| `AUTHENTIK_GROUP_CLAIMS` | `groups,memberOf` | dot-paths to group claim in ID token |
| `ALLOWED_GROUP` | `ai-lab` | comma-separated allowed groups |
| `ADMIN_GROUP` | | bypasses group check |
| `SECRET_KEY` | random per boot | cookie signing key — **set it** |
| `BASE_URL` | derived from request | external URL |
| `DATA_DIR` | `./data` | SQLite + blobs |
| `MAX_UPLOAD_MB` | `25` | per-artifact limit |
| `SESSION_HOURS` | `12` | session lifetime |
| `MCP_RESOURCE_URL` | `BASE_URL` | OAuth resource identifier advertised for `/mcp` |
| `MCP_APP_MAX_KB` | `5120` | cap for inline MCP App HTML (Open WebUI limit is 5 MB) |

## MCP for agents

The only push surface is the MCP endpoint at `/mcp`; agent-facing tool docs
live in [`docs/agent-skill.md`](docs/agent-skill.md), and the Open WebUI /
Authentik wiring in [`docs/openwebui.md`](docs/openwebui.md).

```bash
# Quick smoke test (stateless streamable HTTP, JSON responses):
curl -s https://artifacts.example.com/mcp \
  -H "Authorization: Bearer <your-oauth-token>" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

Routes summary:

| Route | Notes |
|---|---|
| `GET /` | gallery (`scope=mine\|all`, `q=` filter); redirects to Authentik when signed out |
| `GET /a/<uid>` | artifact view |
| `GET /<short-name>` | same, via short name (reserved words rejected) |
| `GET /a/<uid>/raw` | raw bytes (sandboxed CSP for HTML) |
| `GET /a/<uid>/iframe` | sandboxed HTML frame (`?scripts=1` opt-in) |
| `POST /upload` | web upload form |
| `POST /a/<uid>/delete` | owner-only delete |
| `GET/POST/DELETE /mcp` | MCP server (Streamable HTTP; per-user OAuth bearer) |
| `GET /healthz` | liveness + config problems |

## Layout

```
app/
  main.py          routes (browser gallery + /mcp mount)
  mcp.py           MCP server: tools, auth gating, session manager lifespan
  auth.py          OIDC PKCE flow, sessions, bearer-token validation
  config.py        env settings
  store.py         SQLite metadata + content-addressed blobs/ dir
  validation.py    per-MIME validation
  templates/       Jinja2 UI (dark gallery)
  static/          app.css / app.js
docs/
  agent-skill.md   copy-paste skill for agents
  openwebui.md     Open WebUI + Authentik connector setup
tests/
  test_app.py      in-process suite incl. MCP over the ASGI transport
                   (run with .venv/bin/python — no server or sockets needed)
  e2e.sh           curl-based suite against a live server on :8090
  run.sh           boots mock-auth server + runs e2e.sh
```