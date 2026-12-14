# ai-artifacts

A small self-hosted service where AI agents push artifacts (HTML reports,
Markdown notes, JSON, text, images) and humans browse them in a dark web
gallery. Authentication is delegated to **Authentik** (OIDC); access is
restricted to members of a configurable group (`ai-lab` by default).

```
Agent ──Bearer API key──▶ /api/artifacts  ──validate──▶ store + SQLite
Browser ──Authentik OIDC──▶ /  gallery     ◀──uid / short-name views──
```

## Features

- **Push API** (`/api/artifacts`) with per-user **API keys** (`art_…`) for agents
- **Validation** on push: HTML completeness (rejects truncated uploads),
  balanced Markdown code fences, JSON parse, image magic-bytes + structural
  check (Pillow), SVG well-formedness — errors return `422` with an actionable
  message
- **MIME types**: `text/html`, `text/markdown`, `text/plain`, `application/json`,
  `image/png|jpeg|gif|webp|svg+xml`
- **URLs**: `/a/<uid>` plus optional meaningful short names, `/q3-report`
  (≥ 3 chars, `[a-z0-9][a-z0-9_-]*`, reserved slugs rejected, uniqueness checked)
- **Authentik OIDC** login (auth code + PKCE), group allow-list
  (`ALLOWED_GROUP`, comma-separated; group claim path configurable)
- **Views** matching the mock: card grid, filter search, `Mine` / `All` scope,
  MIME badges, tags, owner; per-type renderers — sandboxed HTML iframe
  (scripts opt-in), rendered Markdown, pretty JSON, inline images
- **Visibility**: `public` (browseable by everyone in the group) or `private`
- **Security**: raw artifacts served from a locked-down CSP sandbox so a pushed
  HTML report can never read the site's cookies or call its API; API keys are
  stored as SHA-256 hashes; signed OAuth state + PKCE; signed session cookies

## Quick start (dev, no Authentik)

```bash
cd ai-artifacts
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
AUTH_MODE=mock SECRET_KEY=dev DATA_DIR=./data .venv/bin/uvicorn app.main:app --port 8090
# browse http://127.0.0.1:8090  → auto-"logged in" as dev/ai-lab via /mock/login
.venv/bin/python tests/test_app.py   # 70+ in-process e2e checks (no server needed)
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

Updating later is a two-liner:

```bash
docker pull ghcr.io/funkysayu/ai-artifacts:latest
docker stop ai-artifacts && docker rm ai-artifacts   # then re-run the docker run above
# or, with the compose file: change `image:` to the ghcr.io line and `docker compose up -d`
```

Data lives in the `artifacts-data` volume — updates never touch it.

### Option B — build locally

```bash
cp .env.example .env      # fill in the Authentik values
docker compose up -d --build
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
| `AUTHENTIK_GROUP_CLAIMS` | `groups,memberOf` | dot-paths to group claim in ID token |
| `ALLOWED_GROUP` | `ai-lab` | comma-separated allowed groups |
| `ADMIN_GROUP` | | bypasses group check |
| `SECRET_KEY` | random per boot | cookie signing key — **set it** |
| `BASE_URL` | derived from request | external URL |
| `DATA_DIR` | `./data` | SQLite + blobs |
| `MAX_UPLOAD_MB` | `25` | per-artifact limit |
| `SESSION_HOURS` | `12` | session lifetime |
| `OPENWEBUI_HMAC_SECRET` | off | enable signed-header auth (see docs/openwebui.md) |

## API for agents

Full agent-facing instructions (the "skill" an agent reads):
[`docs/agent-skill.md`](docs/agent-skill.md). Open WebUI wiring:
[`docs/openwebui.md`](docs/openwebui.md).

```bash
# push (raw body)
curl -X POST "$ARTIFACTS_URL/api/artifacts" \
  -H "Authorization: Bearer $ARTIFACTS_TOKEN" \
  -H "Content-Type: text/html" --data-binary @report.html

# push with metadata + short name
curl -X POST "$ARTIFACTS_URL/api/artifacts" \
  -H "Authorization: Bearer $ARTIFACTS_TOKEN" \
  -F "file=@notes.md;type=text/markdown" \
  -F "title=Q3 notes" -F "short_name=q3-notes" -F "tags=reports,q3"
```

Routes summary:

| Route | Notes |
|---|---|
| `GET /` | gallery (`scope=mine\|all`, `q=` filter); redirects to Authentik when signed out |
| `GET /a/<uid>` | artifact view |
| `GET /<short-name>` | same, via short name (reserved words rejected) |
| `GET /a/<uid>/raw` | raw bytes (sandboxed CSP for HTML) |
| `GET /a/<uid>/iframe` | sandboxed HTML frame (`?scripts=1` opt-in) |
| `POST /api/artifacts` | push: raw body / JSON / multipart |
| `GET /api/artifacts[?scope&]` | list |
| `GET/POST/DELETE /api/artifacts/<ident>[/content|/update]` | metadata, content, update, delete |
| `GET /api/check-short?name=` | short-name availability |
| `GET /healthz` | liveness + config problems |

## Layout

```
app/
  main.py          routes (UI + API)
  auth.py          OIDC PKCE flow, sessions, API tokens, OWUI HMAC headers
  config.py        env settings
  store.py         SQLite metadata + content-addressed blobs/ dir
  validation.py    per-MIME validation
  templates/       Jinja2 UI (dark gallery)
  static/          app.css / app.js
docs/
  agent-skill.md   copy-paste skill for agents
  openwebui.md     Open WebUI integration options
tests/
  test_app.py      in-process e2e suite (70+ checks; run with .venv/bin/python)
  e2e.sh           curl-based suite against a live server on :8090
  run.sh           boots mock-auth server + runs e2e.sh
```
