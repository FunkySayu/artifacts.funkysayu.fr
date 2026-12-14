# Open WebUI integration

Two complementary ways for Open WebUI agents to push artifacts **as the current user**:

## Option A (recommended): API key per user

Simplest and most robust: each user creates a key at `https://<artifacts>/tokens`
after Authentik login, and puts it in Open WebUI so tools/pipes can use it.

- Per Open WebUI user: **Settings → Controls** — or globally in
  **Admin Settings → External Connections** — store the token and reference it in
  a custom tool/prompt, or export `ARTIFACTS_TOKEN` into the sandbox used for
  code execution (docker compose of Open WebUI):

```yaml
# open-webui's docker-compose
services:
  open-webui:
    environment:
      - ARTIFACTS_URL=https://artifacts.example.com
      - ARTIFACTS_TOKEN=art_xx…               # or per-user via a vault
```

Give agents the push instructions by adding `docs/agent-skill.md` to their
context: as a **Workspace Knowledge** item, in the system prompt, or as an
Open WebUI **Skill** (Settings → Skills / Workspace → Skills).

## Option B: signed user header (no per-user keys)

The artifacts service can trust a signed header so Open WebUI can say
*"this request comes from user X"* without a key. Enable with
`OPENWEBUI_HMAC_SECRET` on the artifacts service (pick any long random string,
same value in both places).

Accepted headers on any `/api/*` call:

```
X-Owui-User: alice
X-Owui-Timestamp: 1765700000
X-Owui-Signature: <hex(hmac_sha256(secret, "alice\n1765700000"))>
```

- Timestamp must be within `OPENWEBUI_MAX_SKEW_SECONDS` (default 120 s).
- First-seen users are auto-created with groups from `OPENWEBUI_GROUPS`
  (default `ai-lab`). If a real Authentik user with the same username exists,
  that identity is used instead (so they see their own artifacts in the web UI).
- Only enable this on a network where Open WebUI can reach the service — and
  set the secret, otherwise the feature is off entirely.

### Ready-made Open WebUI Function

Create **Admin Settings → Functions → Add Function → Pipeline/Function** with the
gist below (or run it as a tool). It signs requests with the current chat user:

```python
"""
title: Artifact Publisher
description: Publish generated files to ai-artifacts as the current user
requirements: httpx
"""
import base64, hashlib, hmac, time, httpx
from pydantic import BaseModel
from Apps import __model__  # not needed; placeholder to satisfy linters in some setups


class FrontendFunc(BaseModel):
    pass  # not a frontend function


USER = None  # replaced per-call below


async def publish_artifact(user: dict, content: bytes, mime: str,
                           title: str, short_name: str = "", tags: str = ""):
    url = "https://artifacts.example.com/api/artifacts"
    secret = "SHARED_SECRET_SAME_AS_OPENWEBUI_HMAC_SECRET"
    username = (user.get("username") or user.get("name") or "agent").lower()
    ts = str(int(time.time()))
    sig = hmac.new(secret.encode(), f"{username}\n{ts}".encode(), hashlib.sha256).hexdigest()
    headers = {
        "X-Owui-User": username,
        "X-Owui-Timestamp": ts,
        "X-Owui-Signature": sig,
    }
    data = {"title": title, "tags": tags, "short_name": short_name}
    files = {"file": ("artifact", content, mime)}
    r = await httpx.AsyncClient(timeout=30).post(url, headers=headers, data=data, files=files)
    r.raise_for_status()
    art = r.json()["artifact"]
    return art["short_url"] or art["url"]
```

Call it from a Pipe/Model function with `__user__` (Open WebUI passes
`{"id", "name", "email", "role", ...}`; add `user_name` if your version exposes
it — otherwise derive from `__user__["name"]`).

### Reverse-proxy variant

If you'd rather not touch Open WebUI code, let the proxy sign instead — e.g.
nginx after `auth_request` against Authentik:

```nginx
location /artifacts-api/ {
    auth_request /_authentik-proxy/authorize;
    auth_request_set $ak_user $upstream_http_x_authentik_user;
    proxy_set_header X-Owui-User $ak_user;
    # timestamp+signature via njs/lua, or use a small sidecar that signs them
    ...
}
```
The HMAC headers must be **stripped** from all external traffic at the proxy so
clients cannot forge them:
```nginx
proxy_unset_header X-Owui-User, X-Owui-Timestamp, X-Owui-Signature;  # ingress
```

## Environment variables (artifacts service)

| Variable | Default | Purpose |
|---|---|---|
| `OPENWEBUI_HMAC_SECRET` | *(empty = disabled)* | shared HMAC key |
| `OPENWEBUI_USER_HEADER` | `X-Owui-User` | username header |
| `OPENWEBUI_TIMESTAMP_HEADER` | `X-Owui-Timestamp` | unix-seconds header |
| `OPENWEBUI_SIGNATURE_HEADER` | `X-Owui-Signature` | hex HMAC of `"<user>\n<ts>"` |
| `OPENWEBUI_GROUPS` | `ai-lab` | groups granted to header-authed users |
| `OPENWEBUI_MAX_SKEW_SECONDS` | `120` | replay window |
