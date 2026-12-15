---
name: publish-artifact
description: >
  Publish reports and other generated files (HTML, Markdown, text, JSON, images)
  to the team's ai-artifacts server via the /mcp tools (publish_artifact,
  list_artifacts, get_artifact) so they get a stable URL and appear in the
  ai-artifacts web gallery. Use whenever the agent generates a report,
  dashboard, chart image, or document worth keeping.
---

# Publishing an artifact to ai-artifacts

The ai-artifacts gallery exposes an MCP server at `/mcp` (Streamable HTTP).
In Open WebUI it is connected once per user with OAuth 2.1 — see
`docs/openwebui.md`. Every tool call runs as the signed-in user; there are no
API keys.

## Tools

### `publish_artifact`

```
publish_artifact(content, title="", description="", filename="",
                 mime_type="", short_name="", tags=None, visibility="public")
```

- `content`: the full artifact as text. For binary content (images, PDFs),
  prefix the base64 encoding with `__base64__`.
- `filename`: pass it so MIME sniffing works (`report.html`, `chart.png`).
- `short_name`: optional stable URL slug, ≥3 chars matching
  `[a-z0-9][a-z0-9_-]{2,62}`; reserved words rejected; must be unique.
- `tags`: list or comma-separated string.
- `visibility`: `"public"` (default, everyone in the group sees it) or
  `"private"` (only you).

Success: `{"ok": true, "artifact": {...uid, short_name, url, short_url...},
"message": "...published at <url>..."}`. Give the user the `url` (or
`short_url`). Failures come back as `{"ok": false, "error": "..."}` — surface
the error text; fix the input, don't retry blindly.

### `list_artifacts`

```
list_artifacts(query="", limit=100)
```

Returns `{"ok": true, "count": N, "artifacts": [...]}` — the caller's own
artifacts plus everyone's public ones. `query` matches titles, tags, uids and
short names.

### `get_artifact`

```
get_artifact(ident)
```

`ident` is a uid or short name. Returns metadata plus:

- HTML (≤5 MB): `ui_resource` with `uri: "ui://artifact"`,
  `mime_type: "text/html;profile=mcp-app"` and the full inlined document —
  Open WebUI renders it inline in the chat.
- text/JSON: `content`.
- binary: `content_base64`.
- missing/private: `{"ok": false, "error": "..."}`.

## Before publishing — self-check

The server re-validates, but fix these first to avoid a round-trip:

1. HTML: the file must be complete — well-formed, no truncated tags. An
   unclosed `<div>`/`<html>` is rejected.
2. Markdown: must be non-empty UTF-8; fenced code blocks (``` ``` ```) must be
   balanced.
3. Images: must be a real PNG/JPEG/GIF/WebP/SVG (magic bytes are checked).
4. Never publish empty files.

Quick local checks you can run:

```bash
# HTML completeness (very rough): last 5 lines should contain a closing tag
tail -c 200 report.html
# Markdown fence balance: must print an even number
grep -cE '^\s*(```|~~~)' notes.md
# File really is what you think
file -b --mime-type report.html
```

## Supported MIME types

`text/html`, `text/markdown`, `text/plain`, `application/json`,
`image/png`, `image/jpeg`, `image/gif`, `image/webp`, `image/svg+xml`.

## Updating an existing report

Publishing again creates a **new** uid (immutability is intentional). If the
URL was already shared, publish the new version with a versioned short name
(`q3-infra-review-v2`) and tell the user; the old one stays unless its owner
deletes it from the gallery.

## If the user is not set up

A `403 Unknown user` means the user has never signed in to the gallery via
the browser — ask them to open the gallery URL once and sign in with
Authentik, then retry. A `403 Forbidden` means they are not in the allowed
group (`ai-lab` by default).