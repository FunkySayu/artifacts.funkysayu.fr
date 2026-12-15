---
name: publish-artifact
description: >
  Publish reports and other generated files (HTML, Markdown, text, JSON, images)
  to the team's ai-artifacts gallery via its MCP tools (publish_artifact,
  list_artifacts, get_artifact) so they get a stable URL. Use whenever you
  generate a report, dashboard, chart image, or document worth keeping.
---

# Publishing to ai-artifacts

- `publish_artifact(content, title, description, filename, mime_type, short_name, tags, visibility)`:
  only `content` is required. Returns `{"artifact": {uid, url, short_url, ...}}`; give the user
  `short_url`, or `url` when there is none.
  - Binary content: `__base64__` followed by the base64 data.
  - `filename` (`report.html`) helps detect the type.
  - `short_name`: optional unique slug, 4+ characters among `a-z 0-9 - _`.
  - `visibility`: `public` (default, anyone with the link, no account needed) or `private` (only the user).
    Use `private` for anything sensitive.
- `list_artifacts(query, limit)`: the user's artifacts plus everyone's public ones.
- `get_artifact(ident)`: by uid or short name. Returns `artifact` plus `ui_resource` (HTML),
  `content` (text) or `content_base64` (images).

Supported: HTML, Markdown, plain text, JSON, PNG, JPEG, GIF, WebP, SVG. Make HTML self-contained:
external scripts, styles and fonts are blocked.

Failures are MCP tool errors. Truncated or malformed content is rejected: fix the input, don't retry as is.
Artifacts are immutable: publish a new version under a new short name (`q3-report-v2`).

- `403 Unknown user`: the user must sign in to the gallery from a browser once.
