---
name: publish-artifact
description: >
  Publish reports and other generated files (HTML, Markdown, text, JSON, images)
  to the team's ai-artifacts gallery via its MCP tools (publish_artifact,
  list_artifacts, get_artifact, update_artifact, delete_artifact) so they get a stable URL. Use whenever you
  generate a report, dashboard, chart image, or document worth keeping.
---

# Publishing to ai-artifacts

- `publish_artifact(content, title, description, filename, mime_type, short_name, tags, visibility)`:
  only `content` is required. Returns `{"artifact": {uid, url, short_url, ...}}`; give the user
  `short_url`, or `url` when there is none.
  - Binary content: `__base64__` followed by the base64 data.
  - `filename` (`report.html`) helps detect the type.
  - `short_name`: optional, a stable slug, 4+ characters among `a-z 0-9 - _`; omit it and the artifact only gets its uid URL.
  - `visibility`: `private` (default, only the user) or `public` (anyone with the link, no account needed).
- `list_artifacts(query, limit)`: the user's artifacts plus everyone's public ones.
- `get_artifact(reference, version)`: the artifact's uid or short name. Returns `artifact` plus `document`
  (rendered content, `kind`, `truncated` when over 5 MB), `comments` and `selectable`. In Open WebUI it
  opens as a document app where readers select a passage and comment. A message quoting a comment
  means the reader wants the artifact revised with `update_artifact`, while earlier comments persist
  across versions. The app saves comments through an app-only `create_comment` tool that the model
  cannot call.
- `update_artifact(reference, title, description, tags, short_name, visibility, content)`: owner-only. New
  `content` replaces the file and bumps the artifact's version; `get_artifact(reference, version=N)` retrieves
  older versions. A field left out is unchanged; `short_name: ""` releases the slug.
- `delete_artifact(reference)`: owner-only, permanent; removes the artifact's comments too.

Supported: HTML, Markdown, plain text, JSON, PNG, JPEG, GIF, WebP, SVG. Make HTML self-contained:
external scripts, styles and fonts are blocked.

Failures are MCP tool errors. Truncated or malformed content is rejected: fix the input, don't retry as is.
Artifacts are versioned: `update_artifact` with new content bumps the version; old versions stay retrievable.

- `403 Unknown user`: the user must sign in to the gallery from a browser once.
