---
name: publish-artifact
description: >
  Publish reports and other generated files (HTML, Markdown, text, JSON, images)
  to the team's ai-artifacts server so they get a stable URL and appear in the
  ai-artifacts web gallery. Use whenever the agent generates a report, dashboard,
  chart image, or document worth keeping.
---

# Publishing an artifact to ai-artifacts

## When to use
Any time you produce a final deliverable meant for humans: an HTML report, a
Markdown summary, a CSV/JSON dump, a chart/diagram image. Publish it and give
the user the returned URL instead of (or in addition to) a local path.

## Configuration
- `ARTIFACTS_URL` — base URL of the server, e.g. `https://artifacts.example.com`
- `ARTIFACTS_TOKEN` — an API key created in the web UI under **API keys**
  (`/tokens`). Never hard-code it; read it from the environment.

If either is missing, tell the user: "Open `<ARTIFACTS_URL>/tokens` in a browser
(signed in with Authentik), create an API key, and export it as `ARTIFACTS_TOKEN`."

## Before pushing — self-check
The server re-validates, but fix these first to avoid a round-trip:
1. HTML: the file must be complete — well-formed, no truncated tags. Opening tag
   count matters: an unclosed `<div>`/`<html>` is rejected with 422.
2. Markdown: must be non-empty UTF-8; fenced code blocks (` ``` `) must be balanced.
3. Images: must be a real PNG/JPEG/GIF/WebP/SVG (magic bytes are checked).
4. Never push empty files.

Quick local checks you can run:
```bash
# HTML completeness (very rough): last 5 lines should contain a closing tag
tail -c 200 report.html
# Markdown fence balance: must print an even number
grep -cE '^\s*(```|~~~)' notes.md
# File really is what you think
file -b --mime-type report.html
```

## Push

### Simplest: raw body push
`Content-Type` becomes the artifact's MIME type.

```bash
curl -fsS -X POST "$ARTIFACTS_URL/api/artifacts" \
  -H "Authorization: Bearer $ARTIFACTS_TOKEN" \
  -H "Content-Type: text/html" \
  --data-binary @report.html
```

### With metadata (recommended)
Use multipart so the title, a meaningful short name, and tags are set:

```bash
curl -fsS -X POST "$ARTIFACTS_URL/api/artifacts" \
  -H "Authorization: Bearer $ARTIFACTS_TOKEN" \
  -F "file=@report.html;type=text/html" \
  -F "title=Q3 Infrastructure Review" \
  -F "short_name=q3-infra-review" \
  -F "tags=reports,q3,infra" \
  -F "description=Quarterly review generated 2026-12-14"
```

Or JSON (text formats; base64-encode `content_base64` for images):

```bash
curl -fsS -X POST "$ARTIFACTS_URL/api/artifacts" \
  -H "Authorization: Bearer $ARTIFACTS_TOKEN" \
  -H "Content-Type: application/json" \
  -d "$(python3 -c 'import json,base64;print(json.dumps({
        "content": open("notes.md").read(),
        "mime_type": "text/markdown",
        "title": "Q3 notes",
        "short_name": "q3-notes",
        "tags": ["reports","q3"]}))')"
```

### Supported MIME types
`text/html`, `text/markdown`, `text/plain`, `application/json`,
`image/png`, `image/jpeg`, `image/gif`, `image/webp`, `image/svg+xml`.

### Short names
- Optional, but use one when the artifact matters: ≥ 3 chars, `[a-z0-9][a-z0-9_-]*`.
- Pick something meaningful and kebab-cased from the title (`q3-infra-review`).
- If taken (400 error), check availability and pick a variant:
  `GET $ARTIFACTS_URL/api/check-short?name=q3-infra-review`
  → `{"ok": true, "available": false}`. Try `q3-infra-review-2`, or omit the
  short name and use only the uid URL.
- Reserve `private` visibility with `-F "visibility=private"` if the artifact
  shouldn't appear in the shared "All" gallery.

## Response handling
A successful push returns `201`:
```json
{"ok": true, "warnings": [], "artifact": {
  "uid": "6f2a…", "short_name": "q3-infra-review",
  "url": "https://artifacts.example.com/a/6f2a…",
  "short_url": "https://artifacts.example.com/q3-infra-review",
  "content_url": "https://artifacts.example.com/a/6f2a…/raw"}}
```
Give the user the `url` (or `short_url` when set). `warnings` are non-fatal
(e.g. declared MIME differed from detected) — mention them if any.

Errors: `401` invalid/missing token, `403` not in the allowed group,
`400` bad input (incl. taken short name), `422` content failed validation
(`error` says what to fix), `413` too large. On `422`, fix the content and
re-push; do not retry blindly.

## Other operations
```bash
# List what you published / everyone published
curl -s -H "Authorization: Bearer $ARTIFACTS_TOKEN" "$ARTIFACTS_URL/api/artifacts?scope=mine"
curl -s -H "Authorization: Bearer $ARTIFACTS_TOKEN" "$ARTIFACTS_URL/api/artifacts?scope=all&q=report"

# Fetch metadata or content
curl -s -H "Authorization: Bearer $ARTIFACTS_TOKEN" "$ARTIFACTS_URL/api/artifacts/<uid>"
curl -s -H "Authorization: Bearer $ARTIFACTS_TOKEN" "$ARTIFACTS_URL/api/artifacts/<uid>/content"

# Update metadata (title, tags, short_name, visibility) / delete (owner only)
curl -s -X POST -H "Authorization: Bearer $ARTIFACTS_TOKEN" -H "Content-Type: application/json" \
  -d '{"tags":["reports","v2"]}' "$ARTIFACTS_URL/api/artifacts/<uid>/update"
curl -s -X DELETE -H "Authorization: Bearer $ARTIFACTS_TOKEN" "$ARTIFACTS_URL/api/artifacts/<uid>"
```

## Updating an existing report
Re-pushing creates a **new** uid. If the URL was already shared, prefer updating
in place is not supported for content (immutability is intentional): push the new
version with a versioned short name (`q3-infra-review-v2`) and, if you own the
old one, delete it.
