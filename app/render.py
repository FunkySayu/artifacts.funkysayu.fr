"""Server-side rendering of artifact content for the gallery viewer and the MCP app."""

import base64
import json
from pathlib import Path

import markdown

MARKDOWN_CSS = (Path(__file__).parent / "api" / "markdown.css").read_text("utf-8")
MARKDOWN_EXTENSIONS = ["fenced_code", "tables", "toc", "nl2br"]
TEXT_KINDS = {"text/html": "html", "text/markdown": "markdown", "text/plain": "text",
              "application/json": "json"}
SELECTABLE_KINDS = set(TEXT_KINDS.values())


def markdown_to_html(text: str) -> str:
    """Renders Markdown to an HTML fragment, opening external links in a new tab."""
    html = markdown.markdown(text, extensions=MARKDOWN_EXTENSIONS)
    return html.replace('<a href="http', '<a target="_blank" href="http')


def pretty_json(raw: bytes) -> str:
    """Indents a JSON document; raises ValueError when it is not valid JSON."""
    return json.dumps(json.loads(raw), indent=2, ensure_ascii=False)


def markdown_document(text: str) -> str:
    """A complete styled HTML document for a Markdown source, used by the raw viewer."""
    return (f'<!doctype html><meta charset="utf-8"><style>{MARKDOWN_CSS}</style>'
            f'{markdown_to_html(text)}')


def document_payload(mime_type: str, blob: bytes, max_bytes: int) -> dict:
    """The `document` part of get_artifact's result, ready for the MCP app to display.

    Args:
        mime_type: The MIME type of the artifact.
        blob: The document bytes, taken from the current version or an archived one.
        max_bytes: The largest body to include; bigger documents carry only size and kind.

    Returns:
        A dict with `kind` (html, markdown, text, json, image or other), `size_bytes` and
        `truncated`. A document that fits adds `html` (HTML source, or a rendered Markdown
        fragment), `source` (Markdown input), `text` (pretty JSON or plain text) or
        `data_url` (images).
    """
    size = len(blob)
    kind = TEXT_KINDS.get(mime_type, "image" if mime_type.startswith("image/") else "other")
    if kind == "other":
        return {"kind": "other", "size_bytes": size, "truncated": False}
    if size > max_bytes:
        return {"kind": kind, "size_bytes": size, "truncated": True}
    if kind == "image":
        encoded = base64.b64encode(blob).decode()
        return {"kind": "image", "size_bytes": size, "truncated": False,
                "data_url": f"data:{mime_type};base64,{encoded}"}
    if kind == "html":
        return {"kind": "html", "html": blob.decode("utf-8"), "size_bytes": size, "truncated": False}
    if kind == "markdown":
        source = blob.decode("utf-8")
        return {"kind": "markdown", "html": markdown_to_html(source), "source": source,
                "size_bytes": size, "truncated": False}
    if kind == "json":
        return {"kind": "json", "text": pretty_json(blob), "size_bytes": size, "truncated": False}
    return {"kind": "text", "text": blob.decode("utf-8"), "size_bytes": size, "truncated": False}
