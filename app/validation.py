"""MIME detection + lightweight content validation for pushed artifacts."""

from __future__ import annotations

import io
import json
import re

SUPPORTED_MIME_TYPES = {
    "text/plain",
    "text/html",
    "text/markdown",
    "image/png",
    "image/jpeg",
    "image/gif",
    "image/webp",
    "image/svg+xml",
    "application/json",
}

# MIME types rendered inline in the browser; everything else is downloaded.
INLINE_MIME_TYPES = SUPPORTED_MIME_TYPES - {"text/plain"}  # txt is fine inline too, keep it:
INLINE_MIME_TYPES.add("text/plain")

_TEXT_TYPES = {"text/plain", "text/html", "text/markdown", "application/json"}

_IMAGE_SIGNATURES = [
    (b"\x89PNG\r\n\x1a\n", "image/png"),
    (b"\xff\xd8\xff", "image/jpeg"),
    (b"GIF87a", "image/gif"),
    (b"GIF89a", "image/gif"),
    (b"RIFF", "image/webp"),  # refined below (must have WEBP at offset 8)
]

_TAG_RE = re.compile(r"<\s*([a-zA-Z][a-zA-Z0-9-]*)")
_VOID_TAGS = {
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta",
    "param", "source", "track", "wbr", "command", "keygen", "basefont", "frame",
}


class ValidationError(Exception):
    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


def sniff_mime(content: bytes, filename: str | None = None) -> str:
    """Best-effort MIME detection: magic bytes first, then extension, then text fallback."""
    if content.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if content.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if content.startswith(b"GIF87a") or content.startswith(b"GIF89a"):
        return "image/gif"
    if content.startswith(b"RIFF") and len(content) >= 12 and content[8:12] == b"WEBP":
        return "image/webp"
    stripped = content[:4096].lstrip()
    if stripped.startswith(b"<svg") or (stripped.startswith(b"<?xml") and b"<svg" in content[:4096]):
        return "image/svg+xml"

    ext_map = {
        ".html": "text/html", ".htm": "text/html",
        ".md": "text/markdown", ".markdown": "text/markdown",
        ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg",
        ".gif": "image/gif", ".webp": "image/webp", ".svg": "image/svg+xml",
        ".json": "application/json", ".txt": "text/plain",
    }
    if filename:
        lowered = filename.lower()
        for ext, mime in ext_map.items():
            if lowered.endswith(ext):
                return mime

    # JSON before generic text
    try:
        json.loads(content.decode("utf-8"))
        # Only classify as JSON if it parses fully (already done) — but plain words
        # parse as JSON strings too, so require an object/array structure.
        s = content.lstrip()[:1]
        if s in (b"{", b"["):
            return "application/json"
    except (UnicodeDecodeError, json.JSONDecodeError):
        pass

    if looks_like_html(content):
        return "text/html"
    return "text/plain"


def looks_like_html(content: bytes) -> bool:
    head = content[:2048].lstrip().lower()
    return head.startswith(b"<!doctype html") or head.startswith(b"<html") or b"<html" in head


def detect_and_validate(content: bytes, filename: str | None, declared_mime: str | None) -> tuple[str, str | None]:
    """Returns (final_mime, warning). Raises ValidationError for hard failures."""
    if not content:
        raise ValidationError("Empty artifact: refusing to store zero-byte content.")
    if len(content) > 50 * 1024 * 1024:
        raise ValidationError("Artifact exceeds the absolute 50 MB hard limit.")

    sniffed = sniff_mime(content, filename)
    mime = (declared_mime or "").split(";")[0].strip().lower() or sniffed

    if mime not in SUPPORTED_MIME_TYPES:
        raise ValidationError(
            f"Unsupported MIME type '{mime}'. Supported: {', '.join(sorted(SUPPORTED_MIME_TYPES))}"
        )
    if sniffed in _IMAGE_SIGNATURES_MIMES() and mime.startswith("text/"):
        raise ValidationError(f"Content looks like an image ({sniffed}) but was declared as {mime}.")
    if mime.startswith("image/") and sniffed != mime and sniffed in _IMAGE_SIGNATURES_MIMES():
        raise ValidationError(f"Declared {mime} but magic bytes say {sniffed}.")

    warning: str | None = None
    if mime != sniffed and not (mime in _TEXT_TYPES and sniffed in _TEXT_TYPES):
        warning = f"Declared MIME '{mime}' differs from detected '{sniffed}'."

    _validate_content(content, mime)
    return mime, warning


def _IMAGE_SIGNATURES_MIMES() -> set[str]:
    return {"image/png", "image/jpeg", "image/gif", "image/webp"}


def _validate_content(content: bytes, mime: str) -> None:
    if mime in ("image/png", "image/jpeg", "image/gif", "image/webp"):
        _validate_image(content, mime)
    elif mime == "image/svg+xml":
        _validate_svg(content)
    elif mime == "text/html":
        _validate_html(content)
    elif mime == "text/markdown":
        _validate_markdown(content)
    elif mime == "application/json":
        _validate_json(content)
    elif mime == "text/plain":
        _validate_text(content)


def _validate_image(content: bytes, mime: str) -> None:
    try:
        from PIL import Image
        Image.open(io.BytesIO(content)).verify()
    except ImportError:
        pass  # magic bytes were already checked
    except Exception as exc:
        raise ValidationError(
            f"Image failed validation ({mime}): magic bytes / file structure do not match. {exc}") from exc


def _validate_svg(content: bytes) -> None:
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValidationError("SVG must be valid UTF-8 text.") from exc
    if "<svg" not in text.lower():
        raise ValidationError("SVG artifact must contain a <svg> root element.")
    import xml.etree.ElementTree as ET
    try:
        ET.fromstring(text)
    except ET.ParseError as exc:
        raise ValidationError(f"SVG is not well-formed XML: {exc}") from exc


def _validate_text(content: bytes) -> None:
    try:
        content.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValidationError("Text artifacts must be valid UTF-8.") from exc


def _validate_html(content: bytes) -> None:
    _validate_text(content)
    text = content.decode("utf-8").lower()
    if "<html" not in text and "<!doctype html" not in text and "<body" not in text and "<div" not in text and "<p" not in text:
        raise ValidationError(
            "HTML artifact doesn't look like HTML (no <html>, <body>, <div>, <p> or doctype found). "
            "Use text/plain for raw text."
        )
    # Rough tag balance check — catches truncated uploads (common when piping).
    stack: list[str] = []
    for match in re.finditer(r"<\s*(/?)\s*([a-zA-Z][a-zA-Z0-9-]*)([^>]*)>", content.decode("utf-8")):
        closing, tag, rest = match.group(1), match.group(2).lower(), match.group(3)
        if tag in ("script", "style") and not closing:
            if rest.rstrip().endswith("/"):
                continue
            stack.append(tag)
            continue
        if tag in _VOID_TAGS or rest.rstrip().endswith("/"):
            continue
        if closing:
            if stack and stack[-1] == tag:
                stack.pop()
            elif tag in stack:
                while stack and stack[-1] != tag:
                    stack.pop()
                if stack:
                    stack.pop()
            # unbalanced closing tags are tolerated (browsers do too)
        else:
            stack.append(tag)
    if stack:
        raise ValidationError(
            "HTML appears truncated: unclosed tags " + ", ".join(sorted(set("<%s>" % t for t in stack))) +
            ". Did the upload get cut off?"
        )


def _validate_markdown(content: bytes) -> None:
    _validate_text(content)
    text = content.decode("utf-8")
    if not text.strip():
        raise ValidationError("Markdown artifact is empty.")
    # Reject content that is really a full HTML page mislabelled as markdown.
    stripped = text.lstrip().lower()
    if stripped.startswith("<!doctype html") or stripped.startswith("<html"):
        raise ValidationError("Content is a full HTML document; declare it as text/html instead.")
    # Balanced fenced code blocks
    fence_count = len(re.findall(r"^\s*(```|~~~)", text, flags=re.MULTILINE))
    if fence_count % 2 != 0:
        raise ValidationError("Unbalanced fenced code block (``` / ~~~) — the markdown may be truncated.")


def _validate_json(content: bytes) -> None:
    try:
        json.loads(content.decode("utf-8"))
    except UnicodeDecodeError as exc:
        raise ValidationError("JSON must be valid UTF-8.") from exc
    except json.JSONDecodeError as exc:
        raise ValidationError(f"Invalid JSON: {exc}") from exc
