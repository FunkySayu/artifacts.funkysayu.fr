"""Publishing rules shared by the web API and the MCP tools. User errors are ValueErrors."""

import io
import json
import re
import xml.etree.ElementTree as ET

from PIL import Image

from . import config
from .store import Artifact, User, store

# At least 4 characters, so a slug can never shadow /a, /_ or /mcp.
SLUG_RE = re.compile(r"[a-z0-9][a-z0-9_-]{3,62}")
EXTENSIONS = {
    "text/html": "html", "text/markdown": "md", "text/plain": "txt", "application/json": "json",
    "image/png": "png", "image/jpeg": "jpg", "image/gif": "gif", "image/webp": "webp", "image/svg+xml": "svg",
}
MIME_BY_EXTENSION = {ext: mime for mime, ext in EXTENSIONS.items()} | {
    "htm": "text/html", "markdown": "text/markdown", "jpeg": "image/jpeg"}
RASTER = {"image/png", "image/jpeg", "image/gif", "image/webp"}


def sniff(content: bytes, filename: str) -> str:
    for magic, mime in ((b"\x89PNG\r\n\x1a\n", "image/png"), (b"\xff\xd8\xff", "image/jpeg"), (b"GIF8", "image/gif")):
        if content.startswith(magic):
            return mime
    if content[:4] == b"RIFF" and content[8:12] == b"WEBP":
        return "image/webp"
    head = content[:4096].lstrip().lower()
    if head.startswith(b"<svg") or (head.startswith(b"<?xml") and b"<svg" in head):
        return "image/svg+xml"
    if mime := MIME_BY_EXTENSION.get(filename.lower().rpartition(".")[2]):
        return mime
    if head[:1] in (b"{", b"["):
        try:
            json.loads(content)
            return "application/json"
        except ValueError:
            pass
    return "text/html" if head.startswith(b"<!doctype html") or b"<html" in head else "text/plain"


def validate(content: bytes, mime: str) -> None:
    """Reject broken content, mostly uploads that an agent truncated."""
    if mime in RASTER:
        try:
            Image.open(io.BytesIO(content)).verify()
        except Exception as exc:
            raise ValueError(f"Invalid {mime}: {exc}") from exc
        return
    try:
        text = content.decode()
        if mime == "application/json":
            json.loads(text)
        elif mime == "image/svg+xml" and ET.fromstring(text).tag.rpartition("}")[2] != "svg":
            raise ValueError("the root element must be <svg>")
    except (ValueError, ET.ParseError) as exc:
        raise ValueError(f"Invalid {mime}: {exc}") from exc

    low = text.lower()
    if mime == "text/html":
        if not re.search(r"<(!doctype html|html|body|div|p)\b", low):
            raise ValueError("This does not look like HTML, use text/plain for raw text.")
        for tag in ("html", "script"):
            if low.rfind(f"<{tag}") > low.rfind(f"</{tag}"):
                raise ValueError(f"HTML appears truncated: <{tag}> is never closed.")
    elif mime == "text/markdown":
        if low.lstrip().startswith(("<!doctype html", "<html")):
            raise ValueError("This is a full HTML document, declare it as text/html.")
        if len(re.findall(r"^\s*(?:```|~~~)", text, re.M)) % 2:
            raise ValueError("Unbalanced code fence, the Markdown appears truncated.")


def parse_tags(raw: list[str] | str | None) -> list[str]:
    parts = re.split(r"[,\s]+", raw) if isinstance(raw, str) else raw or []
    tags = (p.strip().lstrip("#").lower() for p in parts)
    return list(dict.fromkeys(t for t in tags if re.fullmatch(r"[a-z0-9._-]{1,40}", t)))[:20]


def _validated(content: bytes, filename: str, mime_type: str, visibility: str, slug: str) -> tuple[str, str]:
    """Check one publish/update payload and normalise it.

    Args:
        content: The raw bytes of the artifact.
        filename: Helps sniff the type, may be empty.
        mime_type: Declared type; empty or octet-stream means detected.
        visibility: "public" or "private".
        slug: Requested short name, may be empty.

    Returns:
        The effective (mime, slug).

    Raises:
        ValueError: Content is empty, too big, malformed or of an unsupported type.
    """
    if not content.strip():
        raise ValueError("Empty artifact.")
    if len(content) > config.MAX_UPLOAD_MB * 1024 * 1024:
        raise ValueError(f"Artifact exceeds the {config.MAX_UPLOAD_MB} MB limit.")
    if visibility not in ("public", "private"):
        raise ValueError("visibility must be 'public' or 'private'.")
    slug = slug.strip().lower()
    if slug and not SLUG_RE.fullmatch(slug):
        raise ValueError("short_name must be 4-63 characters: a-z, 0-9, '-' or '_', starting with a letter or digit.")

    sniffed = sniff(content, filename)
    mime = mime_type.split(";")[0].strip().lower()
    if mime in ("", "application/octet-stream"):
        mime = sniffed
    if mime not in EXTENSIONS:
        raise ValueError(f"Unsupported MIME type '{mime}'. Supported: {', '.join(EXTENSIONS)}.")
    if mime != sniffed and RASTER & {mime, sniffed}:
        raise ValueError(f"Declared {mime} but the content looks like {sniffed}.")
    validate(content, mime)
    return mime, slug


def publish(user: User, content: bytes, *, filename: str = "", mime_type: str = "", title: str = "",
            description: str = "", short_name: str = "", tags: list[str] | str | None = None,
            visibility: str = "private") -> Artifact:
    """Store a brand-new artifact owned by `user`, private by default.

    Args:
        user: The publishing user, who becomes the owner.
        content: The raw bytes of the artifact.
        filename: Helps detect the type, e.g. "report.html".
        mime_type: Detected when empty.
        title: Defaults to the filename.
        description: Free text, truncated to 2000 characters.
        short_name: Optional stable slug; "" means none.
        tags: List or comma-separated string.
        visibility: "public" or "private".

    Returns:
        The created Artifact.

    Raises:
        ValueError: Invalid payload, or the short name is taken.
    """
    mime, slug = _validated(content, filename, mime_type, visibility, short_name)
    return store.create_artifact(
        user, content, ext=EXTENSIONS[mime], mime_type=mime, title=(title or filename or "Untitled artifact")[:200],
        description=description[:2000], short_name=slug or None, tags=parse_tags(tags), visibility=visibility)


def update(user: User, artifact: Artifact, *, title: str | None = None, description: str | None = None,
           tags: list[str] | str | None = None, short_name: str | None = None, visibility: str | None = None,
           content: bytes | None = None) -> Artifact:
    """Update an artifact's fields; new content snapshots the old blob as a version.

    Args:
        user: Must be the owner.
        artifact: The artifact to change.
        title: None: unchanged.
        description: None: unchanged; "" clears it.
        tags: None: unchanged, else list or comma-separated string.
        short_name: None: unchanged; "" releases the slug.
        visibility: None: unchanged, else "public" or "private".
        content: None: file unchanged, else it replaces the blob as a new version.

    Returns:
        The updated Artifact, re-read from the store.

    Raises:
        ValueError: Not the owner, invalid content, or the short name is taken.
    """
    if artifact.owner_id != user.id:
        raise ValueError("Only the owner can update this artifact.")
    fields = {}
    if title is not None:
        fields["title"] = (title or artifact.title)[:200]
    if description is not None:
        fields["description"] = description[:2000]
    if tags is not None:
        fields["tags"] = parse_tags(tags)
    if short_name is not None:
        slug = short_name.strip().lower()
        if slug and not SLUG_RE.fullmatch(slug):
            raise ValueError("short_name must be 4-63 characters: a-z, 0-9, '-' or '_', starting with a letter or digit.")
        fields["short_name"] = slug or None
    if visibility is not None:
        if visibility not in ("public", "private"):
            raise ValueError("visibility must be 'public' or 'private'.")
        fields["visibility"] = visibility
    if content is not None:
        if not content.strip():
            raise ValueError("Empty artifact.")
        if len(content) > config.MAX_UPLOAD_MB * 1024 * 1024:
            raise ValueError(f"Artifact exceeds the {config.MAX_UPLOAD_MB} MB limit.")
        # Mime stays the artifact's; the content must still be consistent with it.
        mime = artifact.mime_type
        sniffed = sniff(content, filename="")
        if mime != sniffed and RASTER & {mime, sniffed}:
            raise ValueError(f"Declared {mime} but the content looks like {sniffed}.")
        validate(content, mime)
    return store.update_artifact(artifact, fields, content)


def remove(user: User, artifact: Artifact) -> None:
    """Delete an artifact and its versions, owner-only.

    Args:
        user: Must be the owner.
        artifact: The artifact to delete.

    Raises:
        ValueError: Not the owner.
    """
    if artifact.owner_id != user.id:
        raise ValueError("Only the owner can delete this artifact.")
    store.delete_artifact(artifact)
