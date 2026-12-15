"""Shared artifact manipulation logic: resolution, creation, validation, payloads.

Used by both the browser routes (app/main.py) and the MCP tools (app/mcp/tools.py)
so validation rules, short-name checks and payload shaping are defined once.
"""

from __future__ import annotations

import re
from typing import Any

from .config import RESERVED_SLUGS
from .store import Store, User, valid_short_name

# Short names: >= 3 chars, lowercase letters/digits/-/_; starts alphanumeric.
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{2,62}$")
_UID_RE = re.compile(r"[a-f0-9]{4,64}")


class ArtifactError(ValueError):
    """Raised for user-fixable artifact problems (bad slug, missing artifact, ...)."""


def parse_tags(raw: Any) -> list[str]:
    """Normalize tags from a string or list into a deduped, validated list."""
    if raw is None:
        return []
    if isinstance(raw, str):
        parts = re.split(r"[,\s]+", raw)
    elif isinstance(raw, list):
        parts = [str(p) for p in raw]
    else:
        parts = []
    tags: list[str] = []
    for p in parts:
        p = re.sub(r"^#+", "", p.strip()).lower()
        if p and re.fullmatch(r"[a-z0-9._-]{1,40}", p) and p not in tags:
            tags.append(p)
    return tags[:20]


def resolve(store: Store, ident: str):
    """Resolve an artifact by uid or short name. Raises ArtifactError if unknown."""
    ident = (ident or "").strip()
    if not ident:
        raise ArtifactError("Missing artifact identifier (uid or short name).")
    if _UID_RE.fullmatch(ident):
        meta = store.get_artifact_by_uid(ident)
        if meta is not None:
            return meta
    meta = store.get_artifact_by_short_name(ident.lower())
    if meta is None:
        raise ArtifactError(f"No artifact matching '{ident}' (uid or short name).")
    return meta


def create_artifact(*, store: Store, user: User, content: bytes, filename: str | None,
                    mime: str, title: str, short_name: str, tags: Any,
                    description: str, visibility: str):
    """Create an artifact with shared validation. Raises ArtifactError/ValueError."""
    sn = (short_name or "").strip().lower()
    if sn:
        if not valid_short_name(sn):
            raise ArtifactError(
                "short_name must be at least 3 characters: lowercase letters, "
                "digits, '-' or '_', starting with a letter or digit.")
        if sn in RESERVED_SLUGS:
            raise ArtifactError(f"short_name '{sn}' is reserved.")
        if store.short_name_exists(sn):
            raise ArtifactError(f"short_name '{sn}' is already taken.")
    vis = visibility if visibility in ("public", "private") else "public"
    return store.create_artifact(
        title=(title or filename or "Untitled artifact")[:200],
        description=(description or "")[:2000],
        mime_type=mime, owner_id=user.id, tags=parse_tags(tags),
        visibility=vis, content=content, short_name=sn or None,
    )


def can_view(meta, user: User | None) -> bool:
    """True when the caller may view the artifact.

    Public artifacts are world-readable (user may be None for anonymous
    visitors); private artifacts are restricted to their owner.
    """
    if meta.visibility == "public":
        return True
    return user is not None and meta.owner_id == user.id


def payload(meta, base: str) -> dict:
    """JSON-serializable metadata payload for API/MCP/tool responses."""
    return {
        "uid": meta.uid,
        "short_name": meta.short_name,
        "title": meta.title,
        "description": meta.description,
        "mime_type": meta.mime_type,
        "tags": meta.tags,
        "visibility": meta.visibility,
        "size_bytes": meta.size_bytes,
        "checksum": meta.checksum,
        "owner": meta.owner_username,
        "created_at": meta.created_at,
        "updated_at": meta.updated_at,
        "url": f"{base}/a/{meta.uid}",
        "short_url": f"{base}/{meta.short_name}" if meta.short_name else None,
    }