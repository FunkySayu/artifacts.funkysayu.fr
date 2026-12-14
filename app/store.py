"""SQLite metadata store + on-disk blob storage for artifacts."""

from __future__ import annotations

import json
import os
import re
import secrets
import sqlite3
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

DB_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    external_id       TEXT UNIQUE NOT NULL,       -- Authentik 'sub' claim
    username          TEXT NOT NULL,
    email             TEXT,
    display_name      TEXT,
    groups            TEXT NOT NULL DEFAULT '[]', -- JSON list (lowercased)
    created_at        REAL NOT NULL,
    last_login_at     REAL
);

CREATE TABLE IF NOT EXISTS api_tokens (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name          TEXT NOT NULL DEFAULT 'default',
    token_hash    TEXT UNIQUE NOT NULL,
    token_prefix  TEXT NOT NULL,
    created_at    REAL NOT NULL,
    last_used_at  REAL
);

CREATE TABLE IF NOT EXISTS artifacts (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    uid           TEXT UNIQUE NOT NULL,
    short_name    TEXT UNIQUE,
    title         TEXT NOT NULL,
    description   TEXT NOT NULL DEFAULT '',
    mime_type     TEXT NOT NULL,
    owner_id      INTEGER NOT NULL REFERENCES users(id),
    tags          TEXT NOT NULL DEFAULT '[]',     -- JSON list
    visibility    TEXT NOT NULL DEFAULT 'public', -- public | private
    blob_path     TEXT NOT NULL,
    size_bytes    INTEGER NOT NULL,
    checksum      TEXT NOT NULL,                  -- sha256 hex
    created_at    REAL NOT NULL,
    updated_at    REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_artifacts_owner ON artifacts(owner_id);
CREATE INDEX IF NOT EXISTS idx_artifacts_created ON artifacts(created_at DESC);
"""

SHORT_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{2,62}$")  # >= 3 chars, starts alphanumeric
SAFE_UID_RE = re.compile(r"^[a-f0-9]{4,64}$")


def new_uid() -> str:
    return uuid.uuid4().hex


def valid_short_name(name: str) -> bool:
    return bool(SHORT_NAME_RE.match(name))


@dataclass
class User:
    id: int
    external_id: str
    username: str
    email: str | None
    display_name: str | None
    groups: list[str]

    @property
    def label(self) -> str:
        return self.display_name or self.username


@dataclass
class ArtifactMeta:
    id: int
    uid: str
    short_name: str | None
    title: str
    description: str
    mime_type: str
    owner_id: int
    tags: list[str]
    visibility: str
    blob_path: str
    size_bytes: int
    checksum: str
    created_at: float
    updated_at: float
    owner_label: str = ""
    owner_username: str = ""


def _row_to_artifact(row: sqlite3.Row) -> ArtifactMeta:
    return ArtifactMeta(
        id=row["id"], uid=row["uid"], short_name=row["short_name"], title=row["title"],
        description=row["description"], mime_type=row["mime_type"], owner_id=row["owner_id"],
        tags=json.loads(row["tags"]), visibility=row["visibility"], blob_path=row["blob_path"],
        size_bytes=row["size_bytes"], checksum=row["checksum"], created_at=row["created_at"],
        updated_at=row["updated_at"],
        owner_label=row["owner_label"] if "owner_label" in row.keys() else "",
        owner_username=row["owner_username"] if "owner_username" in row.keys() else "",
    )


class Store:
    def __init__(self, data_dir: str):
        self.data_dir = Path(data_dir)
        self.blobs_dir = self.data_dir / "blobs"
        self.blobs_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.data_dir / "artifacts.db"
        self._local = {}
        self._init_db()

    def _conn(self) -> sqlite3.Connection:
        tid = id(__import__("threading").current_thread())
        conn = self._local.get(tid)
        if conn is None:
            conn = sqlite3.connect(self.db_path, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON")
            conn.execute("PRAGMA journal_mode = WAL")
            self._local[tid] = conn
        return conn

    def _init_db(self) -> None:
        self._conn().executescript(DB_SCHEMA)
        self._conn().commit()

    # ---------- users ----------
    def upsert_user(self, external_id: str, username: str, email: str | None,
                    display_name: str | None, groups: list[str]) -> User:
        now = time.time()
        conn = self._conn()
        row = conn.execute("SELECT * FROM users WHERE external_id = ?", (external_id,)).fetchone()
        groups_json = json.dumps(sorted(set(groups)))
        if row is None:
            cur = conn.execute(
                "INSERT INTO users (external_id, username, email, display_name, groups, created_at, last_login_at)"
                " VALUES (?,?,?,?,?,?,?)",
                (external_id, username, email, display_name, groups_json, now, now),
            )
            conn.commit()
            return User(cur.lastrowid, external_id, username, email, display_name, sorted(set(groups)))
        conn.execute(
            "UPDATE users SET username=?, email=?, display_name=?, groups=?, last_login_at=? WHERE id=?",
            (username, email, display_name, groups_json, now, row["id"]),
        )
        conn.commit()
        return User(row["id"], external_id, username, email, display_name, sorted(set(groups)))

    def adopt_user(self, user_id: int, external_id: str, email: str | None,
                   display_name: str | None, groups: list[str]) -> None:
        """Upgrade a header-created (owui:) account into a full Authentik identity."""
        self._conn().execute(
            "UPDATE users SET external_id=?, email=COALESCE(?, email), display_name=COALESCE(?, display_name),"
            " groups=? WHERE id=?",
            (external_id, email, display_name, json.dumps(sorted(set(groups))), user_id),
        )
        self._conn().commit()

    def get_user_by_username(self, username: str) -> User | None:
        row = self._conn().execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        if row is None:
            return None
        return User(row["id"], row["external_id"], row["username"], row["email"],
                    row["display_name"], json.loads(row["groups"]))

    def get_user(self, user_id: int) -> User | None:
        row = self._conn().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if row is None:
            return None
        return User(row["id"], row["external_id"], row["username"], row["email"],
                    row["display_name"], json.loads(row["groups"]))

    # ---------- api tokens ----------
    def create_api_token(self, user_id: int, name: str) -> tuple[int, str]:
        """Returns (token_id, plaintext_token). Plaintext is only available here."""
        token = "art_" + secrets.token_urlsafe(32)
        digest = _hash_token(token)
        conn = self._conn()
        cur = conn.execute(
            "INSERT INTO api_tokens (user_id, name, token_hash, token_prefix, created_at) VALUES (?,?,?,?,?)",
            (user_id, name, digest, token[:12], time.time()),
        )
        conn.commit()
        return cur.lastrowid, token

    def list_api_tokens(self, user_id: int) -> list[sqlite3.Row]:
        return self._conn().execute(
            "SELECT id, name, token_prefix, created_at, last_used_at FROM api_tokens WHERE user_id = ? ORDER BY created_at DESC",
            (user_id,),
        ).fetchall()

    def revoke_api_token(self, token_id: int, user_id: int) -> bool:
        conn = self._conn()
        cur = conn.execute("DELETE FROM api_tokens WHERE id = ? AND user_id = ?", (token_id, user_id))
        conn.commit()
        return cur.rowcount > 0

    def authenticate_token(self, plaintext: str) -> User | None:
        row = self._conn().execute(
            "SELECT user_id FROM api_tokens WHERE token_hash = ?", (_hash_token(plaintext),)
        ).fetchone()
        if row is None:
            return None
        self._conn().execute("UPDATE api_tokens SET last_used_at = ? WHERE token_hash = ?",
                             (time.time(), _hash_token(plaintext)))
        self._conn().commit()
        return self.get_user(row["user_id"])

    # ---------- artifacts ----------
    def store_blob(self, content: bytes, checksum: str, mime_type: str) -> str:
        ext = _extension_for_mime(mime_type)
        rel = f"blobs/{checksum[:2]}/{checksum}.{ext}" if ext else f"blobs/{checksum[:2]}/{checksum}"
        path = self.data_dir / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        return rel

    def blob_abs_path(self, meta: ArtifactMeta) -> Path:
        return self.data_dir / meta.blob_path

    def create_artifact(self, *, title: str, description: str, mime_type: str, owner_id: int,
                        tags: list[str], visibility: str, content: bytes,
                        short_name: str | None = None) -> ArtifactMeta:
        checksum = _sha256(content)
        uid = new_uid()
        now = time.time()
        blob_rel = self.store_blob(content, checksum, mime_type)
        conn = self._conn()
        try:
            cur = conn.execute(
                "INSERT INTO artifacts (uid, short_name, title, description, mime_type, owner_id, tags,"
                " visibility, blob_path, size_bytes, checksum, created_at, updated_at)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (uid, short_name, title, description, mime_type, owner_id, json.dumps(tags),
                 visibility, blob_rel, len(content), checksum, now, now),
            )
            conn.commit()
        except Exception:
            (self.data_dir / blob_rel).unlink(missing_ok=True)
            raise
        meta = self.get_artifact_by_id(cur.lastrowid)
        assert meta is not None
        return meta

    _SELECT = (
        "SELECT a.*, u.username AS owner_username, COALESCE(u.display_name, u.username) AS owner_label"
        " FROM artifacts a JOIN users u ON u.id = a.owner_id"
    )

    def get_artifact_by_id(self, artifact_id: int) -> ArtifactMeta | None:
        row = self._conn().execute(self._SELECT + " WHERE a.id = ?", (artifact_id,)).fetchone()
        return _row_to_artifact(row) if row else None

    def get_artifact_by_uid(self, uid: str) -> ArtifactMeta | None:
        row = self._conn().execute(self._SELECT + " WHERE a.uid = ?", (uid,)).fetchone()
        return _row_to_artifact(row) if row else None

    def get_artifact_by_short_name(self, name: str) -> ArtifactMeta | None:
        row = self._conn().execute(self._SELECT + " WHERE a.short_name = ?", (name,)).fetchone()
        return _row_to_artifact(row) if row else None

    def list_artifacts(self, *, owner_id: int | None = None, viewer_id: int | None = None,
                       query: str = "", limit: int = 200) -> list[ArtifactMeta]:
        """List artifacts.

        owner_id : restrict to this owner's artifacts.
        viewer_id: when not restricting by owner, include this user's private
                   artifacts plus everyone's public ones (never others' private).
        """
        sql = self._SELECT + " WHERE 1=1"
        params: list = []
        if owner_id is not None:
            sql += " AND a.owner_id = ?"
            params.append(owner_id)
        elif viewer_id is not None:
            sql += " AND (a.visibility = 'public' OR a.owner_id = ?)"
            params.append(viewer_id)
        if query:
            sql += " AND (a.title LIKE ? OR a.tags LIKE ? OR a.uid LIKE ? OR a.short_name LIKE ?)"
            q = f"%{query}%"
            params += [q, q, q, q]
        sql += " ORDER BY a.created_at DESC LIMIT ?"
        params.append(limit)
        rows = self._conn().execute(sql, params).fetchall()
        return [_row_to_artifact(r) for r in rows]

    def delete_artifact(self, artifact_id: int) -> bool:
        meta = self.get_artifact_by_id(artifact_id)
        if meta is None:
            return False
        conn = self._conn()
        conn.execute("DELETE FROM artifacts WHERE id = ?", (artifact_id,))
        conn.commit()
        # Only remove blob if no other artifact references the same checksum.
        other = conn.execute("SELECT 1 FROM artifacts WHERE checksum = ? LIMIT 1", (meta.checksum,)).fetchone()
        if other is None:
            self.blob_abs_path(meta).unlink(missing_ok=True)
        return True

    def short_name_exists(self, name: str) -> bool:
        return self._conn().execute("SELECT 1 FROM artifacts WHERE short_name = ?", (name,)).fetchone() is not None

    def update_artifact(self, artifact_id: int, *, title: str | None = None,
                        description: str | None = None, visibility: str | None = None,
                        tags: list[str] | None = None, short_name: str | None | object = ...) -> ArtifactMeta | None:
        sets, params = [], []
        if title is not None:
            sets.append("title = ?"); params.append(title)
        if description is not None:
            sets.append("description = ?"); params.append(description)
        if visibility is not None:
            sets.append("visibility = ?"); params.append(visibility)
        if tags is not None:
            sets.append("tags = ?"); params.append(json.dumps(tags))
        if short_name is not ...:
            sets.append("short_name = ?"); params.append(short_name)
        if not sets:
            return self.get_artifact_by_id(artifact_id)
        sets.append("updated_at = ?"); params.append(time.time())
        params.append(artifact_id)
        conn = self._conn()
        conn.execute(f"UPDATE artifacts SET {', '.join(sets)} WHERE id = ?", params)
        conn.commit()
        return self.get_artifact_by_id(artifact_id)


def _hash_token(token: str) -> str:
    return _sha256(token)


def _sha256(data: bytes | str) -> str:
    import hashlib
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


_EXT_BY_MIME = {
    "text/html": "html",
    "text/markdown": "md",
    "text/plain": "txt",
    "image/png": "png",
    "image/jpeg": "jpg",
    "image/gif": "gif",
    "image/webp": "webp",
    "image/svg+xml": "svg",
    "application/json": "json",
}


def _extension_for_mime(mime_type: str) -> str:
    return _EXT_BY_MIME.get(mime_type, "bin")
