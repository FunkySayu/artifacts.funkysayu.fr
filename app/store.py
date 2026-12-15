"""SQLite metadata + content-addressed blobs on disk."""

import hashlib
import json
import sqlite3
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from . import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    external_id   TEXT UNIQUE NOT NULL,
    username      TEXT NOT NULL,
    email         TEXT,
    display_name  TEXT,
    created_at    REAL NOT NULL,
    last_login_at REAL
);
CREATE TABLE IF NOT EXISTS sessions (
    id         TEXT PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users(id),
    tokens     TEXT NOT NULL,
    expires_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS artifacts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    uid         TEXT UNIQUE NOT NULL,
    short_name  TEXT UNIQUE,
    title       TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    mime_type   TEXT NOT NULL,
    owner_id    INTEGER NOT NULL REFERENCES users(id),
    tags        TEXT NOT NULL DEFAULT '[]',
    visibility  TEXT NOT NULL DEFAULT 'public',
    blob_path   TEXT NOT NULL,
    size_bytes  INTEGER NOT NULL,
    checksum    TEXT NOT NULL,
    created_at  REAL NOT NULL,
    updated_at  REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_artifacts_owner ON artifacts(owner_id);
CREATE INDEX IF NOT EXISTS idx_artifacts_created ON artifacts(created_at DESC);
"""
SELECT = "SELECT a.*, u.username AS owner FROM artifacts a JOIN users u ON u.id = a.owner_id"


@dataclass
class User:
    id: int
    username: str
    display_name: str | None


@dataclass
class Artifact:
    uid: str
    short_name: str | None
    title: str
    description: str
    mime_type: str
    tags: list[str]
    visibility: str
    size_bytes: int
    checksum: str
    created_at: float
    updated_at: float
    owner: str
    owner_id: int
    blob_path: str

    def visible_to(self, user: User | None) -> bool:
        return self.visibility == "public" or (user is not None and user.id == self.owner_id)

    def payload(self, base: str) -> dict:
        data = {k: v for k, v in vars(self).items() if k not in ("owner_id", "blob_path")}
        return data | {"url": f"{base}/a/{self.uid}",
                       "short_url": f"{base}/{self.short_name}" if self.short_name else None}


def _load(cls, row: sqlite3.Row | None):
    return row and cls(**{k: json.loads(row[k]) if k == "tags" else row[k] for k in cls.__annotations__})


class Store:
    def __init__(self, data_dir: str):
        self.dir = Path(data_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        with self._db() as db:
            db.execute("PRAGMA journal_mode = WAL")
            db.executescript(SCHEMA)

    @contextmanager
    def _db(self):
        conn = sqlite3.connect(self.dir / "artifacts.db")
        conn.row_factory = sqlite3.Row
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _one(self, cls, sql: str, *params):
        with self._db() as db:
            return _load(cls, db.execute(sql, params).fetchone())

    def create_session(self, user: User, tokens: str, seconds: int) -> str:
        session_id, now = uuid.uuid4().hex, time.time()
        with self._db() as db:
            db.execute("DELETE FROM sessions WHERE expires_at < ?", (now,))
            db.execute("INSERT INTO sessions VALUES (?,?,?,?)", (session_id, user.id, tokens, now + seconds))
        return session_id

    def session_user(self, session_id: str | None) -> User | None:
        return self._one(User, "SELECT u.* FROM users u JOIN sessions s ON s.user_id = u.id"
                               " WHERE s.id = ? AND s.expires_at > ?", session_id, time.time())

    def end_session(self, session_id: str | None) -> str | None:
        """Returns the session's tokens."""
        with self._db() as db:
            row = db.execute("DELETE FROM sessions WHERE id = ? RETURNING tokens", (session_id,)).fetchone()
        return row and row["tokens"]

    def user_by_external_id(self, external_id: str) -> User | None:
        return self._one(User, "SELECT * FROM users WHERE external_id = ?", external_id)

    def upsert_user(self, external_id: str, username: str, email: str | None,
                    display_name: str | None) -> User:
        now = time.time()
        with self._db() as db:
            db.execute(
                "INSERT INTO users (external_id, username, email, display_name, created_at, last_login_at)"
                " VALUES (?,?,?,?,?,?) ON CONFLICT(external_id) DO UPDATE SET username=excluded.username,"
                " email=excluded.email, display_name=excluded.display_name, last_login_at=excluded.last_login_at",
                (external_id, username, email, display_name, now, now))
        return self.user_by_external_id(external_id)

    def artifact(self, uid: str) -> Artifact | None:
        return self._one(Artifact, f"{SELECT} WHERE a.uid = ?", uid)

    def artifact_by_slug(self, slug: str) -> Artifact | None:
        return self._one(Artifact, f"{SELECT} WHERE a.short_name = ?", slug.lower())

    def list_artifacts(self, viewer: User, query: str = "", mine: bool = False, limit: int = 200) -> list[Artifact]:
        sql, params = f"{SELECT} WHERE (a.owner_id = ? OR (a.visibility = 'public' AND ?))", [viewer.id, not mine]
        if query:
            sql += " AND (a.title LIKE ? OR a.tags LIKE ? OR a.uid LIKE ? OR a.short_name LIKE ?)"
            params += [f"%{query}%"] * 4
        with self._db() as db:
            rows = db.execute(f"{sql} ORDER BY a.created_at DESC LIMIT ?", [*params, limit]).fetchall()
        return [_load(Artifact, row) for row in rows]

    def blob(self, artifact: Artifact) -> Path:
        return self.dir / artifact.blob_path

    def create_artifact(self, owner: User, content: bytes, *, ext: str, mime_type: str, title: str,
                        description: str, short_name: str | None, tags: list[str], visibility: str) -> Artifact:
        uid, checksum, now = uuid.uuid4().hex, hashlib.sha256(content).hexdigest(), time.time()
        path = f"blobs/{checksum[:2]}/{checksum}.{ext}"
        try:
            with self._db() as db:
                db.execute(
                    "INSERT INTO artifacts (uid, short_name, title, description, mime_type, owner_id, tags,"
                    " visibility, blob_path, size_bytes, checksum, created_at, updated_at)"
                    " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (uid, short_name, title, description, mime_type, owner.id, json.dumps(tags),
                     visibility, path, len(content), checksum, now, now))
                (self.dir / path).parent.mkdir(parents=True, exist_ok=True)
                (self.dir / path).write_bytes(content)
        except sqlite3.IntegrityError:
            raise ValueError(f"short_name '{short_name}' is already taken.") from None
        return self.artifact(uid)

    def set_visibility(self, artifact: Artifact, visibility: str) -> None:
        with self._db() as db:
            db.execute("UPDATE artifacts SET visibility = ? WHERE uid = ?", (visibility, artifact.uid))

    def delete_artifact(self, artifact: Artifact) -> None:
        with self._db() as db:
            db.execute("DELETE FROM artifacts WHERE uid = ?", (artifact.uid,))
            # Identical uploads share one blob.
            if not db.execute("SELECT 1 FROM artifacts WHERE blob_path = ?", (artifact.blob_path,)).fetchone():
                self.blob(artifact).unlink(missing_ok=True)


store = Store(config.DATA_DIR)
