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
    visibility  TEXT NOT NULL DEFAULT 'private',
    blob_path   TEXT NOT NULL,
    size_bytes  INTEGER NOT NULL,
    checksum    TEXT NOT NULL,
    created_at  REAL NOT NULL,
    updated_at  REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS versions (
    artifact_id INTEGER NOT NULL REFERENCES artifacts(id),
    version     INTEGER NOT NULL,
    blob_path   TEXT NOT NULL,
    size_bytes  INTEGER NOT NULL,
    checksum    TEXT NOT NULL,
    created_at  REAL NOT NULL,
    PRIMARY KEY (artifact_id, version)
);
CREATE TABLE IF NOT EXISTS comments (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    artifact_id INTEGER NOT NULL REFERENCES artifacts(id),
    version     INTEGER NOT NULL,
    author_id   INTEGER NOT NULL REFERENCES users(id),
    quote       TEXT NOT NULL,
    body        TEXT NOT NULL,
    created_at  REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_artifacts_owner ON artifacts(owner_id);
CREATE INDEX IF NOT EXISTS idx_artifacts_created ON artifacts(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_comments_artifact ON comments(artifact_id, version);
"""
SELECT = "SELECT a.*, u.username AS owner FROM artifacts a JOIN users u ON u.id = a.owner_id"
COMMENT_SELECT = ("SELECT c.id, c.version, u.username AS author, c.quote, c.body, c.created_at"
                  " FROM comments c JOIN users u ON u.id = c.author_id")


@dataclass
class User:
    id: int
    username: str
    display_name: str | None


@dataclass
class Comment:
    id: int
    version: int
    author: str
    quote: str
    body: str
    created_at: float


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
    version: int = 1
    versions: int = 0

    def visible_to(self, user: User | None) -> bool:
        return self.visibility == "public" or (user is not None and user.id == self.owner_id)

    def payload(self, base: str) -> dict:
        data = {k: v for k, v in vars(self).items() if k not in ("owner_id", "blob_path")}
        return data | {"url": f"{base}/a/{self.uid}",
                       "short_url": f"{base}/{self.short_name}" if self.short_name else None}


def _load(cls, row: sqlite3.Row | None):
    if not row:
        return None
    keys = set(row.keys())
    return cls(**{k: json.loads(row[k]) if k == "tags" else row[k] for k in cls.__annotations__ if k in keys})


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

    def _versions(self, uids: list[str]) -> dict[str, tuple[int, int]]:
        """(count, highest version) per artifact uid."""
        counts = {}
        if uids:
            with self._db() as db:
                rows = db.execute(
                    "SELECT a.uid, COUNT(v.version), MAX(v.version) FROM artifacts a LEFT JOIN versions v"
                    " ON v.artifact_id = a.id WHERE a.uid IN (SELECT value FROM json_each(?))"
                    " GROUP BY a.uid", (json.dumps(uids),)).fetchall()
                counts = {row[0]: (row[1], row[2]) for row in rows}
        return {uid: counts.get(uid, (0, 0)) for uid in uids}

    def artifact(self, uid: str) -> Artifact | None:
        artifact = self._one(Artifact, f"{SELECT} WHERE a.uid = ?", uid)
        if artifact:
            self._overlay([artifact])
        return artifact

    def artifact_by_slug(self, slug: str) -> Artifact | None:
        artifact = self._one(Artifact, f"{SELECT} WHERE a.short_name = ?", slug.lower())
        if artifact:
            self._overlay([artifact])
        return artifact

    def list_artifacts(self, viewer: User, query: str = "", mine: bool = False, limit: int = 200) -> list[Artifact]:
        sql, params = f"{SELECT} WHERE (a.owner_id = ? OR (a.visibility = 'public' AND ?))", [viewer.id, not mine]
        if query:
            sql += " AND (a.title LIKE ? OR a.tags LIKE ? OR a.uid LIKE ? OR a.short_name LIKE ?)"
            params += [f"%{query}%"] * 4
        with self._db() as db:
            rows = db.execute(f"{sql} ORDER BY a.created_at DESC LIMIT ?", [*params, limit]).fetchall()
        artifacts = [_load(Artifact, row) for row in rows]
        self._overlay(artifacts)
        return artifacts

    def _overlay(self, artifacts: list[Artifact]) -> None:
        # `a.*` has no version columns; fill them from the versions table.
        counts = self._versions([a.uid for a in artifacts])
        for a in artifacts:
            count, highest = counts[a.uid]
            a.versions, a.version = count, (highest or 0) + 1

    def blob(self, artifact: Artifact) -> Path:
        return self.dir / artifact.blob_path

    @staticmethod
    def _blob_path(checksum: str, ext: str) -> str:
        return f"blobs/{checksum[:2]}/{checksum}.{ext}"

    def create_artifact(self, owner: User, content: bytes, *, ext: str, mime_type: str, title: str,
                        description: str, short_name: str | None, tags: list[str], visibility: str) -> Artifact:
        uid, checksum, now = uuid.uuid4().hex, hashlib.sha256(content).hexdigest(), time.time()
        path = self._blob_path(checksum, ext)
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

    def update_artifact(self, artifact: Artifact, fields: dict, content: bytes | None = None) -> Artifact:
        now = time.time()
        assigns, params = ["updated_at = ?"], [now]
        for column, value in fields.items():
            assigns.append(f"{column} = ?")
            params.append(value if column != "tags" else json.dumps(value))
        new_blob = None
        if content is not None:
            checksum = hashlib.sha256(content).hexdigest()
            if checksum != artifact.checksum:  # identical bytes: no new version
                ext = Path(artifact.blob_path).suffix.lstrip(".")
                new_blob = self._blob_path(checksum, ext), len(content), checksum
        params.append(artifact.uid)
        try:
            with self._db() as db:
                db.execute(f"UPDATE artifacts SET {', '.join(assigns)} WHERE uid = ?", params)
                if new_blob:
                    # Snapshot the old blob; the row already points at the new one.
                    db.execute(
                        "INSERT INTO versions (artifact_id, version, blob_path, size_bytes, checksum, created_at)"
                        " VALUES ((SELECT id FROM artifacts WHERE uid = ?),"
                        " (SELECT COALESCE(MAX(version), 0) + 1 FROM versions WHERE artifact_id ="
                        " (SELECT id FROM artifacts WHERE uid = ?)), ?, ?, ?, ?)",
                        (artifact.uid, artifact.uid, artifact.blob_path, artifact.size_bytes, artifact.checksum, now))
                    path = self.dir / new_blob[0]
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(content)
                    db.execute("UPDATE artifacts SET blob_path = ?, size_bytes = ?, checksum = ? WHERE uid = ?",
                               (new_blob[0], *new_blob[1:], artifact.uid))
        except sqlite3.IntegrityError:
            raise ValueError(f"short_name '{fields.get('short_name')}' is already taken.") from None
        return self.artifact(artifact.uid)

    def versions(self, artifact: Artifact) -> list[dict]:
        """Archived snapshots, oldest first; the current content is not among them."""
        with self._db() as db:
            return [dict(r) for r in db.execute(
                "SELECT version, size_bytes, checksum, created_at FROM versions WHERE artifact_id ="
                " (SELECT id FROM artifacts WHERE uid = ?) ORDER BY version", (artifact.uid,))]

    def version_blob(self, artifact: Artifact, version: int) -> Path | None:
        with self._db() as db:
            row = db.execute(
                "SELECT blob_path FROM versions WHERE artifact_id = (SELECT id FROM artifacts WHERE uid = ?)"
                " AND version = ?", (artifact.uid, version)).fetchone()
        return self.dir / row["blob_path"] if row else None

    def add_comment(self, artifact: Artifact, author: User, version: int, quote: str, body: str) -> Comment:
        now = time.time()
        with self._db() as db:
            comment_id = db.execute(
                "INSERT INTO comments (artifact_id, version, author_id, quote, body, created_at)"
                " VALUES ((SELECT id FROM artifacts WHERE uid = ?), ?, ?, ?, ?, ?)",
                (artifact.uid, version, author.id, quote, body, now)).lastrowid
            row = db.execute(f"{COMMENT_SELECT} WHERE c.id = ?", (comment_id,)).fetchone()
        return _load(Comment, row)

    def list_comments(self, artifact: Artifact) -> list[Comment]:
        with self._db() as db:
            rows = db.execute(
                f"{COMMENT_SELECT} WHERE c.artifact_id = (SELECT id FROM artifacts WHERE uid = ?)"
                " ORDER BY c.created_at, c.id", (artifact.uid,)).fetchall()
        return [_load(Comment, row) for row in rows]

    def delete_artifact(self, artifact: Artifact) -> None:
        with self._db() as db:
            row = db.execute("SELECT id FROM artifacts WHERE uid = ?", (artifact.uid,)).fetchone()
            snapshots = row and [r[0] for r in db.execute("SELECT blob_path FROM versions WHERE artifact_id = ?",
                                                          (row["id"],))]
            db.execute("DELETE FROM artifacts WHERE uid = ?", (artifact.uid,))
            if row:
                db.execute("DELETE FROM versions WHERE artifact_id = ?", (row["id"],))
                db.execute("DELETE FROM comments WHERE artifact_id = ?", (row["id"],))
            # Identical uploads share one blob; archived snapshots too.
            for path in {artifact.blob_path, *(snapshots or ())}:
                if not db.execute("SELECT 1 FROM artifacts WHERE blob_path = ?", (path,)).fetchone():
                    (self.dir / path).unlink(missing_ok=True)

    def delete_comments(self, artifact: Artifact) -> None:
        with self._db() as db:
            db.execute("DELETE FROM comments WHERE artifact_id = (SELECT id FROM artifacts WHERE uid = ?)",
                       (artifact.uid,))


store = Store(config.DATA_DIR)
