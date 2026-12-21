"""Everything FileShield knows, in one SQLite file kept outside the watched folder: the baseline (path, size,
modified time, SHA-256), the event history and the alerts. Events and alerts are only ever added to."""
from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone

SCHEMA = [
    "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS files (path TEXT PRIMARY KEY, size INTEGER NOT NULL, mtime REAL NOT NULL, sha256 TEXT NOT NULL, entropy REAL NOT NULL, seen TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS baseline (path TEXT PRIMARY KEY, size INTEGER NOT NULL, mtime REAL NOT NULL, sha256 TEXT NOT NULL, entropy REAL NOT NULL)",
    "CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, at TEXT NOT NULL, kind TEXT NOT NULL, path TEXT NOT NULL, old_path TEXT, size INTEGER, sha256 TEXT, entropy REAL, before_entropy REAL)",
    "CREATE TABLE IF NOT EXISTS alerts (id INTEGER PRIMARY KEY, at TEXT NOT NULL, rule TEXT NOT NULL, severity TEXT NOT NULL, title TEXT NOT NULL, detail TEXT NOT NULL, paths TEXT NOT NULL, acknowledged TEXT)",
]


def iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Store:
    def __init__(self, path: str):
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.Lock()
        with self.lock, self.db:
            for s in SCHEMA:
                self.db.execute(s)

    def q(self, sql: str, *args) -> list[dict]:
        with self.lock:
            return [dict(r) for r in self.db.execute(sql, args)]

    def run(self, sql: str, *args) -> None:
        with self.lock, self.db:
            self.db.execute(sql, args)

    def many(self, sql: str, rows: list[tuple]) -> None:
        with self.lock, self.db:
            self.db.executemany(sql, rows)

    def meta(self, key: str, default=None):
        r = self.q("SELECT value FROM meta WHERE key = ?", key)
        return json.loads(r[0]["value"]) if r else default

    def set_meta(self, key: str, value) -> None:
        self.run("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", key, json.dumps(value))

    def event(self, kind: str, path: str, old_path: str | None = None, info: dict | None = None, before: dict | None = None, at: str | None = None) -> None:
        info = info or {}
        self.run("INSERT INTO events (at, kind, path, old_path, size, sha256, entropy, before_entropy) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                 at or iso(), kind, path, old_path, info.get("size"), info.get("sha256"), info.get("entropy"), (before or {}).get("entropy"))

    def alert(self, rule: str, severity: str, title: str, detail: str, paths: list[str]) -> int:
        with self.lock, self.db:
            cur = self.db.execute("INSERT INTO alerts (at, rule, severity, title, detail, paths) VALUES (?, ?, ?, ?, ?, ?)",
                                  (iso(), rule, severity, title, detail, json.dumps(paths[:50])))
            return cur.lastrowid
