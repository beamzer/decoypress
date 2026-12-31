"""Storage: SQLite for analysis, events.jsonl for fail2ban and log shippers."""

from __future__ import annotations

import json
import logging
import logging.handlers
import secrets
import sqlite3
import time
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY,
    ts REAL NOT NULL,
    ip TEXT NOT NULL,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    query TEXT NOT NULL,
    status INTEGER NOT NULL,
    severity TEXT NOT NULL,
    tags TEXT NOT NULL,
    user_agent TEXT NOT NULL,
    headers TEXT NOT NULL,
    body BLOB,
    body_size INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS events_ip ON events(ip, ts);

CREATE TABLE IF NOT EXISTS event_tags (event_id INTEGER NOT NULL, ts REAL NOT NULL, tag TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS event_tags_tag ON event_tags(tag, ts);
CREATE INDEX IF NOT EXISTS event_tags_event ON event_tags(event_id);

CREATE TABLE IF NOT EXISTS credentials (
    id INTEGER PRIMARY KEY,
    event_id INTEGER,
    ts REAL NOT NULL,
    ip TEXT NOT NULL,
    username TEXT NOT NULL,
    password TEXT NOT NULL,
    source TEXT NOT NULL,
    accepted INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS credentials_ip ON credentials(ip, ts);
CREATE INDEX IF NOT EXISTS credentials_ts ON credentials(ts);

CREATE TABLE IF NOT EXISTS accepted (
    username TEXT NOT NULL,
    password TEXT NOT NULL,
    ip TEXT NOT NULL,
    ts REAL NOT NULL,
    PRIMARY KEY (username, password)
);

CREATE TABLE IF NOT EXISTS payloads (
    sha256 TEXT PRIMARY KEY,
    first_seen REAL NOT NULL,
    size INTEGER NOT NULL,
    stored_size INTEGER NOT NULL,
    listing TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sightings (
    sha256 TEXT NOT NULL,
    event_id INTEGER,
    ts REAL NOT NULL,
    ip TEXT NOT NULL,
    filename TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS sightings_sha ON sightings(sha256);
CREATE INDEX IF NOT EXISTS sightings_event ON sightings(event_id);

CREATE TABLE IF NOT EXISTS posts (
    id INTEGER PRIMARY KEY,
    event_id INTEGER NOT NULL,
    ts REAL NOT NULL,
    ip TEXT NOT NULL,
    source TEXT NOT NULL,
    title TEXT NOT NULL,
    content TEXT NOT NULL,
    size INTEGER NOT NULL,
    links TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS posts_ts ON posts(ts);
CREATE INDEX IF NOT EXISTS posts_ip ON posts(ip, ts);
CREATE INDEX IF NOT EXISTS posts_event ON posts(event_id);

CREATE TABLE IF NOT EXISTS planted (
    path TEXT PRIMARY KEY,
    ts REAL NOT NULL,
    ip TEXT NOT NULL,
    output TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS reports (ip TEXT NOT NULL, ts REAL NOT NULL, dry_run INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""


class Store:
    """One connection per process. The honeypot is the only writer of events."""

    def __init__(self, data_dir: Path, *, event_log: bool = False):
        self.dir = Path(data_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.payload_dir = self.dir / "payloads"
        self.db = sqlite3.connect(
            self.dir / "decoypress.db", timeout=10, isolation_level=None, check_same_thread=False
        )
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=NORMAL")
        self.db.executescript(SCHEMA)
        self.log = None
        if event_log:
            handler = logging.handlers.RotatingFileHandler(
                self.dir / "events.jsonl", maxBytes=50 * 1024 * 1024, backupCount=5, encoding="utf-8"
            )
            handler.setFormatter(logging.Formatter("%(message)s"))
            self.log = logging.getLogger(f"decoypress.events.{id(self)}")
            self.log.propagate = False
            self.log.setLevel(logging.INFO)
            self.log.addHandler(handler)

    def close(self) -> None:
        if self.log:
            for handler in list(self.log.handlers):
                handler.close()
                self.log.removeHandler(handler)
        self.db.close()

    @property
    def secret(self) -> bytes:
        self.db.execute(
            "INSERT OR IGNORE INTO meta VALUES ('secret', ?)", (secrets.token_hex(32),)
        )
        return bytes.fromhex(
            self.db.execute("SELECT value FROM meta WHERE key='secret'").fetchone()[0]
        )

    def save(self, hit, status: int) -> int:
        """Write one request with everything found in it, as a single transaction."""
        ts = hit.ts
        tags = sorted(hit.tags)
        with_tx = self.db
        with_tx.execute("BEGIN IMMEDIATE")
        try:
            event_id = with_tx.execute(
                "INSERT INTO events (ts, ip, method, path, query, status, severity, tags,"
                " user_agent, headers, body, body_size) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    ts,
                    hit.ip,
                    hit.method[:32],
                    hit.raw_path[:4096],
                    hit.raw_query[:8192],
                    status,
                    hit.severity,
                    json.dumps(tags),
                    hit.headers.get("user-agent", "")[:1024],
                    json.dumps(hit.header_list)[:32768],
                    hit.body[:65536] or None,
                    hit.body_size,
                ),
            ).lastrowid
            with_tx.executemany(
                "INSERT INTO event_tags VALUES (?,?,?)", [(event_id, ts, t) for t in tags]
            )
            with_tx.executemany(
                "UPDATE credentials SET event_id=? WHERE id=?",
                [(event_id, c) for c in hit.credential_ids],
            )
            with_tx.executemany(
                "INSERT INTO sightings VALUES (?,?,?,?,?)",
                [(sha, event_id, ts, hit.ip, name[:255]) for sha, name in hit.payloads],
            )
            self.add_posts(hit.posts, event_id, ts, hit.ip)
            with_tx.execute("COMMIT")
        except BaseException:
            with_tx.execute("ROLLBACK")
            raise
        if self.log:
            # Key order matters: the fail2ban filter anchors on the first three fields,
            # all of which are ours. json.dumps escapes newlines, so one event is one line.
            self.log.info(
                json.dumps(
                    {
                        "ts": round(ts, 3),
                        "ip": hit.ip,
                        "severity": hit.severity,
                        "method": hit.method[:32],
                        "path": hit.raw_path[:1024],
                        "query": hit.raw_query[:1024],
                        "status": status,
                        "tags": tags,
                        "user_agent": hit.headers.get("user-agent", "")[:512],
                        "payloads": [sha for sha, _ in hit.payloads],
                        "event_id": event_id,
                    },
                    separators=(",", ":"),
                )
            )
        return event_id

    def add_posts(self, posts, event_id: int, ts: float, ip: str) -> None:
        self.db.executemany(
            "INSERT INTO posts (event_id, ts, ip, source, title, content, size, links)"
            " VALUES (?,?,?,?,?,?,?,?)",
            [(event_id, ts, ip, p.source, p.title, p.content, p.size, json.dumps(p.links))
             for p in posts],
        )

    # Files that attackers "uploaded": only the path and a harmless output string.

    def plant(self, paths: dict[str, str], ip: str) -> None:
        now = time.time()
        self.db.executemany(
            "INSERT OR REPLACE INTO planted VALUES (?,?,?,?)",
            [(p[:1024], now, ip, out) for p, out in paths.items()],
        )

    def planted(self, path: str) -> str | None:
        row = self.db.execute("SELECT output FROM planted WHERE path=?", (path[:1024],)).fetchone()
        return row[0] if row else None

    def purge(self, days: int) -> int:
        """Delete everything older than the retention period. Returns removed events."""
        cutoff = time.time() - days * 86400
        n = self.db.execute("DELETE FROM events WHERE ts<?", (cutoff,)).rowcount
        for table in ("event_tags", "credentials", "accepted", "sightings", "posts", "planted",
                      "reports"):
            self.db.execute(f"DELETE FROM {table} WHERE ts<?", (cutoff,))
        orphans = self.db.execute(
            "SELECT sha256 FROM payloads WHERE first_seen<?"
            " AND sha256 NOT IN (SELECT sha256 FROM sightings)",
            (cutoff,),
        ).fetchall()
        for (sha,) in orphans:
            (self.payload_dir / sha[:2] / f"{sha}.gz").unlink(missing_ok=True)
            self.db.execute("DELETE FROM payloads WHERE sha256=?", (sha,))
        for old in self.dir.glob("events.jsonl.*"):
            if old.stat().st_mtime < cutoff:
                old.unlink(missing_ok=True)
        return n
