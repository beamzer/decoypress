"""Uploaded files: stored compressed and inert, inspected in memory, never executed."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import posixpath
import re
import time
import zipfile

MAX_ENTRIES = 2000

# "Did my upload work?" checks: a script that only prints a fixed text or an md5.
_ECHO = re.compile(
    rb"(?:echo|print|die|exit)\s*\(?\s*(md5\s*\(\s*)?(?:'([^'\\]{1,64})'|\"([^\"\\$]{1,64})\"|(\d{1,20}))"
)
# What we are willing to print back. Too little for links, markup or a phishing page.
_SAFE_OUTPUT = re.compile(r"[A-Za-z0-9 _.:+=-]{1,64}")
_HEADER = re.compile(rb"^[ \t/*#@]*(Plugin Name|Theme Name|Version):(.*)$", re.M | re.I)


class Vault:
    def __init__(self, store, quota: int):
        self.store = store
        self.quota = quota

    def put(self, data: bytes) -> str:
        """Record a payload and return its SHA-256. Above the quota only metadata is kept."""
        sha = hashlib.sha256(data).hexdigest()
        db = self.store.db
        if db.execute("SELECT 1 FROM payloads WHERE sha256=?", (sha,)).fetchone():
            return sha
        packed = gzip.compress(data, mtime=0)
        used = db.execute("SELECT COALESCE(SUM(stored_size),0) FROM payloads").fetchone()[0]
        stored = 0
        if used + len(packed) <= self.quota:
            target = self.store.payload_dir / sha[:2] / f"{sha}.gz"
            target.parent.mkdir(parents=True, exist_ok=True)
            tmp = target.with_suffix(".tmp")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
            with os.fdopen(fd, "wb") as f:
                f.write(packed)
            tmp.replace(target)
            stored = len(packed)
        db.execute(
            "INSERT OR IGNORE INTO payloads VALUES (?,?,?,?,?)",
            (sha, time.time(), len(data), stored, json.dumps(zip_names(data)[:200])),
        )
        return sha

    def preview(self, sha: str, limit: int = 65536) -> bytes | None:
        """The first bytes of a stored payload, for display as text."""
        if not re.fullmatch(r"[0-9a-f]{64}", sha):
            return None
        try:
            with gzip.open(self.store.payload_dir / sha[:2] / f"{sha}.gz") as f:
                return f.read(limit)
        except OSError:
            return None


def zip_names(data: bytes) -> list[str]:
    """Names in a zip archive. Reads the directory only; nothing is unpacked."""
    if not data.startswith(b"PK"):
        return []
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            return [i.filename for i in z.infolist()[:MAX_ENTRIES] if not i.is_dir()]
    except Exception:  # hostile archives can fail in many ways
        return []


def clean_path(name: str) -> str | None:
    """A relative path without tricks, or None. It only ever becomes a database key."""
    name = posixpath.normpath(name.replace("\\", "/").replace("\0", "")).lstrip("/")
    if name in ("", ".") or name.startswith(".."):
        return None
    return name


def fake_output(source: bytes) -> str:
    """What a trivial upload test would print, or an empty string.

    This is pattern matching on text; the code itself is never run.
    """
    m = _ECHO.search(source[:4096])
    if m:
        text = next(g for g in m.groups()[1:] if g is not None)
        if m.group(1):
            return hashlib.md5(text, usedforsecurity=False).hexdigest()
        out = text.decode("latin-1")
    elif b"<" not in source and len(source) <= 64:
        out = source.decode("latin-1").strip()
    else:
        return ""
    return out if _SAFE_OUTPUT.fullmatch(out) else ""


def inspect_package(data: bytes, filename: str) -> dict:
    """Read just enough of a plugin/theme zip to fake its installation."""
    info = {"name": "", "version": "", "main": "", "files": {}}
    stem = re.sub(r"[^A-Za-z0-9._-]", "-", filename.rsplit(".", 1)[0])[:80] or "package"
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            entries = [i for i in z.infolist()[:MAX_ENTRIES] if not i.is_dir()]
            paths = [clean_path(i.filename) for i in entries]
            roots = {p.split("/", 1)[0] for p in paths if p and "/" in p}
            flat = any(p and "/" not in p for p in paths) or len(roots) != 1
            budget = 200
            for entry, path in zip(entries, paths):
                if not path:
                    continue
                full = f"{stem}/{path}" if flat else path
                head = b""
                if budget and path.lower().endswith((".php", ".css", ".txt", ".html", ".phtml")):
                    budget -= 1
                    try:
                        with z.open(entry) as f:
                            head = f.read(8192)  # bounded, so a zip bomb stays small
                    except Exception:
                        head = b""
                info["files"][full] = fake_output(head)
                if not info["name"] and head and full.count("/") == 1:
                    found = {k.lower(): v.strip(b" */\r\t") for k, v in _HEADER.findall(head)}
                    name = found.get(b"plugin name") or found.get(b"theme name")
                    if name:
                        info["name"] = name.decode("utf-8", "replace")[:100]
                        info["version"] = found.get(b"version", b"").decode("utf-8", "replace")[:20]
                        info["main"] = full
    except Exception:
        pass
    return info
