"""Fake authentication: decides who gets in, and issues WordPress-style cookies."""

from __future__ import annotations

import hashlib
import hmac
import time
from urllib.parse import quote, unquote

from .config import Config, User


class Auth:
    def __init__(self, cfg: Config, store):
        self.cfg = cfg
        self.db = store.db
        self.secret = store.secret

    def _mac(self, *parts: object) -> str:
        msg = "|".join(map(str, parts)).encode("utf-8", "replace")
        return hmac.new(self.secret, msg, hashlib.sha256).hexdigest()

    def threshold(self, ip: str) -> int:
        """Attempts this address needs. Fixed per address, so it can't be probed as random."""
        spread = self.cfg.max_attempts - self.cfg.min_attempts + 1
        return self.cfg.min_attempts + int(self._mac("threshold", ip)[:8], 16) % spread

    def attempt(self, hit, username: str, password: str, source: str) -> User | None:
        """Record a login attempt and decide whether it "works"."""
        username, password = username[:255], password[:1024]
        user = self.cfg.user(username)
        ok = bool(user and password.strip()) and self._accept(hit.ip, user.login, password)
        cur = self.db.execute(
            "INSERT INTO credentials (ts, ip, username, password, source, accepted)"
            " VALUES (?,?,?,?,?,?)",
            (hit.ts, hit.ip, username, password, source, int(ok)),
        )
        hit.credential_ids.append(cur.lastrowid)
        hit.tag("login-attempt", "attack")
        if ok:
            hit.tag("login-success", "attack")
        return user if ok else None

    def record(self, hit, username: str, password: str, source: str) -> None:
        """Log an attempt that WordPress itself would refuse without checking it."""
        cur = self.db.execute(
            "INSERT INTO credentials (ts, ip, username, password, source, accepted)"
            " VALUES (?,?,?,?,?,0)",
            (hit.ts, hit.ip, username[:255], password[:1024], source),
        )
        hit.credential_ids.append(cur.lastrowid)
        hit.tag("login-attempt", "attack")

    def _accept(self, ip: str, login: str, password: str) -> bool:
        if not self.cfg.allow_success:
            return False
        q = self.db.execute
        # An accepted pair keeps working from every address: bots verify from elsewhere.
        if q(
            "SELECT 1 FROM accepted WHERE username=? AND password=?", (login, password)
        ).fetchone():
            return True
        # A real account has one password, so an address only ever finds one.
        if q("SELECT 1 FROM accepted WHERE ip=? AND username=?", (ip, login)).fetchone():
            return False
        # LIMIT keeps both counts cheap, however large the table grows.
        need = self.threshold(ip)
        tried = q(
            "SELECT COUNT(*) FROM (SELECT 1 FROM credentials WHERE ip=? LIMIT ?)", (ip, need)
        ).fetchone()[0]
        if tried + 1 < need:
            last = q("SELECT COALESCE(MAX(ts),0) FROM accepted").fetchone()[0]
            total = self.cfg.distributed_after
            failed = q(
                "SELECT COUNT(*) FROM (SELECT 1 FROM credentials WHERE ts>? LIMIT ?)", (last, total)
            ).fetchone()[0]
            if failed < total:
                return False
        q("INSERT OR IGNORE INTO accepted VALUES (?,?,?,?)", (login, password, ip, time.time()))
        return True

    # Sessions: the same user|expiry|token|hmac layout that WordPress uses.

    def cookies(self, user: User, remember: bool = False) -> list[tuple[str, str, str]]:
        """(name, value, path) for each cookie WordPress sets at login."""
        expiry = int(time.time()) + (14 if remember else 2) * 86400
        token = self._mac("token", user.login, expiry)[:43]
        h = self.cfg.cookie_hash

        def value(scheme: str) -> str:
            mac = self._mac(scheme, user.login, expiry, token)
            return quote(f"{user.login}|{expiry}|{token}|{mac}", safe="")

        auth = "wordpress_sec_" if self.cfg.secure else "wordpress_"
        return [
            (auth + h, value("auth"), "/wp-content/plugins"),
            (auth + h, value("auth"), "/wp-admin"),
            ("wordpress_logged_in_" + h, value("logged_in"), "/"),
        ]

    def session(self, cookies: dict[str, str]) -> User | None:
        h = self.cfg.cookie_hash
        for name, scheme in (
            ("wordpress_logged_in_" + h, "logged_in"),
            ("wordpress_sec_" + h, "auth"),
            ("wordpress_" + h, "auth"),
        ):
            parts = unquote(cookies.get(name, "")).split("|")
            if len(parts) != 4:
                continue
            login, expiry, token, mac = parts
            good = self._mac(scheme, login, expiry, token)
            if hmac.compare_digest(good.encode(), mac.encode("utf-8", "replace")):
                if expiry.isdigit() and int(expiry) > time.time():
                    return self.cfg.user(login)
        return None

    def nonce(self, action: str) -> str:
        return self._mac("nonce", action, int(time.time() // 43200))[:10]
