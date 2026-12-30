"""Configuration: a TOML file on top of built-in defaults."""

from __future__ import annotations

import hashlib
import ipaddress
import os
import tomllib
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path


@dataclass
class User:
    id: int
    login: str
    name: str

    @property
    def slug(self) -> str:
        return "".join(c if c.isalnum() else "-" for c in self.login.lower()).strip("-")


@dataclass
class Post:
    id: int
    date: datetime
    title: str
    slug: str
    body: list[str]

    @property
    def path(self) -> str:
        return f"/{self.date:%Y/%m/%d}/{self.slug}/"


DEFAULT_POSTS = [
    {
        "date": "2025-05-18T09:12:44",
        "title": "Restoring an old workbench",
        "slug": "restoring-an-old-workbench",
        "body": [
            "The bench had been in the barn for at least thirty years. One leg was shorter "
            "than the others and the top had more holes than wood.",
            "A new top from reclaimed beech, two evenings of sanding and a coat of oil "
            "later, it is back in daily use.",
        ],
    },
    {
        "date": "2025-03-02T14:40:10",
        "title": "Hello world!",
        "slug": "hello-world",
        "body": [
            "Welcome to WordPress. This is your first post. Edit or delete it, then start writing!"
        ],
    },
]
DEFAULT_PLUGINS = {
    "akismet": "5.3.7",
    "contact-form-7": "5.7.1",
    "elementor": "3.18.2",
    "wp-file-manager": "6.0",
}


@dataclass
class Config:
    data_dir: Path = Path("data")
    assets_dir: Path = Path("assets")

    url: str = "http://localhost:8080"
    title: str = "Notes from the Workshop"
    tagline: str = "Projects, repairs and other experiments"
    server: str = "nginx"
    php_version: str = "8.1.27"
    users: list[User] = field(default_factory=lambda: [User(1, "admin", "admin")])
    plugins: dict[str, str] = field(default_factory=lambda: dict(DEFAULT_PLUGINS))
    posts: list[Post] = field(default_factory=lambda: _posts(DEFAULT_POSTS))

    allow_success: bool = True
    min_attempts: int = 4
    max_attempts: int = 15
    distributed_after: int = 200

    max_body: int = 10 * 1024 * 1024
    payload_quota: int = 2048 * 1024 * 1024
    retention_days: int = 90

    allow_networks: list = field(
        default_factory=lambda: [ipaddress.ip_network(n) for n in ("127.0.0.0/8", "::1/128")]
    )
    block_min_events: int = 10
    block_days: int = 7
    abuse_dry_run: bool = True
    abuse_min_events: int = 3

    @property
    def cookie_hash(self) -> str:
        # WordPress derives its cookie names from the site URL in the same way.
        return hashlib.md5(self.url.encode(), usedforsecurity=False).hexdigest()

    @property
    def secure(self) -> bool:
        return self.url.startswith("https://")

    def user(self, login: str) -> User | None:
        return next((u for u in self.users if u.login.lower() == login.strip().lower()), None)

    def allowlisted(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return True
        return any(addr in net for net in self.allow_networks)


def plugin_name(slug: str) -> str:
    return " ".join("WP" if w == "wp" else w.capitalize() for w in slug.split("-"))


def _posts(raw: list[dict]) -> list[Post]:
    posts = []
    # Oldest post gets the lowest ID, as in a real install; newest is listed first.
    for n, p in enumerate(sorted(raw, key=lambda p: str(p["date"]))):
        date = p["date"]
        if not isinstance(date, datetime):
            date = datetime.fromisoformat(date)
        body = [p["body"]] if isinstance(p["body"], str) else list(p["body"])
        posts.append(Post(1 if n == 0 else 5 + n * 7, date, p["title"], p["slug"], body))
    return posts[::-1]


def load(path: str | os.PathLike | None = None) -> Config:
    path = path or os.environ.get("DECOYPRESS_CONFIG")
    raw: dict = {}
    if path:
        with open(path, "rb") as f:
            raw = tomllib.load(f)

    known = {"site", "login", "limits", "allowlist", "blocklist", "abuseipdb"}
    if unknown := set(raw) - known:
        raise ValueError(f"unknown section(s) in config: {', '.join(sorted(unknown))}")

    cfg = Config(
        data_dir=Path(os.environ.get("DECOYPRESS_DATA", "data")),
        assets_dir=Path(os.environ.get("DECOYPRESS_ASSETS", "assets")),
    )
    site = raw.get("site", {})
    for key in ("title", "tagline", "server", "php_version"):
        setattr(cfg, key, site.get(key, getattr(cfg, key)))
    cfg.url = site.get("url", cfg.url).rstrip("/")
    if not cfg.url.startswith(("http://", "https://")):
        raise ValueError("site.url must start with http:// or https://")
    if "users" in site:
        cfg.users = [
            User(n, u["login"], u.get("name", u["login"])) for n, u in enumerate(site["users"], 1)
        ]
    if not cfg.users:
        raise ValueError("site.users needs at least one fake user")
    cfg.plugins = dict(site.get("plugins", cfg.plugins))
    if "posts" in site:
        cfg.posts = _posts(site["posts"])

    login = raw.get("login", {})
    for key in ("allow_success", "min_attempts", "max_attempts", "distributed_after"):
        setattr(cfg, key, login.get(key, getattr(cfg, key)))
    if not 1 <= cfg.min_attempts <= cfg.max_attempts:
        raise ValueError("login: need 1 <= min_attempts <= max_attempts")

    limits = raw.get("limits", {})
    mb = 1024 * 1024
    cfg.max_body = int(limits.get("max_body_mb", cfg.max_body / mb) * mb)
    cfg.payload_quota = int(limits.get("payload_quota_mb", cfg.payload_quota / mb) * mb)
    cfg.retention_days = int(limits.get("retention_days", cfg.retention_days))

    if "networks" in raw.get("allowlist", {}):
        cfg.allow_networks = [
            ipaddress.ip_network(n, strict=False) for n in raw["allowlist"]["networks"]
        ]
    block = raw.get("blocklist", {})
    cfg.block_min_events = int(block.get("min_events", cfg.block_min_events))
    cfg.block_days = int(block.get("days", cfg.block_days))
    abuse = raw.get("abuseipdb", {})
    cfg.abuse_dry_run = bool(abuse.get("dry_run", cfg.abuse_dry_run))
    cfg.abuse_min_events = int(abuse.get("min_events", cfg.abuse_min_events))
    return cfg
