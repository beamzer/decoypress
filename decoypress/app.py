"""The honeypot application: read, classify, answer, record."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import mimetypes
from datetime import datetime, timezone
from pathlib import Path

import jinja2
from starlette.applications import Starlette
from starlette.requests import ClientDisconnect, Request
from starlette.responses import Response

from . import THEME, THEME_VERSION, WP_VERSION, posts
from .auth import Auth
from .classify import classify, load_rules
from .config import Config, plugin_name
from .hit import Hit, client_ip
from .payloads import Vault, clean_path, fake_output
from .routes import admin, login, public, rest, xmlrpc
from .store import Store

log = logging.getLogger("decoypress")

NOCACHE = {
    "Expires": "Wed, 11 Jan 1984 05:00:00 GMT",
    "Cache-Control": "no-cache, must-revalidate, max-age=0, no-store, private",
}


class Honeypot:
    def __init__(self, cfg: Config, *, event_log: bool = True):
        self.cfg = cfg
        self.store = Store(cfg.data_dir, event_log=event_log)
        self.vault = Vault(self.store, cfg.payload_quota)
        self.auth = Auth(cfg, self.store)
        self.rules = load_rules()
        self.assets = Path(cfg.assets_dir).resolve()
        self.templates = jinja2.Environment(
            loader=jinja2.PackageLoader("decoypress"),
            autoescape=True,
            trim_blocks=True,
            lstrip_blocks=True,
        )
        self.templates.globals.update(
            cfg=cfg,
            site=cfg,
            wp_version=WP_VERSION,
            theme=THEME,
            theme_version=THEME_VERSION,
            theme_url=f"{cfg.url}/wp-content/themes/{THEME}",
            nonce=self.auth.nonce,
            plugin_name=plugin_name,
        )

    # --- Request cycle ---------------------------------------------------------------

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return
        request = Request(scope, receive)
        body, size, too_large = bytearray(), 0, False
        try:
            async for chunk in request.stream():
                size += len(chunk)
                if size > self.cfg.max_body:
                    too_large = True
                    break
                body += chunk
        except ClientDisconnect:
            pass  # still worth recording
        headers = [(k.decode("latin-1"), v.decode("latin-1")) for k, v in scope["headers"]]
        lookup = {k.lower(): v for k, v in headers}
        hit = Hit(
            ip=client_ip(
                lookup.get("x-real-ip", ""), scope["client"][0] if scope.get("client") else ""
            ),
            method=scope["method"],
            raw_path=(scope.get("raw_path") or scope["path"].encode()).decode("latin-1"),
            raw_query=scope["query_string"].decode("latin-1"),
            header_list=[(k, v) for k, v in headers if k.lower() not in _PROXY_HEADERS],
            body=bytes(body),
            body_size=size,
            too_large=too_large,
        )
        response = self.handle(hit)

        async def send_like_php(message):
            # Starlette lowercases header names; a real PHP site doesn't.
            if message["type"] == "http.response.start":
                message["headers"] = [(_CASE.get(k, k.title()), v) for k, v in message["headers"]]
            await send(message)

        await response(scope, receive, send_like_php)

    def handle(self, hit: Hit) -> Response:
        try:
            response = self._respond(hit)
        except Exception:
            log.exception("error while answering %s", hit.method)
            hit.tag("internal-error")
            response = self.die(
                "<p>There has been a critical error on this website.</p><p><a "
                'href="https://wordpress.org/documentation/article/faq-troubleshooting/">'
                "Learn more about troubleshooting WordPress.</a></p>",
                500,
            )
        if "post-login-activity" in hit.tags:
            try:
                hit.posts = posts.extract(hit)
            except Exception:  # the request itself must still be recorded
                log.exception("could not read a post")
        try:
            self.store.save(hit, response.status_code)
        except Exception:
            log.exception("could not record a request")
        return response

    def _respond(self, hit: Hit) -> Response:
        matched = classify(hit, self.rules)
        self._capture(hit)
        if hit.too_large:
            hit.tag("oversized-body", "probe")
            return self.server_error_page(413, "Request Entity Too Large")
        if hit.method not in ("GET", "HEAD", "POST", "OPTIONS"):
            hit.tag("unusual-method", "attack" if hit.method in ("PUT", "DELETE") else "probe")
            if not hit.path.startswith("/wp-json"):
                return self.server_error_page(405, "Not Allowed")
        for rule in matched:
            if rule.respond and rule.plugin in self.cfg.plugins:
                return self._rule_response(rule, hit)
        planted = self.store.planted(hit.path)
        if planted is not None:
            hit.tag("webshell-access", "attack")
            return self.page(planted)
        for module in (login, xmlrpc, rest, admin, public):
            if (response := module.route(self, hit)) is not None:
                return response
        return public.not_found(self, hit)

    def _capture(self, hit: Hit) -> None:
        for _, filename, content in hit.files:
            hit.tag("file-upload", "attack")
            if content:
                self.keep(hit, content, filename)
        if not hit.files and (len(hit.body) > 65536 or b"<?php" in hit.body):
            self.keep(hit, hit.body, "request-body")

    def keep(self, hit: Hit, data: bytes, filename: str) -> str:
        sha = self.vault.put(data)
        hit.payloads.append((sha, filename))
        return sha

    def _rule_response(self, rule, hit: Hit) -> Response:
        r = rule.respond
        body = r.get("empty", "")
        if hit.files:
            _, filename, content = hit.files[0]
            name = (clean_path(filename) or "file").rsplit("/", 1)[-1]
            path = (rule.drop or "/wp-content/uploads/") + name
            self.store.plant({path: fake_output(content)}, hit.ip)
            esc = lambda s: json.dumps(s)[1:-1].replace("/", "\\/")  # noqa: E731
            body = r["body"].replace("{filename}", esc(name)).replace("{url}", esc(self.cfg.url + path))
        return self.page(body, r.get("status", 200), ctype=r.get("type", "text/html; charset=UTF-8"))

    # --- Response helpers --------------------------------------------------------------

    def page(self, body: str | bytes, status: int = 200, *, ctype="text/html; charset=UTF-8",
             nocache=False, headers: dict | None = None) -> Response:
        h = {"Content-Type": ctype, "X-Powered-By": f"PHP/{self.cfg.php_version}"}
        if nocache:
            h |= NOCACHE
        return Response(body, status, headers=h | (headers or {}))

    def render(self, template: str, status: int = 200, *, nocache=False, headers=None, **ctx):
        html = self.templates.get_template(template).render(**ctx)
        return self.page(html, status, nocache=nocache, headers=headers)

    def redirect(self, location: str, status: int = 302, *, nocache=True) -> Response:
        if location.startswith("/"):
            location = self.cfg.url + location
        location = "".join(c for c in location if " " < c < "\x7f")
        return self.page(b"", status, nocache=nocache,
                         headers={"X-Redirect-By": "WordPress", "Location": location})

    def die(self, message: str, status: int = 500, title: str = "WordPress &rsaquo; Error"):
        """The plain WordPress error page. `message` is trusted HTML from our own code."""
        return self.render("die.html", status, nocache=True, message=message, title=title)

    def server_error_page(self, status: int, reason: str) -> Response:
        """An error that the web server, not WordPress, would show."""
        if self.cfg.server.lower() == "apache":
            body = (
                '<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">\n<html><head>\n'
                f"<title>{status} {reason}</title>\n</head><body>\n<h1>{reason}</h1>\n"
                "<p>You don't have permission to access this resource.</p>\n</body></html>\n"
                if status == 403 else
                '<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">\n<html><head>\n'
                f"<title>{status} {reason}</title>\n</head><body>\n<h1>{reason}</h1>\n</body></html>\n"
            )
            return Response(body, status, {"Content-Type": "text/html; charset=iso-8859-1"})
        body = (
            f"<html>\r\n<head><title>{status} {reason}</title></head>\r\n<body>\r\n"
            f"<center><h1>{status} {reason}</h1></center>\r\n<hr><center>nginx</center>\r\n"
            "</body>\r\n</html>\r\n"
        )
        return Response(body, status, {"Content-Type": "text/html"})

    def asset(self, path: str, base: Path | None = None) -> Response | None:
        """A static file from the official WordPress release (or from `base`), if we have it."""
        base = base or self.assets
        try:
            target = (base / path.lstrip("/")).resolve()
            if not target.is_relative_to(base) or not target.is_file():
                return None
        except (OSError, ValueError):  # null bytes, absurdly long names
            return None
        ctype = _TYPES.get(target.suffix) or mimetypes.guess_type(target.name)[0]
        stat = target.stat()
        modified = datetime.fromtimestamp(stat.st_mtime, timezone.utc)
        return Response(
            target.read_bytes(),
            headers={
                "Content-Type": ctype or "application/octet-stream",
                "Last-Modified": f"{modified:%a, %d %b %Y %H:%M:%S} GMT",
                "ETag": f'"{int(stat.st_mtime):x}-{stat.st_size:x}"',
                "Accept-Ranges": "bytes",
            },
        )


_PROXY_HEADERS = {"x-real-ip", "x-forwarded-proto"}
_CASE = {b"etag": b"ETag", b"x-wp-total": b"X-WP-Total", b"x-wp-totalpages": b"X-WP-TotalPages"}
_TYPES = {
    ".js": "application/javascript",
    ".css": "text/css",
    ".woff2": "font/woff2",
    ".webp": "image/webp",
    ".html": "text/html",
    ".txt": "text/plain",
    ".svg": "image/svg+xml",
}


def create_app(cfg: Config) -> App:
    honeypot = Honeypot(cfg)

    async def housekeeping():
        while True:
            try:
                if n := honeypot.store.purge(cfg.retention_days):
                    log.info("retention: removed %d old events", n)
            except Exception:
                log.exception("retention cleanup failed")
            await asyncio.sleep(6 * 3600)

    @contextlib.asynccontextmanager
    async def lifespan(_):
        if not (honeypot.assets / "wp-includes").is_dir():
            log.warning("no WordPress assets in %s: run tools/fetch_assets.py", honeypot.assets)
        try:
            if n := posts.backfill(honeypot.store, honeypot.vault):
                log.info("found %d posts in earlier requests", n)
        except Exception:
            log.exception("could not search earlier requests for posts")
        task = asyncio.create_task(housekeeping())
        yield
        task.cancel()
        honeypot.store.close()

    return App(honeypot, Starlette(lifespan=lifespan))


class App:
    """Startup and shutdown go to Starlette; every request goes straight to the honeypot.

    No router in between: it would answer unusual paths (with a newline, for example)
    by itself, and those would then never be recorded.
    """

    def __init__(self, honeypot: Honeypot, lifecycle: Starlette):
        self.honeypot = honeypot
        self.lifecycle = lifecycle

    async def __call__(self, scope, receive, send):
        target = self.lifecycle if scope["type"] == "lifespan" else self.honeypot
        await target(scope, receive, send)
