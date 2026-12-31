"""The visitor-facing side: posts, feeds, readmes, static files and 404s."""

from __future__ import annotations

import re
from pathlib import Path

from .. import THEME
from ..config import plugin_name

_STATIC = re.compile(r"\.(css|js|png|gif|jpe?g|svg|webp|woff2?|ttf|eot|ico|map|html|txt|json|xml|pot|md)$")
# Files of fake plugins that our own pages link to, as <plugin>/<path>.
_PLUGIN_FILES = Path(__file__).resolve().parent.parent / "plugin_files"
# PHP files that exist in every install and print nothing when requested directly.
_SILENT = {
    "/wp-blog-header.php", "/wp-config.php", "/wp-cron.php", "/wp-load.php", "/wp-settings.php",
    "/wp-content/index.php", "/wp-content/plugins/index.php", "/wp-content/themes/index.php",
    "/wp-includes/version.php", "/wp-includes/functions.php", "/wp-content/", "/wp-content/plugins/",
    "/wp-content/themes/", f"/wp-content/themes/{THEME}/functions.php",
}  # fmt: skip


def front(hp, view: str, status: int = 200, **ctx):
    return hp.render(
        "front.html",
        status,
        view=view,
        nocache=status == 404,
        headers={"Link": f'<{hp.cfg.url}/wp-json/>; rel="https://api.w.org/"'},
        **ctx,
    )


def not_found(hp, hit):
    hit.tag("not-found", "probe" if hit.path.endswith(".php") else "info")
    return front(hp, "404", 404, heading="Page not found")


def route(hp, hit):
    path, cfg = hit.path, hp.cfg
    if path in ("/", "/index.php"):
        return _home(hp, hit)
    if path == "/robots.txt":
        return hp.page(
            "User-agent: *\nDisallow: /wp-admin/\nAllow: /wp-admin/admin-ajax.php\n",
            ctype="text/plain; charset=utf-8",
        )
    if path == "/favicon.ico":
        return hp.redirect("/wp-includes/images/w-logo-blue-white-bg.png")
    if path in ("/feed", "/feed/", "/comments/feed/", "/comments/feed"):
        return _feed(hp, comments="comments" in path)
    if path == "/wp-comments-post.php":
        return _comment(hp, hit)
    if path == "/wp-trackback.php":
        return hp.page(
            '<?xml version="1.0" encoding="utf-8"?>\n<response>\n<error>1</error>\n'
            "<message>I really need an ID for this to work.</message>\n</response>",
            ctype="text/xml; charset=UTF-8",
        )
    if path == "/wp-signup.php":
        return hp.redirect("/wp-login.php?action=register")
    if path == "/wp-activate.php":
        return hp.redirect("/wp-login.php?action=register")
    if path in _SILENT:
        return hp.page("")

    if m := re.fullmatch(r"/wp-content/plugins/([^/]+)(/.*)?", path):
        return _plugin(hp, hit, m[1], m[2] or "/")
    if path.startswith("/wp-content/uploads") and path.endswith("/"):
        return hp.server_error_page(403, "Forbidden")
    if re.fullmatch(r"/(wp-includes|wp-admin/(css|js|images)|wp-content/themes/\w+)(/.*)?/", path):
        return hp.server_error_page(403, "Forbidden")
    if _STATIC.search(path):
        return hp.asset(path)

    if m := re.fullmatch(r"/author/([^/]+)/?", path):
        user = next((u for u in cfg.users if u.slug == m[1]), None)
        if user:
            hit.tag("author-page")  # linked under every post; ?author=N is the suspicious route
            return front(hp, "author", heading=user.name, posts=cfg.posts if user.id == 1 else [])
    if path in ("/category/uncategorized", "/category/uncategorized/"):
        return front(hp, "category", heading="Uncategorized", posts=cfg.posts)
    for post in cfg.posts:
        if path.rstrip("/") == post.path.rstrip("/"):
            if not path.endswith("/"):
                return hp.redirect(post.path, 301)
            return front(hp, "single", heading=post.title, post=post)
    return None


def _home(hp, hit):
    cfg, q = hp.cfg, hit.query
    if "author" in q:
        hit.tag("user-enumeration", "probe")
        for user in cfg.users:
            if q["author"].strip() == str(user.id):
                return hp.redirect(f"/author/{user.slug}/", 301)
        return not_found(hp, hit)
    if "p" in q or "page_id" in q:
        wanted = q.get("p") or q.get("page_id")
        for post in cfg.posts:
            if wanted == str(post.id):
                return hp.redirect(post.path, 301)
        return not_found(hp, hit)
    if "feed" in q:
        return _feed(hp, comments="comments" in q["feed"])
    if "s" in q:
        words = q["s"].lower().split()
        found = [p for p in cfg.posts if all(w in (p.title + " ".join(p.body)).lower() for w in words)]
        return front(hp, "search", heading=q["s"][:200], posts=found)
    if hit.path == "/index.php" and not q and hit.method == "GET":
        return hp.redirect("/", 301)
    return front(hp, "home", heading="Blog", posts=cfg.posts)


def _feed(hp, comments: bool):
    xml = hp.templates.get_template("feed.xml").render(comments=comments, posts=hp.cfg.posts)
    return hp.page(xml, ctype="application/rss+xml; charset=UTF-8")


def _comment(hp, hit):
    if hit.method != "POST":
        return hp.page("", 405, ctype="text/plain;charset=UTF-8", headers={"Allow": "POST"})
    hit.tag("comment-spam", "attack")
    post = next((p for p in hp.cfg.posts if str(p.id) == hit.form.get("comment_post_ID")), None)
    if post is None:
        return hp.page("")
    if not hit.form.get("comment", "").strip():
        return hp.die("<p><strong>Error:</strong> Please type your comment text.</p>", 200,
                      "Comment Submission Failure")
    number = 20 + int(hit.ts) % 9000
    token = hp.auth.nonce(f"comment{number}") * 3
    return hp.redirect(f"{post.path}?unapproved={number}&moderation-hash={token}#comment-{number}")


def _plugin(hp, hit, slug: str, rest: str):
    version = hp.cfg.plugins.get(slug)
    if version is None:
        return None
    if file := hp.asset(slug + rest, _PLUGIN_FILES):
        hit.tag("installed-plugin:" + slug)  # every browser loads these with the homepage
        return file
    hit.tag("installed-plugin:" + slug, "probe")
    if rest.lower() == "/readme.txt":
        text = hp.templates.get_template("plugin-readme.txt").render(
            name=plugin_name(slug), slug=slug, version=version
        )
        return hp.page(text, ctype="text/plain")
    if rest.endswith("/"):
        return hp.server_error_page(403, "Forbidden")
    if rest in (f"/{slug}.php", "/index.php", "/wp-" + slug + ".php"):
        return hp.page("")
    if rest.endswith(".php") and hit.severity == "attack":
        return hp.page("")  # a known exploit path: look vulnerable
    return None
