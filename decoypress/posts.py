"""Posts and pages that intruders publish: usually spam, link building or defacement.

They are read from the recorded request, so that requests from before this feature can be
processed too. Nothing is ever shown on the public site.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from .routes import rest, xmlrpc

MAX_POSTS = 20  # per request
MAX_TEXT = 262144  # characters kept per request; larger requests are also kept as a payload
MAX_LINKS = 100

_LINK = re.compile(r"""https?://[^\s"'<>\[\]\\)]+""", re.I)
_TITLE = re.compile(r"<title>(.*?)</title>", re.I | re.S)
_ADMIN = {"/wp-admin/post.php", "/wp-admin/post-new.php"}
_XMLRPC = {f"{prefix}.{verb}{kind}" for prefix in ("wp", "metaWeblog", "blogger")
           for verb in ("new", "edit") for kind in ("Post", "Page")} & set(xmlrpc.METHODS)


@dataclass
class Post:
    source: str
    title: str
    content: str
    size: int  # characters before shortening
    links: list[str]


def extract(hit) -> list[Post]:
    """The posts in a request. Whether the sender was logged in is up to the caller."""
    if hit.method not in ("POST", "PUT", "PATCH") or not hit.body:
        return []
    if hit.path == "/xmlrpc.php":
        found = _from_xmlrpc(hit)
    elif hit.path in _ADMIN:
        found = [("wp-admin", hit.form.get("post_title"),
                  [hit.form.get("content"), hit.form.get("excerpt")])]
    elif re.fullmatch(r"/wp/v2/(posts|pages)(/\d+)?", rest.api_path(hit) or ""):
        found = _from_rest(hit)
    else:
        return []
    out, budget = [], MAX_TEXT
    for source, title, parts in found:
        title = _clean(title).strip()[:1000]
        content = "\n\n".join(t for p in parts if (t := _clean(p)).strip())
        if not title and not content:
            continue
        links = list(dict.fromkeys(m.rstrip(".,;") for m in _LINK.findall(title + "\n" + content)))
        kept = content[:budget]
        budget -= len(kept)
        out.append(Post(source, title, kept, len(content), [u[:2000] for u in links[:MAX_LINKS]]))
        if len(out) == MAX_POSTS:
            break
    return out


def hosts(links: list[str]) -> list[str]:
    """The distinct host names in a list of links."""
    found = {}
    for link in links:
        try:
            if name := urlsplit(link).hostname:
                found[name] = None
        except ValueError:
            continue
    return list(found)


def _clean(value) -> str:
    if isinstance(value, dict):  # the REST API also accepts {"raw": "..."}
        value = value.get("raw")
    if not isinstance(value, (str, bytes)):
        return ""
    text = value.decode("utf-8", "replace") if isinstance(value, bytes) else value
    # JSON can contain half a surrogate pair, which the database would refuse.
    return text.encode("utf-8", "replace").decode("utf-8")


def _from_rest(hit) -> list:
    data = hit.form
    if "json" in hit.headers.get("content-type", "").lower():
        try:
            data = json.loads(hit.body)
        except (ValueError, RecursionError):
            return []
    if not isinstance(data, dict):
        return []
    return [("rest-api", data.get("title"), [data.get("content"), data.get("excerpt")])]


def _from_xmlrpc(hit) -> list:
    try:
        method, params = xmlrpc.parse_call(hit.body.strip())
    except xmlrpc.Fault:
        return []
    calls = [(method, params)]
    if method == "system.multicall":
        inner = params[0] if params and isinstance(params[0], list) else params
        calls = [(c.get("methodName"), c.get("params")) for c in inner[: xmlrpc.MAX_CALLS * 2]
                 if isinstance(c, dict)]
    out = []
    for name, args in calls:
        if not isinstance(name, str) or name not in _XMLRPC or not isinstance(args, list):
            continue
        if name.startswith("blogger.") or name == "wp.editPage":  # the text itself, not a struct
            data = args[4] if len(args) > 4 else ""
            if not isinstance(data, dict):
                text = _clean(data)
                title = _TITLE.search(text)
                out.append((name, title[1] if title else "", [_TITLE.sub("", text)]))
                continue
        else:
            data = next((a for a in args if isinstance(a, dict)), {})
        out.append((name, data.get("title") or data.get("post_title"),
                    [data.get(k) for k in ("description", "post_content", "mt_text_more",
                                           "mt_excerpt", "post_excerpt")]))
    return out


def backfill(store, vault) -> int:
    """Once: find the posts in requests recorded before posts were kept separately."""
    from .hit import Hit

    db = store.db
    if db.execute("SELECT 1 FROM meta WHERE key='posts-backfilled'").fetchone():
        return 0
    ids = [r[0] for r in db.execute(
        "SELECT event_id FROM event_tags WHERE tag='post-login-activity'"
        " AND event_id NOT IN (SELECT event_id FROM posts) ORDER BY event_id")]
    n = 0
    for event_id in ids:
        e = db.execute("SELECT * FROM events WHERE id=?", (event_id,)).fetchone()
        if e is None or not e["body"]:
            continue
        body = e["body"]
        if e["body_size"] > len(body):  # the full request was kept as a payload
            row = db.execute("SELECT sha256 FROM sightings WHERE event_id=? AND"
                             " filename='request-body'", (event_id,)).fetchone()
            body = (row and vault.preview(row[0], e["body_size"])) or body
        try:
            headers = [tuple(h) for h in json.loads(e["headers"])]
        except ValueError:  # cut off because it was too long
            headers = []
        try:
            found = extract(Hit(e["ip"], e["method"], e["path"], e["query"], headers, body))
        except Exception:  # one strange request must not stop the others
            continue
        store.add_posts(found, event_id, e["ts"], e["ip"])
        n += len(found)
    db.execute("INSERT OR IGNORE INTO meta VALUES ('posts-backfilled', '1')")
    return n
