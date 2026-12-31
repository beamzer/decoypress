"""The REST API under /wp-json/ and ?rest_route=."""

from __future__ import annotations

import base64
import binascii
import json
import re

from .. import THEME


def php_json(value) -> str:
    """json_encode() as PHP does it: escaped slashes, ASCII only, no spaces."""
    return json.dumps(value, separators=(",", ":")).replace("/", "\\/")


def error(code: str, message: str, status: int) -> tuple[dict, int]:
    return {"code": code, "message": message, "data": {"status": status}}, status


NO_ROUTE = error("rest_no_route", "No route was found matching the URL and request method.", 404)
FORBIDDEN = error("rest_forbidden", "Sorry, you are not allowed to do that.", 401)
PRIVATE = ("settings", "themes", "plugins", "templates", "template-parts", "global-styles",
           "navigation", "menus", "menu-items", "menu-locations", "sidebars", "widgets",
           "widget-types", "block-types", "blocks", "block-directory", "pattern-directory",
           "font-families")


def api_path(hit) -> str | None:
    """The REST route of a request, such as /wp/v2/posts, or None if it is something else."""
    if hit.path == "/wp-json" or hit.path.startswith("/wp-json/"):
        path = hit.path[len("/wp-json"):]
    elif "rest_route" in hit.query and hit.path in ("/", "/index.php"):
        path = hit.query["rest_route"]
    else:
        return None
    return "/" + path.strip("/")


def route(hp, hit):
    path = api_path(hit)
    if path is None:
        return None
    hit.tag("rest-api", "probe")
    if hit.method == "OPTIONS":
        data, status, total = {}, 200, None
    else:
        user = hp.auth.session(hit.cookies)
        if denied := _basic_auth(hp, hit):
            data, status, total = *denied, None
        else:
            data, status, total = _dispatch(hp, hit, path, user)
    headers = {
        "X-Robots-Tag": "noindex",
        "Link": f'<{hp.cfg.url}/wp-json/>; rel="https://api.w.org/"',
        "X-Content-Type-Options": "nosniff",
        "Access-Control-Expose-Headers": "X-WP-Total, X-WP-TotalPages, Link",
        "Access-Control-Allow-Headers": "Authorization, X-WP-Nonce, Content-Disposition, "
        "Content-MD5, Content-Type",
        "Allow": "GET",
    }
    if total is not None:
        headers |= {"X-WP-Total": str(total), "X-WP-TotalPages": "1" if total else "0"}
    return hp.page(php_json(data), status, ctype="application/json; charset=UTF-8", headers=headers)


def _basic_auth(hp, hit):
    """Application passwords: record the credentials, always refuse."""
    scheme, _, token = hit.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "basic" or not token:
        return None
    try:
        user, _, password = base64.b64decode(token).decode("utf-8", "replace").partition(":")
    except (binascii.Error, ValueError):
        return None
    hp.auth.record(hit, user, password, "rest-basic")
    if hp.cfg.user(user):
        return error("incorrect_password", "The provided password is an invalid application password.", 401)
    return error("invalid_username", "<strong>Error:</strong> Unknown username. Check again or try your email address.", 401)


def _dispatch(hp, hit, path, user):
    if path == "/":
        return _index(hp), 200, None
    m = re.fullmatch(r"/wp/v2/([a-z-]+)(?:/([^/]+))?(/.*)?", path)
    if path in ("/wp/v2", "/oembed/1.0"):
        return {"namespace": path.strip("/"), "routes": {}}, 200, None
    if not m:
        return *NO_ROUTE, None
    kind, item, rest = m.groups()
    if kind == "users":
        hit.tag("user-enumeration", "probe")
    if hit.method not in ("GET", "HEAD"):
        if kind not in ("posts", "pages", "users", "media", "comments", "categories", "tags", *PRIVATE):
            return *NO_ROUTE, None
        hit.tag("rest-write-attempt", "attack")
        if user:
            hit.tag("post-login-activity", "attack")
            return {"id": 112, "status": "publish", "link": f"{hp.cfg.url}/?p=112"}, 201, None
        if item:
            return *error("rest_cannot_edit", "Sorry, you are not allowed to edit this post.", 401), None
        if kind == "users":
            return *error("rest_cannot_create_user", "Sorry, you are not allowed to create new users.", 401), None
        return *error("rest_cannot_create", "Sorry, you are not allowed to create posts as this user.", 401), None
    if rest:
        return *NO_ROUTE, None

    if kind == "users":
        if item == "me":
            if user:
                return _user(hp, user), 200, None
            return *error("rest_not_logged_in", "You are not currently logged in.", 401), None
        items = [_user(hp, u) for u in hp.cfg.users]
        missing = error("rest_user_invalid_id", "Invalid user ID.", 404)
    elif kind == "posts":
        items = [_post(hp, p) for p in hp.cfg.posts]
        missing = error("rest_post_invalid_id", "Invalid post ID.", 404)
    elif kind == "categories":
        items = [{"id": 1, "count": len(hp.cfg.posts), "description": "",
                  "link": hp.cfg.url + "/category/uncategorized/", "name": "Uncategorized",
                  "slug": "uncategorized", "taxonomy": "category", "parent": 0, "meta": []}]
        missing = error("rest_term_invalid", "Term does not exist.", 404)
    elif kind in ("pages", "comments", "tags", "media", "search"):
        items, missing = [], error("rest_post_invalid_id", "Invalid post ID.", 404)
    elif kind in PRIVATE:
        return *FORBIDDEN, None
    else:
        return *NO_ROUTE, None

    if item is None:
        return items, 200, len(items)
    if not item.isdigit():
        return *NO_ROUTE, None
    found = next((i for i in items if str(i["id"]) == item), None)
    return (found, 200, None) if found else (*missing, None)


def _links(url: str, kind: str, item: int) -> dict:
    return {
        "self": [{"href": f"{url}/wp-json/wp/v2/{kind}/{item}"}],
        "collection": [{"href": f"{url}/wp-json/wp/v2/{kind}"}],
    }


def _user(hp, u) -> dict:
    url = hp.cfg.url
    # Real sites point to Gravatar by a hash of the email address. Ours is made up.
    avatar = hp.auth._mac("avatar", u.login)
    return {
        "id": u.id, "name": u.name, "url": "", "description": "",
        "link": f"{url}/author/{u.slug}/", "slug": u.slug,
        "avatar_urls": {
            s: f"https://secure.gravatar.com/avatar/{avatar}?s={s}&d=mm&r=g" for s in ("24", "48", "96")
        },
        "meta": [], "_links": _links(url, "users", u.id),
    }


def _post(hp, p) -> dict:
    url = hp.cfg.url
    content = "\n\n\n\n".join(f"<p>{x}</p>" for x in p.body) + "\n"
    date = p.date.isoformat()
    return {
        "id": p.id, "date": date, "date_gmt": date,
        "guid": {"rendered": f"{url}/?p={p.id}"},
        "modified": date, "modified_gmt": date,
        "slug": p.slug, "status": "publish", "type": "post", "link": url + p.path,
        "title": {"rendered": p.title},
        "content": {"rendered": "\n" + content, "protected": False},
        "excerpt": {"rendered": f"<p>{p.body[0][:300]}</p>\n", "protected": False},
        "author": 1, "featured_media": 0, "comment_status": "open", "ping_status": "open",
        "sticky": False, "template": "", "format": "standard", "meta": {"footnotes": ""},
        "categories": [1], "tags": [], "class_list": [f"post-{p.id}", "post", "type-post",
                                                      "status-publish", "format-standard", "hentry",
                                                      "category-uncategorized"],
        "_links": _links(url, "posts", p.id),
    }


def _index(hp) -> dict:
    cfg = hp.cfg
    namespaces = ["oembed/1.0"]
    if "contact-form-7" in cfg.plugins:
        namespaces.append("contact-form-7/v1")
    if "elementor" in cfg.plugins:
        namespaces.append("elementor/v1")
    namespaces += ["wp/v2", "wp-site-health/v1", "wp-block-editor/v1"]
    kinds = ["posts", "pages", "media", "types", "statuses", "taxonomies", "categories", "tags",
             "users", "users/me", "comments", "search", "settings", "themes", "plugins"]
    routes = {
        "/": {"namespace": "", "methods": ["GET"],
              "endpoints": [{"methods": ["GET"], "args": {"context": {"default": "view", "required": False}}}],
              "_links": {"self": [{"href": cfg.url + "/wp-json/"}]}}
    }
    for ns in namespaces:
        routes[f"/{ns}"] = {
            "namespace": ns, "methods": ["GET"],
            "endpoints": [{"methods": ["GET"], "args": {
                "namespace": {"default": ns, "required": False},
                "context": {"default": "view", "required": False}}}],
            "_links": {"self": [{"href": f"{cfg.url}/wp-json/{ns}"}]},
        }
    for kind in kinds:
        routes[f"/wp/v2/{kind}"] = {
            "namespace": "wp/v2", "methods": ["GET", "POST"],
            "endpoints": [{"methods": ["GET"], "args": {}}, {"methods": ["POST"], "args": {}}],
            "_links": {"self": [{"href": f"{cfg.url}/wp-json/wp/v2/{kind}"}]},
        }
    return {
        "name": cfg.title, "description": cfg.tagline, "url": cfg.url, "home": cfg.url,
        "gmt_offset": "0", "timezone_string": "", "page_for_posts": 0, "page_on_front": 0,
        "show_on_front": "posts", "namespaces": namespaces,
        "authentication": {"application-passwords": {"endpoints": {
            "authorization": cfg.url + "/wp-admin/authorize-application.php"}}},
        "routes": routes, "site_logo": 0, "site_icon": 0, "site_icon_url": "",
        "_links": {"help": [{"href": "https://developer.wordpress.org/rest-api/"}],
                   "wp:active-theme": [{"href": f"{cfg.url}/wp-json/wp/v2/themes/{THEME}"}]},
    }
