"""The fake /wp-admin/: enough of it to see what an intruder does."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from urllib.parse import quote


from .. import THEME
from ..payloads import clean_path, fake_output, inspect_package

MENU = [
    ("index.php", "Dashboard", "dashboard"),
    ("edit.php", "Posts", "admin-post"),
    ("upload.php", "Media", "admin-media"),
    ("edit.php?post_type=page", "Pages", "admin-page"),
    ("edit-comments.php", "Comments", "admin-comments"),
    ("themes.php", "Appearance", "admin-appearance"),
    ("plugins.php", "Plugins", "admin-plugins"),
    ("users.php", "Users", "admin-users"),
    ("tools.php", "Tools", "admin-tools"),
    ("options-general.php", "Settings", "admin-settings"),
]
GENERIC = {
    "edit.php": "Posts", "post-new.php": "Add New Post", "edit-comments.php": "Comments",
    "tools.php": "Tools", "options-general.php": "General Settings", "profile.php": "Profile",
    "user-edit.php": "Edit User", "import.php": "Import", "export.php": "Export",
    "options-writing.php": "Writing Settings", "options-reading.php": "Reading Settings",
    "options-permalink.php": "Permalink Settings", "options-discussion.php": "Discussion Settings",
    "options-media.php": "Media Settings", "update-core.php": "WordPress Updates",
    "site-health.php": "Site Health", "nav-menus.php": "Menus", "widgets.php": "Widgets",
    "customize.php": "Customize", "site-editor.php": "Editor", "about.php": "About",
    "post.php": "Edit Post", "options.php": "All Settings", "admin.php": "Admin",
    "edit-tags.php": "Categories", "privacy.php": "Privacy",
    "authorize-application.php": "Authorize Application",
}  # fmt: skip
_STYLE_DIRS = ("wp-includes/css", "wp-admin/css")


def route(hp, hit):
    path = hit.path
    if path == "/admin" or path == "/admin/" or path == "/wp-admin":
        return hp.redirect("/wp-admin/", 301 if path == "/wp-admin" else 302)
    if not path.startswith("/wp-admin/"):
        return None
    if re.match(r"/wp-admin/(css|js|images)/", path):
        return None  # static files, see public.py
    name = path[len("/wp-admin/"):] or "index.php"

    match name:
        case "admin-ajax.php":
            return _ajax(hp, hit)
        case "admin-post.php":
            hit.tag("admin-post", "probe")
            return hp.page("", nocache=True)
        case "load-styles.php":
            return _load_styles(hp, hit)
        case "load-scripts.php":
            return hp.page("", ctype="application/javascript; charset=UTF-8")
        case "install.php":
            return hp.render("installed.html", nocache=True)
        case "upgrade.php":
            return hp.render("installed.html", nocache=True, upgrade=True)
        case "setup-config.php":
            return hp.die(
                "<p>The file <code>wp-config.php</code> already exists. If you need to reset any of "
                "the configuration items in this file, please delete it first. You may try "
                f'<a href="{hp.cfg.url}/wp-admin/install.php">installing now</a>.</p>', 409)

    pages = {"index.php": _dashboard, "plugins.php": _plugins, "plugin-install.php": _install_form,
             "theme-install.php": _install_form, "update.php": _update, "themes.php": _themes,
             "plugin-editor.php": _editor, "theme-editor.php": _editor, "users.php": _users,
             "user-new.php": _user_new, "upload.php": _media, "media-new.php": _media,
             "async-upload.php": _media}
    if name not in pages and name not in GENERIC:
        return None

    hit.tag("admin-area", "probe")
    user = hp.auth.session(hit.cookies)
    if user is None:
        here = hp.cfg.url + hit.raw_path + (f"?{hit.raw_query}" if hit.raw_query else "")
        return hp.redirect(f"/wp-login.php?redirect_to={quote(here, safe='')}&reauth=1")
    hit.tag("post-login-activity", "attack")
    if name in pages:
        return pages[name](hp, hit, user, name)
    notice = "Settings saved." if hit.method == "POST" else ""
    return _page(hp, user, name, GENERIC[name], "generic", notice=notice)


def _page(hp, user, current: str, title: str, body: str, status: int = 200, **ctx):
    parent = {"plugin-install.php": "plugins.php", "update.php": "plugins.php",
              "plugin-editor.php": "plugins.php", "theme-install.php": "themes.php",
              "theme-editor.php": "themes.php", "user-new.php": "users.php",
              "profile.php": "users.php", "media-new.php": "upload.php",
              "post-new.php": "edit.php"}.get(current, current)
    if current.startswith("options-"):
        parent = "options-general.php"
    return hp.render(
        f"admin/{body}.html", status, nocache=True,
        headers={"X-Frame-Options": "SAMEORIGIN",
                 "Referrer-Policy": "strict-origin-when-cross-origin"},
        user=user, title=title, parent=parent, current=current, menu=MENU, **ctx)


def _dashboard(hp, hit, user, name):
    return _page(hp, user, name, "Dashboard", "dashboard")


def _plugins(hp, hit, user, name):
    if hit.query.get("action") == "activate":
        hit.tag("plugin-activation", "attack")
        return hp.redirect("/wp-admin/plugins.php?activate=true&plugin_status=all&paged=1&s=")
    if hit.query.get("action") in ("deactivate", "delete-selected"):
        hit.tag("plugin-removal", "attack")
        return hp.redirect("/wp-admin/plugins.php?deactivate=true&plugin_status=all&paged=1&s=")
    notice = "Plugin activated." if hit.query.get("activate") else ""
    notice = "Plugin deactivated." if hit.query.get("deactivate") else notice
    return _page(hp, user, name, "Plugins", "plugins", notice=notice)


def _install_form(hp, hit, user, name):
    kind = "theme" if name.startswith("theme") else "plugin"
    return _page(hp, user, name, f"Add {kind.title()}s", "upload", kind=kind)


def _update(hp, hit, user, name):
    action = hit.query.get("action", "")
    if action not in ("upload-plugin", "upload-theme"):
        return _page(hp, user, name, "Update", "generic", notice="")
    kind = action.removeprefix("upload-")
    if not hit.files:
        return hp.die("<p>Please select a file</p>", 500)
    _, filename, content = hit.files[0]
    base = (clean_path(filename) or "file").rsplit("/", 1)[-1]
    hit.tag(f"{kind}-upload", "attack")
    if not base.lower().endswith(".zip"):
        # Refused, but older WordPress versions left the file in place. Attackers check.
        path = f"/wp-content/uploads/{datetime.now(timezone.utc):%Y/%m}/{base}"
        hp.store.plant({path: fake_output(content)}, hit.ip)
        return hp.die("<p>Only .zip archives may be uploaded.</p>", 500)
    package = inspect_package(content, base)
    root = f"/wp-content/{kind}s/"
    hp.store.plant({root + p: out for p, out in package["files"].items()}, hit.ip)
    return _page(hp, user, "update.php" if kind == "plugin" else "theme-install.php",
                 f"Upload {kind.title()}", "installing", kind=kind, filename=base, package=package)


def _themes(hp, hit, user, name):
    if hit.query.get("action") == "activate":
        hit.tag("theme-activation", "attack")
        return hp.redirect("/wp-admin/themes.php?activated=true")
    return _page(hp, user, name, "Themes", "themes",
                 notice="New theme activated." if hit.query.get("activated") else "")


def _edited_file(hit) -> str | None:
    """The path that the plugin or theme editor was asked to change."""
    name = clean_path(hit.param("file"))
    if not name:
        return None
    if hit.param("plugin"):
        return f"/wp-content/plugins/{name}"
    theme = clean_path(hit.param("theme")) or THEME
    return f"/wp-content/themes/{theme.split('/')[0]}/{name}"


def _save_edit(hp, hit) -> bool:
    if hit.method != "POST" or "newcontent" not in hit.form:
        return False
    hit.tag("file-editor-write", "attack")
    content = hit.form["newcontent"].encode("utf-8", "replace")
    path = _edited_file(hit)
    if path:
        hp.keep(hit, content, path.rsplit("/", 1)[-1])
        hp.store.plant({path: fake_output(content)}, hit.ip)
    return True


def _editor(hp, hit, user, name):
    kind = "plugin" if name.startswith("plugin") else "theme"
    saved = _save_edit(hp, hit)
    hit.tag("file-editor", "attack")
    if kind == "plugin":
        files = [f"{slug}/{slug}.php" for slug in hp.cfg.plugins]
    else:
        files = ["style.css", "functions.php", "theme.json", "readme.txt"]
    current = hit.param("file") or files[0]
    content = hit.form.get("newcontent") or (
        "<?php\n/**\n * Functions and definitions.\n */\n\ndefined( 'ABSPATH' ) || exit;\n"
        if current.endswith(".php") else "/* " + hp.cfg.title + " */\n")
    return _page(hp, user, name, f"Edit {kind.title()}s", "editor", kind=kind, files=files,
                 file=current[:200], content=content,
                 notice="File edited successfully." if saved else "")


def _users(hp, hit, user, name):
    return _page(hp, user, name, "Users", "users",
                 notice="New user created." if hit.query.get("update") else "")


def _user_new(hp, hit, user, name):
    if hit.method == "POST":
        hit.tag("admin-user-created", "attack")
        return hp.redirect("/wp-admin/users.php?update=add&id=" + str(len(hp.cfg.users) + 1))
    return _page(hp, user, name, "Add User", "user-new")


def _media(hp, hit, user, name):
    if hit.method == "POST" and hit.files:
        _, filename, content = hit.files[0]
        base = (clean_path(filename) or "file").rsplit("/", 1)[-1]
        if re.search(r"\.(php\d?|phtml|phar|htaccess|cgi|pl|py|sh)", base, re.I):
            if name == "async-upload.php":
                message = "Sorry, you are not allowed to upload this file type."
                return hp.page(json.dumps({"success": False, "data": {
                    "message": message, "filename": base}}), nocache=True)
            return _page(hp, user, name, "Upload New Media", "generic",
                         error="Sorry, you are not allowed to upload this file type.")
        path = f"/wp-content/uploads/{datetime.now(timezone.utc):%Y/%m}/{base}"
        hp.store.plant({path: fake_output(content)}, hit.ip)
        number = 100 + int(hit.ts) % 900
        if name == "async-upload.php":
            if hit.param("action") == "upload-attachment":
                return hp.page(json.dumps({"success": True, "data": {
                    "id": number, "title": base.rsplit(".", 1)[0], "filename": base,
                    "url": hp.cfg.url + path, "status": "inherit"}}), nocache=True)
            return hp.page(str(number), nocache=True)
        return hp.redirect("/wp-admin/upload.php")
    if name == "media-new.php":
        return _page(hp, user, name, "Upload New Media", "media-new")
    return _page(hp, user, "upload.php", "Media Library", "generic", notice="")


def _ajax(hp, hit):
    headers = {"X-Robots-Tag": "noindex", "X-Content-Type-Options": "nosniff"}
    action = hit.param("action")
    if action:
        # The action name identifies the targeted plugin; keep it searchable but bounded.
        safe = re.sub(r"[^\w.-]", "_", action)[:60]
        hit.tag(f"ajax:{safe}", "probe")

    def reply(body, status=200):
        ctype = "application/json; charset=UTF-8" if body[:1] == "{" else "text/html; charset=UTF-8"
        return hp.page(body, status, ctype=ctype, nocache=True, headers=headers)

    user = hp.auth.session(hit.cookies)
    if user:
        hit.tag("post-login-activity", "attack")
        if action == "edit-theme-plugin-file":
            if _save_edit(hp, hit):
                return reply('{"success":true,"data":{"message":"File edited successfully."}}')
            return reply('{"success":false,"data":{"code":"missing_content"}}')
        if action in ("query-attachments", "query-themes"):
            return reply('{"success":true,"data":[]}')
    if action == "heartbeat":
        return reply(json.dumps({"server_time": int(hit.ts)}, separators=(",", ":")))
    if hit.files and hit.severity == "attack":
        for _, filename, content in hit.files:
            base = (clean_path(filename) or "file").rsplit("/", 1)[-1]
            path = f"/wp-content/uploads/{datetime.now(timezone.utc):%Y/%m}/{base}"
            hp.store.plant({path: fake_output(content)}, hit.ip)
    return reply("0", 400)


def _load_styles(hp, hit):
    """Concatenate the requested core stylesheets, as WordPress does."""
    names = "".join(v for k, v in sorted(hit.query.items()) if k.startswith("load"))
    out = []
    for handle in dict.fromkeys(re.sub(r"[^a-z0-9,_-]+", "", names.lower()).split(",")):
        for folder in _STYLE_DIRS:
            if handle and (css := hp.asset(f"{folder}/{handle}.min.css")):
                text = css.body.decode("utf-8", "replace")
                if folder.startswith("wp-includes"):
                    text = text.replace("../images/", "../wp-includes/images/")
                    text = text.replace("../fonts/", "../wp-includes/fonts/")
                else:
                    text = text.replace("../images/", "images/")
                out.append(text)
                break
    return hp.page("\n".join(out), ctype="text/css; charset=UTF-8",
                   headers={"Cache-Control": "public, max-age=31536000"})
