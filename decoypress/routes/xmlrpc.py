"""xmlrpc.php: credential stuffing, multicall amplification and pingback abuse."""

from __future__ import annotations

import base64
import binascii
import time
from datetime import datetime, timezone
from xml.sax.saxutils import escape

from defusedxml.ElementTree import fromstring

from ..payloads import clean_path, fake_output

MAX_CALLS = 2000  # credentials recorded from a single multicall

_WP = """getUsersBlogs newPost editPost deletePost getPost getPosts newTerm editTerm deleteTerm
getTerm getTerms getTaxonomy getTaxonomies getUser getUsers getProfile editProfile getPage getPages
newPage deletePage editPage getPageList getAuthors getCategories getTags newCategory deleteCategory
suggestCategories uploadFile deleteFile getCommentCount getPostStatusList getPageStatusList
getPageTemplates getOptions setOptions getComment getComments deleteComment editComment newComment
getCommentStatusList getMediaItem getMediaLibrary getPostFormats getPostType getPostTypes
getRevisions restoreRevision""".split()
METHODS = (
    [f"wp.{m}" for m in _WP]
    + [f"blogger.{m}" for m in ("getUsersBlogs", "getUserInfo", "getPost", "getRecentPosts",
                                "newPost", "editPost", "deletePost")]
    + [f"metaWeblog.{m}" for m in ("newPost", "editPost", "getPost", "getRecentPosts",
                                   "getCategories", "newMediaObject", "deletePost", "getUsersBlogs")]
    + [f"mt.{m}" for m in ("getCategoryList", "getRecentPostTitles", "getPostCategories",
                           "setPostCategories", "supportedMethods", "supportedTextFilters",
                           "getTrackbackPings", "publishPost")]
    + ["pingback.ping", "pingback.extensions.getPingbacks", "demo.sayHello", "demo.addTwoNumbers"]
    + ["system.getCapabilities", "system.listMethods", "system.multicall"]
)
_KNOWN = set(METHODS)


class Fault(Exception):
    def __init__(self, code: int, message: str):
        self.code, self.message = code, message


def route(hp, hit):
    if hit.path != "/xmlrpc.php":
        return None
    hit.tag("xmlrpc", "probe")
    if "rsd" in hit.query:
        return hp.page(hp.templates.get_template("rsd.xml").render(), ctype="text/xml; charset=UTF-8")
    if hit.method != "POST":
        return hp.page(
            "XML-RPC server accepts POST requests only.", 405,
            ctype="text/plain;charset=UTF-8", headers={"Allow": "POST"},
        )
    try:
        method, params = parse_call(hit.body.strip())
        result = Session(hp, hit).call(method, params)
        xml = (
            "<methodResponse>\n  <params>\n    <param>\n      <value>\n      "
            f"{to_xml(result)}\n      </value>\n    </param>\n  </params>\n</methodResponse>\n"
        )
    except Fault as f:
        fault = to_xml({"faultCode": f.code, "faultString": f.message})
        xml = f"<methodResponse>\n  <fault>\n    <value>\n      {fault}\n    </value>\n  </fault>\n</methodResponse>\n"
    return hp.page(
        '<?xml version="1.0" encoding="UTF-8"?>\n' + xml, ctype="text/xml; charset=UTF-8"
    )


# --- XML in and out ---------------------------------------------------------------------


def parse_call(data: bytes) -> tuple[str, list]:
    try:
        root = fromstring(data)
    except Exception:  # malformed, or an entity bomb refused by defusedxml
        raise Fault(-32700, "parse error. not well formed") from None
    if root.tag != "methodCall":
        raise Fault(
            -32600,
            "server error. invalid xml-rpc. not conforming to spec. Request must be a methodCall",
        )
    params = [_value(v, 0) for v in root.findall("./params/param/value")]
    return (root.findtext("methodName") or "").strip(), params


def _value(node, depth: int):
    if depth > 20:
        raise Fault(-32700, "parse error. not well formed")
    if len(node) == 0:
        return node.text or ""
    child = node[0]
    text = (child.text or "").strip()
    match child.tag:
        case "array":
            return [_value(v, depth + 1) for v in child.findall("./data/value")]
        case "struct":
            return {
                (m.findtext("name") or ""): _value(v, depth + 1)
                for m in child.findall("member")
                if (v := m.find("value")) is not None
            }
        case "int" | "i4":
            return int(text) if text.lstrip("+-").isdigit() and len(text) < 20 else 0
        case "boolean":
            return text == "1"
        case "base64":
            try:
                return base64.b64decode(text)
            except (binascii.Error, ValueError):
                return b""
        case _:
            return child.text or ""


def to_xml(v) -> str:
    match v:
        case bool():
            return f"<boolean>{int(v)}</boolean>"
        case int():
            return f"<int>{v}</int>"
        case dict():
            inner = "\n".join(
                f"  <member><name>{escape(k)}</name><value>{to_xml(x)}</value></member>"
                for k, x in v.items()
            )
            return f"<struct>\n{inner}\n</struct>"
        case list():
            inner = "\n".join(f"  <value>{to_xml(x)}</value>" for x in v)
            return f"<array><data>\n{inner}\n</data></array>"
        case _:
            # Control characters are not allowed in XML; attacker text may contain them.
            text = "".join(c for c in str(v) if c >= " " or c in "\t\n\r")
            return f"<string>{escape(text)}</string>"


# --- Methods ------------------------------------------------------------------------------


def _text(v) -> str:
    return v.decode("utf-8", "replace") if isinstance(v, bytes) else str(v)


class Session:
    """State of one XML-RPC request, which may contain many calls."""

    def __init__(self, hp, hit):
        self.hp, self.hit = hp, hit
        self.auth_failed = False
        self.recorded = 0

    def call(self, method: str, params: list, nested: bool = False):
        self.hit.tag("xmlrpc:" + method if method in _KNOWN else "xmlrpc:unknown-method", "probe")
        if method not in _KNOWN:
            raise Fault(-32601, f"server error. requested method {method} does not exist.")
        if method == "system.multicall":
            if nested:
                raise Fault(-32600, "Recursive calls to system.multicall are forbidden")
            return self._multicall(params)
        if method in ("system.listMethods", "mt.supportedMethods"):
            return METHODS[::-1] if method.startswith("system") else METHODS
        if method == "system.getCapabilities":
            return {
                "xmlrpc": {"specUrl": "http://www.xmlrpc.com/spec", "specVersion": 1},
                "faults_interop": {
                    "specUrl": "http://xmlrpc-epi.sourceforge.net/specs/rfc.fault_codes.php",
                    "specVersion": 20010516,
                },
                "system.multicall": {
                    "specUrl": "http://www.xmlrpc.com/discuss/msgReader$1208",
                    "specVersion": 1,
                },
            }
        if method == "demo.sayHello":
            return "Hello!"
        if method == "demo.addTwoNumbers":
            nums = [p for p in params[:2] if isinstance(p, int)]
            return sum(nums)
        if method == "mt.supportedTextFilters":
            return []
        if method.startswith("pingback."):
            # The source URL is in the recorded body. It is never fetched: that is the
            # abuse (DDoS reflection, port scanning) this method is known for.
            self.hit.tag("pingback-abuse", "attack")
            raise Fault(0, "")
        return self._authenticated(method, params)

    def _multicall(self, params: list):
        calls = params[0] if params and isinstance(params[0], list) else params
        if len(calls) > 1:
            self.hit.tag("xmlrpc-multicall", "attack")
        out = []
        for c in calls[: MAX_CALLS * 2]:
            if not isinstance(c, dict):
                continue
            args = c.get("params", [])
            try:
                result = self.call(
                    _text(c.get("methodName", "")), args if isinstance(args, list) else [args], True
                )
                out.append([result])
            except Fault as f:
                out.append({"faultCode": f.code, "faultString": f.message})
        return out

    def _login(self, username: str, password: str):
        """Like WordPress: after one failure, every later login in this request fails."""
        if self.recorded >= MAX_CALLS:
            raise Fault(403, "Incorrect username or password.")
        self.recorded += 1
        user = None
        if self.auth_failed:
            self.hp.auth.record(self.hit, username, password, "xmlrpc")
        else:
            user = self.hp.auth.attempt(self.hit, username, password, "xmlrpc")
        if user is None:
            self.auth_failed = True
            raise Fault(403, "Incorrect username or password.")
        return user

    def _authenticated(self, method: str, params: list):
        prefix, name = method.split(".", 1)
        if method == "wp.getUsersBlogs":
            at = 0
        elif prefix == "blogger" or method in ("metaWeblog.deletePost", "metaWeblog.getUsersBlogs"):
            at = 1 if name in ("getUsersBlogs", "getUserInfo") else 2
        elif method == "wp.editPage":
            at = 2  # the page number comes first
        else:
            at = 1
        if len(params) < at + 2:
            raise Fault(400, "Insufficient arguments passed to this XML-RPC method.")
        user = self._login(_text(params[at]), _text(params[at + 1]))
        self.hit.tag("post-login-activity", "attack")
        cfg = self.hp.cfg
        if name == "getUsersBlogs":
            return [{"isAdmin": True, "url": cfg.url + "/", "blogid": "1", "blogName": cfg.title,
                     "xmlrpc": cfg.url + "/xmlrpc.php"}]
        if name in ("uploadFile", "newMediaObject"):
            return self._upload(params[at + 2] if len(params) > at + 2 else {})
        if name in ("newPost", "newPage"):
            return str(100 + int(time.time()) % 900)
        if name in ("getUserInfo", "getProfile", "getUser"):
            return {"user_id": str(user.id), "username": user.login, "nickname": user.name,
                    "roles": ["administrator"]}
        if name in ("getUsers", "getAuthors"):
            return [{"user_id": str(u.id), "user_login": u.login, "display_name": u.name}
                    for u in cfg.users]
        if name == "getOptions":
            from .. import WP_VERSION

            values = {"software_name": "WordPress", "software_version": WP_VERSION,
                      "blog_url": cfg.url, "blog_title": cfg.title}
            return {k: {"desc": k.replace("_", " ").title(), "readonly": True, "value": v}
                    for k, v in values.items()}
        if name.startswith(("edit", "delete", "set", "publish")):
            return True
        return []

    def _upload(self, data) -> dict:
        data = data if isinstance(data, dict) else {}
        name = (clean_path(_text(data.get("name", ""))) or "file").rsplit("/", 1)[-1]
        bits = data.get("bits", b"")
        bits = bits if isinstance(bits, bytes) else _text(bits).encode()
        self.hit.tag("file-upload", "attack")
        if bits:
            self.hp.keep(self.hit, bits, name)
        path = f"/wp-content/uploads/{datetime.now(timezone.utc):%Y/%m}/{name}"
        self.hp.store.plant({path: fake_output(bits)}, self.hit.ip)
        return {"id": str(100 + int(time.time()) % 900), "file": name,
                "url": self.hp.cfg.url + path, "type": _text(data.get("type", ""))[:100]}
