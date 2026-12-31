"""One incoming request, parsed the forgiving way PHP does it."""

from __future__ import annotations

import ipaddress
import posixpath
import re
import time
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, unquote

from python_multipart.multipart import FormParser, parse_options_header

SEVERITIES = ("info", "probe", "attack")


@dataclass
class Hit:
    ip: str
    method: str
    raw_path: str
    raw_query: str
    header_list: list[tuple[str, str]]
    body: bytes = b""
    body_size: int = 0
    too_large: bool = False
    ts: float = field(default_factory=time.time)

    tags: set[str] = field(default_factory=set)
    severity: str = "info"
    credential_ids: list[int] = field(default_factory=list)
    payloads: list[tuple[str, str]] = field(default_factory=list)
    posts: list = field(default_factory=list)

    def __post_init__(self):
        self.headers = {k.lower(): v for k, v in self.header_list}
        self.path = _normalise(self.raw_path)
        self.query = _pairs(self.raw_query)
        self.cookies = _cookies(self.headers.get("cookie", ""))
        self.form: dict[str, str] = {}
        self.files: list[tuple[str, str, bytes]] = []  # (field, filename, content)
        ctype = self.headers.get("content-type", "")
        if self.body and ctype.lower().startswith("multipart/form-data"):
            self._multipart(ctype)
        elif self.body and "xml" not in ctype and "json" not in ctype:
            self.form = _pairs(self.body[: 1024 * 1024].decode("utf-8", "replace"))

    def tag(self, name: str, severity: str = "info") -> None:
        self.tags.add(name)
        if SEVERITIES.index(severity) > SEVERITIES.index(self.severity):
            self.severity = severity

    def param(self, name: str) -> str:
        """Like PHP's $_REQUEST: POST wins over GET."""
        return self.form.get(name, self.query.get(name, ""))

    def _multipart(self, ctype: str) -> None:
        def on_field(f):
            if len(self.form) < 2000:
                name = (f.field_name or b"").decode("utf-8", "replace")
                self.form[name] = (f.value or b"").decode("utf-8", "replace")

        def on_file(f):
            if len(self.files) < 50:
                f.file_object.seek(0)
                self.files.append(
                    (
                        (f.field_name or b"").decode("utf-8", "replace"),
                        (f.file_name or b"").decode("utf-8", "replace") or "unnamed",
                        f.file_object.read(),
                    )
                )

        try:
            _, options = parse_options_header(ctype)
            parser = FormParser(
                "multipart/form-data",
                on_field,
                on_file,
                boundary=options.get(b"boundary"),
                # Keep files in memory: attacker data never touches a temp directory.
                config={"MAX_MEMORY_FILE_SIZE": len(self.body) + 1},
            )
            parser.write(self.body)
            parser.finalize()
        except Exception:  # broken multipart is common in the wild; the raw body is kept
            self.tag("malformed-body")


def client_ip(header: str, fallback: str) -> str:
    """The address set by our own web server, or a clearly invalid placeholder."""
    for candidate in (header.strip(), fallback):
        try:
            addr = ipaddress.ip_address(candidate)
        except ValueError:
            continue
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
            addr = addr.ipv4_mapped
        return str(addr)
    return "0.0.0.0"


def _normalise(raw: str) -> str:
    path = unquote(raw, errors="replace")
    clean = posixpath.normpath(re.sub("/+", "/", "/" + path))
    return clean + "/" if path.endswith("/") and clean != "/" else clean


def _pairs(text: str) -> dict[str, str]:
    try:
        return dict(parse_qsl(text, keep_blank_values=True, max_num_fields=2000))
    except ValueError:
        return {}


def _cookies(header: str) -> dict[str, str]:
    out = {}
    for part in header.split(";"):
        name, sep, value = part.strip().partition("=")
        if sep:
            out[name] = value.strip('"')
    return out
