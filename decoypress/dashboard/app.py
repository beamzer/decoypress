"""Private dashboard. Reads the database; shows attacker data as plain text only."""

from __future__ import annotations

import json
from urllib.parse import urlencode

import jinja2
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.responses import HTMLResponse, Response
from starlette.routing import Route

from .. import analysis
from ..config import Config
from ..payloads import Vault
from ..store import Store

HEADERS = {
    # No scripts at all: captured markup stays inert even if escaping ever failed.
    "Content-Security-Policy": "default-src 'none'; style-src 'self'; form-action 'self'; "
    "base-uri 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}
PERIODS = {"1": "24 hours", "7": "7 days", "30": "30 days", "90": "90 days"}
SERIES = [("attack", "Attacks"), ("probe", "Probes"), ("info", "Other visits")]
PAGE = 100


def size(n: int) -> str:
    for unit in ("B", "KB", "MB"):
        if n < 1024 or unit == "MB":
            return f"{n:.0f} {unit}" if unit == "B" or n >= 100 else f"{n:.1f} {unit}"
        n /= 1024


def printable(data: bytes) -> str:
    """Text for display; binary data becomes a hex dump."""
    if data and sum(b < 9 or 13 < b < 32 for b in data[:2048]) > len(data[:2048]) * 0.1:
        return "\n".join(
            f"{i:06x}  {data[i:i+16].hex(' '):<47}  "
            + "".join(chr(b) if 32 <= b < 127 else "." for b in data[i : i + 16])
            for i in range(0, min(len(data), 2048), 16)
        )
    return data.decode("utf-8", "replace")


def nice_max(n: int) -> int:
    base = 1
    while True:
        for m in (4, 6, 8, 10, 12, 16, 20):
            if n <= m * base:
                return m * base
        base *= 10


def chart(buckets: list[dict], step: int) -> dict:
    """Geometry of the stacked column chart, as plain SVG attributes."""
    width, height, left, bottom = 960, 240, 48, 24
    top = nice_max(max((b["attack"] + b["probe"] + b["info"] for b in buckets), default=0))
    slot = (width - left) / max(len(buckets), 1)
    bar = min(24, max(2, slot - 2))
    plot = height - bottom - 8
    columns = []
    for i, b in enumerate(buckets):
        x, y, parts = left + i * slot + (slot - bar) / 2, height - bottom, []
        for key, _ in SERIES:
            if b[key]:
                h = max(b[key] / top * plot, 1.5)
                parts.append({"key": key, "y": round(y - h, 2), "h": round(max(h - 2, 1), 2)})
                y -= h
        when = analysis.utc(b["t"], "%b %d, %H:%M" if step < 86400 else "%a %b %d")
        columns.append({"x": round(x, 2), "slot_x": round(left + i * slot, 2), "parts": parts,
                        "when": when, **b})
    every = max(1, len(buckets) // 8)
    labels = [{"x": round(left + (i + 0.5) * slot, 1),
               "text": analysis.utc(b["t"], "%H:%M" if step == 3600 else "%b %d")}
              for i, b in enumerate(buckets)
              if (b["t"] % 86400 == 0 if step == 6 * 3600 else i % every == 0)]
    ticks = [{"y": round(height - bottom - f * plot, 1), "text": f"{int(top * f):,}"} for f in (0, 0.5, 1)]
    return {"width": width, "height": height, "left": left, "bar": round(bar, 2),
            "slot": round(slot, 2), "plot": plot, "columns": columns, "labels": labels, "ticks": ticks}


def create_app(cfg: Config) -> Starlette:
    store = Store(cfg.data_dir)
    db, vault = store.db, Vault(store, cfg.payload_quota)
    env = jinja2.Environment(
        loader=jinja2.PackageLoader("decoypress.dashboard"), autoescape=True,
        trim_blocks=True, lstrip_blocks=True,
    )
    env.filters.update(utc=analysis.utc, size=size, number=lambda n: f"{n:,}", fromjson=json.loads)
    env.globals.update(cfg=cfg, periods=PERIODS, series=SERIES)

    def render(name: str, request, status: int = 200, **ctx):
        days = request.query_params.get("days", "7")
        days = days if days in PERIODS else "7"

        def link(path="", **changes):
            q = {**request.query_params, **changes}
            return path + "?" + urlencode({k: v for k, v in q.items() if v not in (None, "")})

        html = env.get_template(name).render(days=days, link=link, path=request.url.path, **ctx)
        return HTMLResponse(html, status, HEADERS)

    def start(request) -> tuple[int, float]:
        days = request.query_params.get("days", "7")
        days = int(days) if days in PERIODS else 7
        return days, analysis.since(days)

    def overview(request):
        days, begin = start(request)
        step = {1: 3600, 7: 6 * 3600}.get(days, 86400)
        buckets = analysis.activity(db, begin, step)
        return render(
            "overview.html", request, title="Overview",
            totals=analysis.totals(db, begin), chart=chart(buckets, step),
            ips=analysis.top_ips(db, begin), tags=analysis.top_tags(db, begin),
            usernames=analysis.top_credentials(db, begin, "username", 10),
            passwords=analysis.top_credentials(db, begin, "password", 10),
        )

    def events(request):
        _, begin = start(request)
        q = request.query_params
        where, args = ["ts>=?"], [begin]
        if q.get("ip"):
            where.append("ip=?")
            args.append(q["ip"].strip())
        if q.get("severity") in ("attack", "probe", "info"):
            where.append("severity=?")
            args.append(q["severity"])
        if q.get("tag"):
            where.append("id IN (SELECT event_id FROM event_tags WHERE tag=?)")
            args.append(q["tag"].strip())
        if q.get("before", "").isdigit():
            where.append("id<?")
            args.append(int(q["before"][:18]))
        rows = db.execute(
            "SELECT id, ts, ip, method, path, query, status, severity, tags, body_size FROM events"
            f" WHERE {' AND '.join(where)} ORDER BY id DESC LIMIT ?", (*args, PAGE)
        ).fetchall()
        return render("events.html", request, title="Requests", rows=rows, q=q,
                      more=rows[-1]["id"] if len(rows) == PAGE else None)

    def event(request):
        row = db.execute("SELECT * FROM events WHERE id=?", (request.path_params["id"],)).fetchone()
        if row is None:
            return render("missing.html", request, 404, title="Not found")
        creds = db.execute("SELECT * FROM credentials WHERE event_id=? LIMIT 200", (row["id"],)).fetchall()
        files = db.execute("SELECT * FROM sightings WHERE event_id=?", (row["id"],)).fetchall()
        posts = db.execute("SELECT * FROM posts WHERE event_id=? ORDER BY id", (row["id"],)).fetchall()
        return render("event.html", request, title=f"Request {row['id']}", e=row, creds=creds,
                      files=files, posts=[analysis.with_hosts(p) for p in posts], body=printable(row["body"] or b""))

    def address(request):
        ip = request.path_params["ip"]
        summary = db.execute(
            "SELECT COUNT(*) events, SUM(severity='attack') attacks, MIN(ts) first, MAX(ts) last"
            " FROM events WHERE ip=?", (ip,)).fetchone()
        if not summary["events"]:
            return render("missing.html", request, 404, title="Not found")
        rows = db.execute(
            "SELECT id, ts, ip, method, path, query, status, severity, tags, body_size FROM events"
            " WHERE ip=? ORDER BY id DESC LIMIT 200", (ip,)).fetchall()
        creds = db.execute(
            "SELECT * FROM credentials WHERE ip=? ORDER BY id DESC LIMIT 100", (ip,)).fetchall()
        agents = db.execute(
            "SELECT user_agent, COUNT(*) n FROM events WHERE ip=? GROUP BY 1 ORDER BY n DESC LIMIT 10",
            (ip,)).fetchall()
        files = db.execute("SELECT * FROM sightings WHERE ip=? ORDER BY ts DESC LIMIT 50", (ip,)).fetchall()
        posts = db.execute("SELECT * FROM posts WHERE ip=? ORDER BY id DESC LIMIT 50", (ip,)).fetchall()
        return render("address.html", request, title=ip, ip=ip, s=summary, rows=rows, creds=creds,
                      agents=agents, files=files, posts=[analysis.with_hosts(p) for p in posts])

    def posts(request):
        _, begin = start(request)
        return render("posts.html", request, title="Posts", rows=analysis.recent_posts(db, begin, 300))

    def post(request):
        row = db.execute("SELECT * FROM posts WHERE id=?", (request.path_params["id"],)).fetchone()
        if row is None:
            return render("missing.html", request, 404, title="Not found")
        return render("post.html", request, title=row["title"] or "(no title)", p=row)

    def payloads(request):
        _, begin = start(request)
        return render("payloads.html", request, title="Payloads",
                      rows=analysis.recent_payloads(db, begin, 200))

    def payload(request):
        sha = request.path_params["sha"]
        row = db.execute("SELECT * FROM payloads WHERE sha256=?", (sha,)).fetchone()
        if row is None:
            return render("missing.html", request, 404, title="Not found")
        seen = db.execute(
            "SELECT * FROM sightings WHERE sha256=? ORDER BY ts DESC LIMIT 100", (sha,)).fetchall()
        content = vault.preview(sha)
        return render("payload.html", request, title="Payload", p=row, seen=seen,
                      content=None if content is None else printable(content))

    def logins(request):
        _, begin = start(request)
        rows = db.execute(
            "SELECT * FROM credentials WHERE ts>=? ORDER BY id DESC LIMIT 300", (begin,)).fetchall()
        return render("logins.html", request, title="Logins", rows=rows)

    def style(request):
        source = env.loader.get_source(env, "style.css")[0]
        return Response(source, headers={**HEADERS, "Content-Type": "text/css"})

    app = Starlette(
        routes=[
            Route("/", overview), Route("/events", events), Route("/events/{id:int}", event),
            Route("/ip/{ip}", address), Route("/payloads", payloads),
            Route("/payloads/{sha}", payload), Route("/logins", logins), Route("/style.css", style),
            Route("/posts", posts), Route("/posts/{id:int}", post),
        ],
        # Refuses other host names, so a website you visit can't reach this by DNS rebinding.
        middleware=[Middleware(TrustedHostMiddleware,
                               allowed_hosts=["localhost", "127.0.0.1", "[::1]"])],
    )
    app.state.store = store
    return app
