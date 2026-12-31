"""Queries shared by the dashboard, the reports, the blocklist and abuse reporting."""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone

from .posts import hosts

# Tags that say where something happened, not what it was about.
_NOISE = ("login-attempt", "login-page", "admin-area", "rest-api", "xmlrpc", "not-found",
          "post-login-activity")


def since(days: float) -> float:
    return time.time() - days * 86400


def totals(db, start: float) -> dict:
    row = db.execute(
        "SELECT COUNT(*) events, COUNT(DISTINCT ip) ips,"
        " COALESCE(SUM(severity='attack'),0) attacks FROM events WHERE ts>=?", (start,)
    ).fetchone()
    creds = db.execute(
        "SELECT COUNT(*) n, COALESCE(SUM(accepted),0) ok FROM credentials WHERE ts>=?", (start,)
    ).fetchone()
    files = db.execute(
        "SELECT COUNT(DISTINCT sha256) FROM sightings WHERE ts>=?", (start,)
    ).fetchone()[0]
    return {**dict(row), "logins": creds["n"], "accepted": creds["ok"], "payloads": files}


def activity(db, start: float, step: int) -> list[dict]:
    """Events per time bucket and severity, including empty buckets."""
    now = time.time()
    first = int(start // step) * step
    buckets = {t: {"t": t, "attack": 0, "probe": 0, "info": 0}
               for t in range(first, int(now) + 1, step)}
    for t, severity, n in db.execute(
        "SELECT CAST(ts/? AS INTEGER)*? b, severity, COUNT(*) FROM events WHERE ts>=? GROUP BY 1,2",
        (step, step, start),
    ):
        if t in buckets:
            buckets[t][severity] = n
    return list(buckets.values())


def top_ips(db, start: float, limit: int = 15) -> list:
    return db.execute(
        "SELECT ip, COUNT(*) events, SUM(severity='attack') attacks, MIN(ts) first, MAX(ts) last"
        " FROM events WHERE ts>=? GROUP BY ip ORDER BY attacks DESC, events DESC LIMIT ?",
        (start, limit),
    ).fetchall()


def top_tags(db, start: float, limit: int = 15) -> list:
    """What probes and attacks were about. Ordinary visits have tags too, but no target."""
    marks = ",".join("?" * len(_NOISE))
    return db.execute(
        "SELECT tag, COUNT(*) events, COUNT(DISTINCT e.ip) ips FROM event_tags t"
        " JOIN events e ON e.id=t.event_id"
        f" WHERE t.ts>=? AND e.severity<>'info' AND tag NOT IN ({marks}) GROUP BY tag ORDER BY events DESC LIMIT ?",
        (start, *_NOISE, limit),
    ).fetchall()


def top_credentials(db, start: float, column: str, limit: int = 15) -> list:
    assert column in ("username", "password")
    return db.execute(
        f"SELECT {column} value, COUNT(*) n, COUNT(DISTINCT ip) ips FROM credentials"
        " WHERE ts>=? GROUP BY 1 ORDER BY n DESC LIMIT ?",
        (start, limit),
    ).fetchall()


def recent_payloads(db, start: float, limit: int = 50) -> list:
    return db.execute(
        "SELECT p.sha256, p.size, p.stored_size, MAX(s.ts) last, COUNT(*) n,"
        " COUNT(DISTINCT s.ip) ips, MAX(s.filename) filename FROM sightings s"
        " JOIN payloads p USING (sha256) WHERE s.ts>=? GROUP BY p.sha256 ORDER BY last DESC LIMIT ?",
        (start, limit),
    ).fetchall()


def recent_posts(db, start: float, limit: int = 100) -> list[dict]:
    rows = db.execute(
        "SELECT id, event_id, ts, ip, source, title, substr(content, 1, 200) start, links"
        " FROM posts WHERE ts>=? ORDER BY id DESC LIMIT ?", (start, limit)).fetchall()
    return [with_hosts(r) for r in rows]


def with_hosts(row) -> dict:
    return {**dict(row), "hosts": hosts(json.loads(row["links"]))}


def attackers(db, start: float, minimum: int) -> list:
    """Addresses with at least `minimum` attack events: the basis for blocking."""
    return db.execute(
        "SELECT ip, COUNT(*) attacks, MAX(ts) last FROM events"
        " WHERE ts>=? AND severity='attack' GROUP BY ip HAVING attacks>=? ORDER BY attacks DESC",
        (start, minimum),
    ).fetchall()


def utc(ts: float, fmt: str = "%Y-%m-%d %H:%M") -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime(fmt)


def markdown_report(db, days: int, title: str) -> str:
    """A summary for a file or an email. Attacker-controlled text goes in code spans."""
    start = since(days)
    t = totals(db, start)

    def code(value: object) -> str:
        text = "".join(c if c.isprintable() else "\N{REPLACEMENT CHARACTER}" for c in str(value))
        text = text[:80].replace("`", "'").replace("|", "\\|")
        return f"`{text}`" if text.strip() else "(empty)"

    def table(head: str, rows) -> list[str]:
        rows = list(rows)
        if not rows:
            return ["None in this period.", ""]
        columns = head.split("|")
        return [f"| {' | '.join(columns)} |", "|" + "---|" * len(columns),
                *(f"| {' | '.join(map(str, r))} |" for r in rows), ""]

    lines = [
        f"# Honeypot report: {title}", "",
        f"{utc(start)} to {utc(time.time())} UTC", "",
        f"- **{t['events']:,}** requests from **{t['ips']:,}** addresses, "
        f"of which **{t['attacks']:,}** attacks",
        f"- **{t['logins']:,}** login attempts, **{t['accepted']:,}** let in",
        f"- **{t['payloads']:,}** distinct payloads captured", "",
        "## Most active addresses", "",
        *table("Address|Attacks|Requests|Last seen (UTC)",
               ((code(r["ip"]), r["attacks"], r["events"], utc(r["last"])) for r in top_ips(db, start, 10))),
        "## What they were after", "",
        *table("Tag|Requests|Addresses",
               ((code(r["tag"]), r["events"], r["ips"]) for r in top_tags(db, start, 15))),
        "## Most tried usernames", "",
        *table("Username|Attempts|Addresses",
               ((code(r["value"]), r["n"], r["ips"]) for r in top_credentials(db, start, "username", 10))),
        "## Captured payloads", "",
        *table("SHA-256|Filename|Size|Seen",
               ((code(r["sha256"]), code(r["filename"]), r["size"], r["n"]) for r in recent_payloads(db, start, 15))),
        "## Posts by intruders", "",
        *table("Title|Links to|Address",
               ((code(r["title"]), code(" ".join(r["hosts"])), code(r["ip"]))
                for r in recent_posts(db, start, 15))),
    ]
    return "\n".join(lines)
