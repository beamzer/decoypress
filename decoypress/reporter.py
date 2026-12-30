"""Optional reporting of attackers to AbuseIPDB. Off by default, dry run first."""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request

from . import analysis
from .config import Config
from .store import Store

log = logging.getLogger("decoypress.abuseipdb")
API = "https://api.abuseipdb.com/api/v2/report"
COOLDOWN = 86400  # at most one report per address per day
BRUTE_FORCE, WEB_ATTACK = "18", "21"


class RateLimited(Exception):
    pass


def describe(db, ip: str, start: float) -> tuple[str, str]:
    """Categories and comment. Contains only our own counts and tags, never captured
    text, passwords or the name of this honeypot."""
    logins = db.execute(
        "SELECT COUNT(*) FROM credentials WHERE ip=? AND ts>=?", (ip, start)
    ).fetchone()[0]
    other = db.execute(
        "SELECT COUNT(*) FROM events WHERE ip=? AND ts>=? AND severity='attack'"
        " AND id NOT IN (SELECT event_id FROM credentials WHERE ip=? AND event_id IS NOT NULL)",
        (ip, start, ip),
    ).fetchone()[0]
    cves = [
        r[0] for r in db.execute(
            "SELECT DISTINCT tag FROM event_tags t JOIN events e ON e.id=t.event_id"
            " WHERE e.ip=? AND e.ts>=? AND tag LIKE 'CVE-%' ORDER BY tag LIMIT 5", (ip, start))
        if re.fullmatch(r"CVE-\d{4}-\d{4,}", r[0])
    ]
    parts, categories = [], []
    if logins:
        parts.append(f"{logins} WordPress login attempts")
        categories.append(BRUTE_FORCE)
    if other or not logins:
        parts.append(f"{other} web attack requests" + (f" ({', '.join(cves)})" if cves else ""))
        categories.append(WEB_ATTACK)
    return ",".join(categories), "WordPress honeypot: " + ", ".join(parts)


def send(key: str, ip: str, categories: str, comment: str) -> None:
    data = urllib.parse.urlencode({"ip": ip, "categories": categories, "comment": comment})
    request = urllib.request.Request(
        API, data.encode(), {"Key": key, "Accept": "application/json", "User-Agent": "decoypress"}
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as r:
            json.load(r)
    except urllib.error.HTTPError as e:
        if e.code == 429:
            raise RateLimited from e
        raise


def run_once(cfg: Config, store: Store, key: str, sender=send) -> int:
    """Report everyone who qualifies. Returns the number of (dry-run) reports."""
    db, start, done = store.db, analysis.since(1), 0
    dry = cfg.abuse_dry_run
    for row in analysis.attackers(db, start, cfg.abuse_min_events):
        ip = row["ip"]
        if cfg.allowlisted(ip) or not ipaddress.ip_address(ip).is_global:
            continue
        # A dry run must not hold back the first real report.
        if db.execute(
            "SELECT 1 FROM reports WHERE ip=? AND ts>? AND dry_run<=?",
            (ip, time.time() - COOLDOWN, int(dry)),
        ).fetchone():
            continue
        categories, comment = describe(db, ip, start)
        if dry:
            log.info("dry run, would report %s [%s] %s", ip, categories, comment)
        else:
            try:
                sender(key, ip, categories, comment)
            except RateLimited:
                log.warning("AbuseIPDB daily limit reached, continuing later")
                break
            except (OSError, ValueError) as e:
                log.warning("reporting %s failed: %s", ip, e)
                continue
            log.info("reported %s [%s] %s", ip, categories, comment)
        db.execute("INSERT INTO reports VALUES (?,?,?)", (ip, time.time(), int(dry)))
        done += 1
    return done


def run(cfg: Config, once: bool = False) -> None:
    key = os.environ.get("ABUSEIPDB_API_KEY", "").strip()
    if not cfg.abuse_dry_run and not key:
        raise SystemExit("ABUSEIPDB_API_KEY is not set; set it, or use dry_run = true")
    store = Store(cfg.data_dir)
    while True:
        try:
            run_once(cfg, store, key)
        except Exception:
            log.exception("reporting round failed")
        if once:
            return
        time.sleep(900)
