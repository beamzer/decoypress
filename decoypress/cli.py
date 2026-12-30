"""Command line entry point."""

from __future__ import annotations

import argparse
import logging
import os

from . import __version__, analysis, config
from .store import Store


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(prog="decoypress", description="A WordPress honeypot.")
    p.add_argument("--version", action="version", version=__version__)
    p.add_argument("-c", "--config", help="path to config.toml (or set DECOYPRESS_CONFIG)")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("serve", help="run the honeypot")
    s.add_argument("--uds", help="listen on this Unix socket (recommended)")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8080)

    d = sub.add_parser("dashboard", help="run the private dashboard")
    d.add_argument("--host", default="127.0.0.1")
    d.add_argument("--port", type=int, default=8081)

    r = sub.add_parser("report", help="print a Markdown summary")
    r.add_argument("--days", type=int, default=7)

    b = sub.add_parser("blocklist", help="print attacking addresses, one per line")
    b.add_argument("--days", type=int)
    b.add_argument("--min-events", type=int)

    sub.add_parser("purge", help="apply the retention period now")
    a = sub.add_parser("abuseipdb", help="report attackers to AbuseIPDB")
    a.add_argument("--once", action="store_true")

    args = p.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    os.umask(0o027)
    try:
        cfg = config.load(args.config)
    except (OSError, ValueError, KeyError) as e:
        p.exit(2, f"decoypress: cannot load configuration: {e}\n")

    match args.command:
        case "serve":
            from .app import create_app

            _uvicorn(create_app(cfg), uds=args.uds, host=args.host, port=args.port)
        case "dashboard":
            from .dashboard.app import create_app

            _uvicorn(create_app(cfg), host=args.host, port=args.port)
        case "report":
            print(analysis.markdown_report(Store(cfg.data_dir).db, args.days, cfg.title))
        case "blocklist":
            days = args.days or cfg.block_days
            rows = analysis.attackers(
                Store(cfg.data_dir).db, analysis.since(days), args.min_events or cfg.block_min_events
            )
            for row in rows:
                if not cfg.allowlisted(row["ip"]) and row["ip"] != "0.0.0.0":
                    print(row["ip"])
        case "purge":
            print(f"removed {Store(cfg.data_dir).purge(cfg.retention_days)} events")
        case "abuseipdb":
            from . import reporter

            reporter.run(cfg, once=args.once)


def _uvicorn(app, *, uds=None, host=None, port=None) -> None:
    import uvicorn

    uvicorn.run(
        app,
        uds=uds,
        host=host,
        port=port,
        access_log=False,
        server_header=False,
        proxy_headers=False,  # we read X-Real-IP ourselves
        timeout_keep_alive=15,
        limit_concurrency=200,
        log_config=None,
    )


if __name__ == "__main__":
    main()
