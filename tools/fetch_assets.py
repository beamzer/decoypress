#!/usr/bin/env python3
"""Download the official WordPress release and keep only its static files.

Usage: fetch_assets.py [destination]    (default: ./assets)

The checksum is pinned. No PHP file is ever written to disk.
"""

import hashlib
import io
import sys
import urllib.request
import zipfile
from pathlib import Path, PurePosixPath

VERSION = "6.8.1"
SHA256 = "29c612170f0d206e89a1390804b6f949bfbb01b827aed38f2296226fb9b573d6"
URL = f"https://downloads.wordpress.org/release/wordpress-{VERSION}.zip"
KEEP = {".css", ".js", ".png", ".gif", ".jpg", ".jpeg", ".svg", ".webp", ".ico",
        ".woff", ".woff2", ".ttf", ".eot", ".html", ".txt", ".json"}


def main() -> None:
    dest = Path(sys.argv[1] if len(sys.argv) > 1 else "assets")
    with urllib.request.urlopen(URL, timeout=120) as r:
        data = r.read()
    digest = hashlib.sha256(data).hexdigest()
    if digest != SHA256:
        sys.exit(f"checksum mismatch for {URL}: got {digest}")
    count = 0
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for info in z.infolist():
            path = PurePosixPath(info.filename)
            if info.is_dir() or path.suffix.lower() not in KEEP:
                continue
            if path.parts[0] != "wordpress" or ".." in path.parts:
                continue
            target = dest.joinpath(*path.parts[1:])
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(z.read(info))
            count += 1
    print(f"WordPress {VERSION}: {count} static files in {dest}")


if __name__ == "__main__":
    main()
