#!/usr/bin/env python3
"""One-command demo simulator: replays the safe sample data into a running PhishGuard server.

Open http://127.0.0.1:8000 first, then run:  python scripts/demo_simulator.py
The dashboard updates live. Only fake data is sent; no real link is ever visited.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request


def call(base: str, path: str, body: dict | None = None) -> dict:
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(base + path, data=data, headers={"Content-Type": "application/json"} if body is not None else {})
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read())


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--base", default="http://127.0.0.1:8000", help="server address")
    ap.add_argument("--delay", type=float, default=1.5, help="seconds between events")
    ap.add_argument("--reset", action="store_true", help="clear the dashboard first")
    args = ap.parse_args()
    if not args.base.startswith(("http://127.0.0.1", "http://localhost")):
        print("Refusing: the simulator only talks to a local server.", file=sys.stderr)
        return 2
    try:
        if args.reset:
            call(args.base, "/api/reset", {})
        for s in call(args.base, "/api/samples")["samples"]:
            entry = call(args.base, "/api/demo", {"name": s["name"]})
            print(f"{entry['level']:<6} {entry['score']:>3}  {entry['kind']:<5} {entry['target'][:70]}")
            time.sleep(args.delay)
    except (urllib.error.URLError, OSError):
        print("Could not reach the server. Start it with: python -m phishguard serve", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
