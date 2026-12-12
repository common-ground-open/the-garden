#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Start Common Ground — Forest Seed locally on 127.0.0.1 (Python 3.9+ stdlib)."""

from __future__ import annotations

import argparse
import threading
import webbrowser
from pathlib import Path

from seed_core import create_server

HERE = Path(__file__).resolve().parent


def main() -> int:
    ap = argparse.ArgumentParser(description="Common Ground — Forest Seed (local 127.0.0.1 companion)")
    ap.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1 loopback only)")
    ap.add_argument("--port", type=int, default=8765, help="Local port (default: 8765)")
    ap.add_argument("--db", type=Path, default=HERE / "seed_data" / "seed.db", help="SQLite database path")
    ap.add_argument("--no-browser", action="store_true", help="Do not auto-open browser")
    args = ap.parse_args()

    srv = create_server(HERE, args.db, host=args.host, port=args.port)
    port = srv.server_address[1]
    url = f"http://{args.host}:{port}/"

    print("==========================================================")
    print("  Common Ground — Forest Seed (Local Companion)")
    print(f"  Local URL:  {url}")
    print(f"  SQLite DB:  {args.db}")
    print("  LLM Mode:   Air-Gapped by default (Ollama/OpenRouter in UI)")
    print("  Press Ctrl+C to stop.")
    print("==========================================================")

    if not args.no_browser:
        threading.Timer(0.45, lambda: webbrowser.open(url)).start()

    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping Forest Seed cleanly...")
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
