#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Cross-platform, zero-dependency verification runner for The Garden.

Verifies:
1. Strict Content-Security-Policy meta tag locking all network directives and
   matching exact SHA-256 hashes of every inline <script> block (no unsafe-inline).
2. Zero external http(s):// URLs (only standard W3C XML/SVG namespaces).
3. Valid JavaScript syntax in every inline <script> block via `node --check`.
"""

from __future__ import annotations

import base64
import hashlib
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def main() -> int:
    node = shutil.which("node")
    if not node:
        raise SystemExit("ERROR: `node` (18+) not found on PATH.")

    app = ROOT / "the-garden.html"
    if not app.is_file():
        raise SystemExit(f"ERROR: missing {app.name}")

    text = app.read_text(encoding="utf-8")

    # 1. Verify strict CSP meta tag
    csp_match = re.search(
        r'<meta\s+http-equiv="Content-Security-Policy"\s+content="([^"]+)"',
        text,
        flags=re.IGNORECASE,
    )
    if not csp_match:
        raise SystemExit(f"FAILED: {app.name} is missing a Content-Security-Policy meta tag")
    csp = csp_match.group(1)

    for required in ("default-src 'none'", "connect-src 'none'", "form-action 'none'", "base-uri 'none'"):
        if required not in csp:
            raise SystemExit(f"FAILED: CSP missing required directive: {required}")

    script_src_match = re.search(r"script-src\s+([^;]+)", csp)
    if not script_src_match:
        raise SystemExit("FAILED: CSP missing script-src directive")
    script_src = script_src_match.group(1)
    if "'unsafe-inline'" in script_src or "'unsafe-eval'" in script_src:
        raise SystemExit(f"FAILED: script-src must not allow unsafe-inline or unsafe-eval: {script_src}")

    # 2. Validate every inline <script> block + verify exact SHA-256 hashes against CSP
    scripts = re.findall(r"<script(?:\s[^>]*)?>(.*?)</script>", text, flags=re.DOTALL | re.IGNORECASE)
    if not scripts:
        raise SystemExit(f"FAILED: {app.name} has no inline <script> block")

    expected_hashes = []
    with tempfile.TemporaryDirectory() as tmp:
        for idx, body in enumerate(scripts, start=1):
            digest = base64.b64encode(hashlib.sha256(body.encode("utf-8")).digest()).decode("ascii")
            token = f"'sha256-{digest}'"
            expected_hashes.append(token)
            if token not in script_src:
                raise SystemExit(f"FAILED: inline script #{idx} hash {token} missing from CSP script-src")

            js_file = Path(tmp) / f"block_{idx}.js"
            js_file.write_text(body, encoding="utf-8")
            proc = subprocess.run([node, "--check", str(js_file)])
            if proc.returncode != 0:
                raise SystemExit(f"FAILED: {app.name} inline script #{idx} failed node --check")

    csp_hashes = re.findall(r"'sha256-[A-Za-z0-9+/=]+'", script_src)
    if sorted(csp_hashes) != sorted(expected_hashes):
        raise SystemExit(f"FAILED: CSP script-src hashes {csp_hashes} do not match scripts {expected_hashes}")

    # 3. Zero external http(s):// URLs (allow standard XML/SVG namespace URIs only)
    urls = re.findall(r"https?://[^\s\"'<>`)]+", text, flags=re.IGNORECASE)
    bad_urls = [u for u in urls if not u.startswith("http://www.w3.org/")]
    if bad_urls:
        raise SystemExit(f"FAILED: {app.name} contains external URLs: {bad_urls[:5]}")

    print(f"OK: {app.name} ({len(scripts)} inline script block(s), CSP sha256-locked, 0 external URLs)")
    print("ALL THE GARDEN CHECKS OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
