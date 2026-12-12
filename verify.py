#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Cross-platform, zero-dependency static integrity verifier for The Garden.

SECURITY DESIGN: This script NEVER executes JavaScript from `the-garden.html`.
It parses real HTML with Python's `html.parser.HTMLParser` (so commented-out
tags are ignored), checks every Content-Security-Policy directive token-by-token,
syntax-checks inline scripts with `node --check` only, checks for external URLs,
and verifies published SHA-256 digests in `RELEASE-HASHES.md`.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import re
import shutil
import subprocess
import tempfile
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parent

SHA256_TOKEN_RE = re.compile(r"^'sha256-[A-Za-z0-9+/]{43}='$")
URL_ATTRS = {"href", "src", "action", "formaction", "poster", "data", "xlink:href"}
ALLOWED_NS_PREFIXES = ("http://www.w3.org/",)

REQUIRED_EXACT_DIRECTIVES: dict[str, list[str]] = {
    "default-src": ["'none'"],
    "style-src": ["'unsafe-inline'"],
    "img-src": ["data:"],
    "connect-src": ["'none'"],
    "font-src": ["'none'"],
    "media-src": ["'none'"],
    "object-src": ["'none'"],
    "frame-src": ["'none'"],
    "worker-src": ["'none'"],
    "form-action": ["'none'"],
    "base-uri": ["'none'"],
}


class GardenHTMLParser(HTMLParser):
    """Real HTML parser — ignores comments and collects active meta/script/attr nodes."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.csp_metas: list[str] = []
        self.refresh_metas: list[str] = []
        self.scripts: list[tuple[dict[str, str | None], str]] = []
        self.attr_urls: list[tuple[str, str, str]] = []
        self._in_script = False
        self._script_attrs: dict[str, str | None] = {}
        self._script_chunks: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        amap = {k.lower(): v for k, v in attrs}
        for k, v in amap.items():
            if not v:
                continue
            val = v.strip()
            if k in URL_ATTRS and (
                re.match(r"^(?:https?:|javascript:|//)", val, flags=re.IGNORECASE)
                and not any(val.startswith(p) for p in ALLOWED_NS_PREFIXES)
            ):
                self.attr_urls.append((t, k, val))
        if t == "meta":
            he = (amap.get("http-equiv") or "").strip().lower()
            content = amap.get("content") or ""
            if he == "content-security-policy":
                self.csp_metas.append(content)
            elif he == "refresh":
                self.refresh_metas.append(content)
        elif t == "script":
            self._in_script = True
            self._script_attrs = amap
            self._script_chunks = []

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self._script_chunks.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "script" and self._in_script:
            self.scripts.append((self._script_attrs, "".join(self._script_chunks)))
            self._in_script = False
            self._script_attrs = {}
            self._script_chunks = []


def parse_csp(raw: str) -> dict[str, list[str]]:
    directives: dict[str, list[str]] = {}
    for part in raw.split(";"):
        part = part.strip()
        if not part:
            continue
        tokens = part.split()
        name = tokens[0].lower()
        if name in directives:
            raise SystemExit(f"FAILED: duplicate CSP directive: {name}")
        directives[name] = tokens[1:]
    return directives


def check_the_garden(node: str) -> int:
    app = ROOT / "the-garden.html"
    if not app.is_file():
        raise SystemExit(f"ERROR: missing {app.name}")
    text = app.read_text(encoding="utf-8")

    parser = GardenHTMLParser()
    parser.feed(text)
    parser.close()

    if parser.refresh_metas:
        raise SystemExit(f"FAILED: {app.name} must not contain <meta http-equiv='refresh'>")
    if len(parser.csp_metas) != 1:
        raise SystemExit(f"FAILED: {app.name} must contain exactly 1 active CSP <meta> tag (found {len(parser.csp_metas)})")
    if parser.attr_urls:
        raise SystemExit(f"FAILED: {app.name} contains disallowed external/JS attribute URLs: {parser.attr_urls[:5]}")

    csp = parse_csp(parser.csp_metas[0])
    for name, expected in REQUIRED_EXACT_DIRECTIVES.items():
        actual = csp.get(name)
        if actual != expected:
            raise SystemExit(f"FAILED: CSP directive '{name}' must be exactly {expected}, got {actual}")

    extra_directives = set(csp.keys()) - set(REQUIRED_EXACT_DIRECTIVES.keys()) - {"script-src"}
    if extra_directives:
        raise SystemExit(f"FAILED: unexpected CSP directive(s): {sorted(extra_directives)}")

    script_src = csp.get("script-src")
    if not script_src:
        raise SystemExit("FAILED: CSP missing script-src directive")
    for tok in script_src:
        if not SHA256_TOKEN_RE.match(tok):
            raise SystemExit(f"FAILED: script-src contains non-sha256 or unsafe token: {tok}")

    if not parser.scripts:
        raise SystemExit(f"FAILED: {app.name} has no inline <script> block")

    expected_hashes: list[str] = []
    with tempfile.TemporaryDirectory() as tmp:
        for idx, (attrs, body) in enumerate(parser.scripts, start=1):
            if "src" in attrs:
                raise SystemExit(f"FAILED: {app.name} script #{idx} must not have a src attribute")
            digest = base64.b64encode(hashlib.sha256(body.encode("utf-8")).digest()).decode("ascii")
            expected_hashes.append(f"'sha256-{digest}'")

            js_file = Path(tmp) / f"block_{idx}.js"
            js_file.write_text(body, encoding="utf-8")
            proc = subprocess.run([node, "--check", str(js_file)])
            if proc.returncode != 0:
                raise SystemExit(f"FAILED: {app.name} inline script #{idx} failed syntax-only node --check")

    if sorted(script_src) != sorted(expected_hashes):
        raise SystemExit(f"FAILED: CSP script-src hashes {script_src} do not match parsed scripts {expected_hashes}")

    # Raw-text scan for external http(s):// URLs (allowing W3C XML/SVG namespaces only)
    urls = re.findall(r"https?://[^\s\"'<>`)]+", text, flags=re.IGNORECASE)
    bad_urls = [u for u in urls if not any(u.startswith(p) for p in ALLOWED_NS_PREFIXES)]
    if bad_urls:
        raise SystemExit(f"FAILED: {app.name} contains external URLs: {bad_urls[:5]}")

    return len(parser.scripts)


def check_index_html() -> None:
    idx = ROOT / "index.html"
    if not idx.is_file():
        return
    text = idx.read_text(encoding="utf-8")
    parser = GardenHTMLParser()
    parser.feed(text)
    parser.close()
    if parser.scripts:
        raise SystemExit("FAILED: index.html must not contain <script> elements")
    if len(parser.csp_metas) != 1:
        raise SystemExit(f"FAILED: index.html must contain exactly 1 active CSP <meta> tag (found {len(parser.csp_metas)})")
    csp = parse_csp(parser.csp_metas[0])
    if csp.get("default-src") != ["'none'"] or csp.get("base-uri") != ["'none'"]:
        raise SystemExit(f"FAILED: index.html CSP weakened: {csp}")
    if parser.attr_urls:
        raise SystemExit(f"FAILED: index.html contains external URLs: {parser.attr_urls[:5]}")
    for r in parser.refresh_metas:
        if r.strip().lower() != "0; url=the-garden.html":
            raise SystemExit(f"FAILED: index.html refresh target must be local the-garden.html, got {r!r}")


def check_release_hashes() -> None:
    rh = ROOT / "RELEASE-HASHES.md"
    if not rh.is_file():
        raise SystemExit("FAILED: missing RELEASE-HASHES.md")
    doc = rh.read_text(encoding="utf-8")
    entries = re.findall(r"^\s*([0-9a-f]{64})\s{2}([^\s]+)\s*$", doc, flags=re.MULTILINE)
    if not entries:
        raise SystemExit("FAILED: no SHA-256 entries found in RELEASE-HASHES.md")
    seen = set()
    for expected, rel in entries:
        seen.add(rel)
        fp = ROOT / rel
        if not fp.is_file():
            raise SystemExit(f"FAILED: RELEASE-HASHES.md lists missing file: {rel}")
        actual = hashlib.sha256(fp.read_bytes()).hexdigest()
        if actual != expected:
            raise SystemExit(
                f"FAILED: SHA-256 mismatch for {rel}!\n"
                f"  expected (RELEASE-HASHES.md): {expected}\n"
                f"  actual (disk):                {actual}"
            )
    for req in ("the-garden.html", "index.html"):
        if (ROOT / req).is_file() and req not in seen:
            raise SystemExit(f"FAILED: RELEASE-HASHES.md must pin {req}")
    print(f"OK: RELEASE-HASHES.md verified ({len(entries)} file(s))")


def main() -> int:
    ap = argparse.ArgumentParser(description="Static integrity verifier for The Garden (zero JS execution)")
    ap.add_argument("--skip-release-hash", action="store_true", help="Skip RELEASE-HASHES.md check during local edits")
    args = ap.parse_args()

    node = shutil.which("node")
    if not node:
        raise SystemExit("ERROR: `node` (18+) not found on PATH.")

    n_scripts = check_the_garden(node)
    check_index_html()
    if not args.skip_release_hash:
        check_release_hashes()

    print(f"OK: the-garden.html ({n_scripts} inline script(s), HTMLParser CSP token-locked, syntax-only node --check, 0 external URLs)")
    print("ALL THE GARDEN CHECKS OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
