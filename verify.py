#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Cross-platform, zero-dependency verification runner for The Garden.

Verifies:
1. Strict Content-Security-Policy meta tag locking all network directives and
   matching exact SHA-256 hashes of every inline <script> block (no unsafe-inline).
2. Zero external http(s):// URLs (only standard W3C XML/SVG namespaces).
3. Valid JavaScript syntax in every inline <script> block via `node --check`.
4. Live RFC-0001 Draft 0.2 runtime smoke test in Node: executes the-garden.html's
   own JCS, PureEd, _sd decoy padding, and signDraft02 code and independently
   verifies the emitted grove-packet.v1 signature with Node's built-in node:crypto.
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

NODE_SMOKE = r"""
const fs = require('node:fs');
const vm = require('node:vm');
const crypto = require('node:crypto');

const html = fs.readFileSync(process.argv[2], 'utf8');
const scripts = [...html.matchAll(/<script(?:\s[^>]*)?>([\s\S]*?)<\/script>/gi)].map(m => m[1]);
const mainSrc = scripts[1];

// Extract up through makeDisclosure/padSd without booting DOM listeners
const cut = mainSrc.indexOf('function exportDecision(');
if (cut < 0) throw new Error('exportDecision marker not found');
const coreSrc = mainSrc.slice(0, cut)
  + '\n;globalThis.__EXPORTS__ = { PureEd, Ed, canonBytes, sha256, b64u, unb64u, hex, randBytes, PREFIX_SIG, signDraft02, verifyPacket, validatePacketShape, makeDisclosure, padSd, ensureKey, S, kid, rasterize, addBoard, loadScenario, loadSampleBoards };\n})();';

const sandbox = {
  console, TextEncoder, TextDecoder, Uint8Array, ArrayBuffer, DataView, BigInt,
  Math, Date, JSON, Map, Set, Object, Array, Number, String, Boolean, RegExp, Error, Promise,
  crypto: crypto.webcrypto,
  btoa: s => Buffer.from(s, 'binary').toString('base64'),
  atob: s => Buffer.from(s, 'base64').toString('binary'),
  localStorage: { getItem: () => null, setItem: () => {} },
  document: { querySelector: () => null, querySelectorAll: () => [], documentElement: { dataset: {} }, addEventListener: () => {} },
  window: { addEventListener: () => {}, location: { hash: '' } },
  performance: { now: () => 0 },
  setTimeout, clearTimeout,
};
sandbox.globalThis = sandbox;
// Silence save() IndexedDB call inside ensureKey
const patched = coreSrc.replace('save({ quiet: true });', '');
vm.runInNewContext(patched, sandbox);

(async () => {
  const E = sandbox.__EXPORTS__;
  for (const fn of ['rasterize', 'addBoard', 'loadScenario', 'loadSampleBoards']) {
    if (typeof E[fn] !== 'function') throw new Error('Missing required board helper: ' + fn);
  }
  await E.Ed.init(true); // pure-JS RFC 8032 check
  if (!E.Ed.selftest.rfc8032) throw new Error('RFC 8032 self-test failed');
  await E.ensureKey();

  const ctx = { decoys: {} };
  const salt = E.randBytes(16);
  const discObj = await E.makeDisclosure(salt, 'rationale', 'Private reasoning stays local');
  const bSd = E.padSd([discObj.sd], ctx, 'body');

  const unsigned = {
    gp: 'grove-packet.v1',
    kind: 'decision',
    issuer: { key: E.kid() },
    audience: { grove: 'local-garden', ring: 0, epoch: 'e0' },
    issued_at: '2026-12-12T18:00:00Z',
    chain: { seq: 0, prev: null },
    body: {
      question: 'Ship Draft 0.2 packets?',
      options: { a: 'Wait', b: 'Ship now', c: 'Keep v0.1' },
      choice: 'b',
      pins: [],
      _sd: bSd,
    },
    provenance: { authored_by: 'human', ai_assist: false, gate: 'export' },
    sd: { alg: 'sha-256' },
  };

  const shapeUnsigned = E.validatePacketShape(unsigned, true);
  if (shapeUnsigned.length) throw new Error('unsigned shape failed: ' + shapeUnsigned.join('; '));

  const packet = await E.signDraft02(unsigned);
  const shapeSigned = E.validatePacketShape(packet, false);
  if (shapeSigned.length) throw new Error('signed shape failed: ' + shapeSigned.join('; '));

  const selfVerify = await E.verifyPacket(packet);
  if (!selfVerify.ok) throw new Error('self verifyPacket failed');

  // Independent verification using Node's native node:crypto Ed25519 + SHA-256
  const { id, sig, ...u2 } = packet;
  const canon = Buffer.from(E.canonBytes(u2));
  const digest = crypto.createHash('sha256').update(canon).digest();
  if (id !== 'gp1:sha256:' + digest.toString('hex')) throw new Error('packet id mismatch');
  const pubRaw = Buffer.from(packet.issuer.key.slice(8), 'base64url');
  const spki = Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), pubRaw]);
  const keyObj = crypto.createPublicKey({ key: spki, format: 'der', type: 'spki' });
  const msg = Buffer.concat([Buffer.from('grove-packet.v1/sig\n', 'utf8'), digest]);
  const sigRaw = Buffer.from(sig.value, 'base64url');
  if (!crypto.verify(null, msg, keyObj, sigRaw)) throw new Error('node:crypto Ed25519 verify failed');

  if (process.argv[3]) {
    fs.writeFileSync(process.argv[3], JSON.stringify(packet, null, 2) + '\n', 'utf8');
  }
  console.log('OK: RFC-0001 Draft 0.2 packet signed, _sd decoy-padded (4), and independently verified via node:crypto');
})().catch(e => { console.error(e); process.exit(1); });
"""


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

        # 4. Run live Draft 0.2 signing + independent node:crypto verification smoke test
        smoke_js = Path(tmp) / "smoke.cjs"
        smoke_js.write_text(NODE_SMOKE, encoding="utf-8")
        proc = subprocess.run([node, str(smoke_js), str(app)])
        if proc.returncode != 0:
            raise SystemExit("FAILED: RFC-0001 Draft 0.2 runtime verification smoke test failed")

    csp_hashes = re.findall(r"'sha256-[A-Za-z0-9+/=]+'", script_src)
    if sorted(csp_hashes) != sorted(expected_hashes):
        raise SystemExit(f"FAILED: CSP script-src hashes {csp_hashes} do not match scripts {expected_hashes}")

    # 3. Zero external http(s):// URLs (allow standard XML/SVG namespace URIs only)
    for html_name in ("the-garden.html", "index.html"):
        hp = ROOT / html_name
        if not hp.is_file():
            continue
        urls = re.findall(r"https?://[^\s\"'<>`)]+", hp.read_text(encoding="utf-8"), flags=re.IGNORECASE)
        bad_urls = [u for u in urls if not u.startswith("http://www.w3.org/")]
        if bad_urls:
            raise SystemExit(f"FAILED: {html_name} contains external URLs: {bad_urls[:5]}")

    print(f"OK: {app.name} ({len(scripts)} inline script block(s), CSP sha256-locked, 0 external URLs)")
    print("ALL THE GARDEN CHECKS OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
