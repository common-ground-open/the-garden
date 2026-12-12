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
import json
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import urllib.error
import urllib.request
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, HTTPServer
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


def verify_seed(node: str) -> None:
    seed_dir = ROOT / "seed"
    if not seed_dir.is_dir():
        return
    ui_path = seed_dir / "ui.html"
    text = ui_path.read_text(encoding="utf-8")
    csp_m = re.search(r'<meta\s+http-equiv="Content-Security-Policy"\s+content="([^"]+)"', text, flags=re.I)
    if not csp_m:
        raise SystemExit("FAILED: seed/ui.html missing Content-Security-Policy meta tag")
    csp = csp_m.group(1)
    for req in ("default-src 'none'", "connect-src 'self'", "form-action 'none'", "base-uri 'none'"):
        if req not in csp:
            raise SystemExit(f"FAILED: seed/ui.html CSP missing {req}")
    sm = re.search(r"script-src\s+([^;]+)", csp)
    if not sm or "'unsafe-inline'" in sm.group(1) or "'unsafe-eval'" in sm.group(1):
        raise SystemExit("FAILED: seed/ui.html CSP script-src unsafe or missing")
    scripts = re.findall(r"<script(?:\s[^>]*)?>(.*?)</script>", text, flags=re.DOTALL | re.I)
    expected_hashes = []
    with tempfile.TemporaryDirectory() as tmp:
        for idx, body in enumerate(scripts, start=1):
            tok = "'sha256-" + base64.b64encode(hashlib.sha256(body.encode("utf-8")).digest()).decode("ascii") + "'"
            expected_hashes.append(tok)
            js_f = Path(tmp) / f"seed_{idx}.js"
            js_f.write_text(body, encoding="utf-8")
            chk = subprocess.run([node, "--check", str(js_f)])
            if chk.returncode != 0:
                raise SystemExit(f"FAILED: seed/ui.html script #{idx} failed node --check")
    if sorted(re.findall(r"'sha256-[A-Za-z0-9+/=]+'", sm.group(1))) != sorted(expected_hashes):
        raise SystemExit("FAILED: seed/ui.html CSP script-src hashes do not match inline scripts")
    bad_urls = [u for u in re.findall(r"https?://[^\s\"'<>`)]+", text, flags=re.I) if not u.startswith("http://127.0.0.1")]
    if bad_urls:
        raise SystemExit(f"FAILED: seed/ui.html contains external URLs: {bad_urls[:5]}")

    # Live loopback server + SQLite persistence + Ed25519 + schema-drift + mock OpenRouter citation check
    sys.path.insert(0, str(seed_dir))
    import seed_core  # type: ignore

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def hjson(url: str, body: dict | None = None) -> tuple[int, dict]:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Content-Type": "application/json"} if data is not None else {}
        req = urllib.request.Request(url, data=data, headers=headers, method="POST" if data is not None else "GET")
        try:
            with opener.open(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))

    real_id = seed_core.SAMPLE_PACKET["id"]
    fake_id = "gp1:sha256:" + ("deadbeef" * 8)

    class MockLLM(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        def do_POST(self):
            ln = int(self.headers.get("Content-Length", "0") or 0)
            req_body = json.loads(self.rfile.read(ln).decode("utf-8"))
            assert self.headers.get("Authorization") == "Bearer test-ram-key"
            assert "gp-seed-context-v1" in req_body["messages"][1]["content"]
            out = json.dumps({"choices": [{"message": {"content": f"Cited {real_id} and fake {fake_id}"}}]}).encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

    mock_llm = HTTPServer(("127.0.0.1", 0), MockLLM)
    llm_port = mock_llm.server_address[1]
    threading.Thread(target=mock_llm.serve_forever, daemon=True).start()
    try:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "seed.db"
            s1 = seed_core.create_server(seed_dir, db, host="127.0.0.1", port=0)
            b1 = f"http://127.0.0.1:{s1.server_address[1]}"
            threading.Thread(target=s1.serve_forever, daemon=True).start()
            try:
                st, r = hjson(b1 + "/api/note", {"text": "First seed note"})
                assert st == 200 and len(r["state"]["notes"]) == 1
                st, r = hjson(b1 + "/api/sample", {"key": "budget_csv"})
                assert st == 200 and not r["is_drift"]
                st, r = hjson(b1 + "/api/confirm_csv", {"info": r["info"]})
                assert st == 200 and len(r["state"]["tables"]) == 1
                st, r = hjson(b1 + "/api/sample", {"key": "drift_csv"})
                assert st == 200 and r["is_drift"] is True
                st, r = hjson(b1 + "/api/sample", {"key": "packet"})
                assert st == 200 and r["verified"]["id"] == real_id
                st, r = hjson(b1 + "/api/sample", {"key": "tampered_packet"})
                assert st == 400 and r["code"] == "E_ID"
                st, r = hjson(b1 + "/api/llm/config", {"provider": "openai_compat", "endpoint": f"http://127.0.0.1:{llm_port}/v1/chat/completions", "model": "mock", "api_key": "test-ram-key"})
                assert st == 200
                st, r = hjson(b1 + "/api/llm/ask", {"question": "Summarize"})
                assert st == 200 and r["citations"]["ok"] == 1 and r["citations"]["fabricated"] == 1
            finally:
                s1.shutdown()
                s1.server_close()

            s2 = seed_core.create_server(seed_dir, db, host="127.0.0.1", port=0)
            threading.Thread(target=s2.serve_forever, daemon=True).start()
            try:
                st, snap = hjson(f"http://127.0.0.1:{s2.server_address[1]}/api/state")
                assert st == 200 and len(snap["notes"]) == 1 and len(snap["tables"]) == 1 and len(snap["packets"]) == 1
            finally:
                s2.shutdown()
                s2.server_close()
    finally:
        mock_llm.shutdown()
        mock_llm.server_close()
    print("OK: seed/ companion (ui.html CSP sha256-locked, SQLite restart persistence, Ed25519 + E_ID, drift guard, read-only LLM + citation checker)")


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

    verify_seed(node)
    print(f"OK: {app.name} ({len(scripts)} inline script block(s), CSP sha256-locked, 0 external URLs)")
    print("ALL THE GARDEN CHECKS OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
