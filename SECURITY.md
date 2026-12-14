# Security Policy & Threat Model

**The Garden** ships in two zero-dependency personal editions designed to keep private context on your device until you explicitly approve what leaves:

1. **Live Local App (`app/server.mjs` + `app/ui.html`)** — Local `127.0.0.1` Node 18+ app with Ollama / LM Studio auto-detect, optional BYO API keys, and opt-in Add-ons.
2. **Offline Air-Gap Edition (`the-garden.html`)** — Single-file, CSP-enforced zero-network browser app (`connect-src 'none'`).

## Enforced Controls — Live Local App (`app/`)

1. **Loopback-only binding & localhost CSRF/DNS-rebinding defense.** `app/server.mjs` binds strictly to `127.0.0.1` (never `0.0.0.0`), rejects unexpected `Host` / `Origin` headers, and requires a per-launch 256-bit random `X-Garden-Token` verified with `crypto.timingSafeEqual` on every `/api/*` request.
2. **Key & data isolation outside git.** Local seeds, outbox receipts, Ed25519 device signing keys, and optional API keys live in `~/.common-ground/garden/` (`0700` dir / `0600` files on POSIX), never inside the workspace repo. API keys are masked in every browser response (`sk-a…1234`), and signing keys are never exposed to any LLM.
3. **Opt-in read-only Add-ons & canonical `realpath` folder jail.** Fresh installs start with `0` enabled Add-ons. Local folder reads are strictly read-only, opt-in per folder, capped in file size, and verified via `fs.realpathSync()` to block `..` and symlink traversal. Outbound Web & Image Search calls run only when the user explicitly enables the **Web & Image Search** Add-on.
4. **Untrusted context fencing & human-only signing.** Web/file excerpts passed to an LLM are wrapped in an explicit untrusted-data fence, and `RFC-0001` Draft 0.2 Ed25519 signing runs only on an explicit human click (`POST /api/sign-decision`), self-verifying before writing to the local outbox.
5. **Automated smoke & security verification.** `verify.py` syntax-checks `app/server.mjs`, `app/smoke_test.mjs`, and `app/ui.html`, and runs `app/smoke_test.mjs` to verify unauthenticated `403`, foreign `Origin` `403`, path-traversal `403`, API key masking, and independent Ed25519 signature verification.

## Enforced Controls — Offline Air-Gap Edition (`the-garden.html`)

1. **Browser-enforced zero-network CSP.** The document ships with `<meta http-equiv="Content-Security-Policy">` locking `default-src 'none'`, `connect-src 'none'`, `img-src data:`, `font-src 'none'`, `frame-src 'none'`, `form-action 'none'`, `base-uri 'none'`, and exact `'sha256-...'` hashes on `script-src` (no `'unsafe-inline'` scripts). `verify.py` parses the HTML DOM (never executing the file) and fails if any directive is weakened, commented out, or has extra sources, or if file digests drift from `RELEASE-HASHES.md`.
2. **Pixel-level burn-in redaction.** Exported PNGs overwrite drawn redaction rectangles with solid black pixels and re-encode fresh image bytes without ancillary metadata chunks. Zero-box pins are explicitly labeled **Unredacted (0 boxes)** and trigger an amber Consent Gate warning.
3. **Best-effort text heuristic guard.** The Export Gate scans outgoing text fields for common secret patterns (emails, API tokens, private keys, JWTs, IPv4/IPv6, dashed SSNs). This is a heuristic safety net, not a guarantee — always inspect the Gate preview before approving.
4. **RFC-0001 §4.7 Ed25519 signing & verification.** Uses non-extractable WebCrypto `CryptoKey` (`Ed25519`) objects stored in `IndexedDB` where supported (preventing raw private-key byte export, though NOT same-origin signing-oracle use — see *Known Limits* below), with a pure-JS RFC 8032 fallback when WebCrypto Ed25519 is unavailable. Both engines run §4.7 key/scalar pre-checks (canonical base64url, small-order key rejection, `S < L`) before verifying, and bundle verification prominently names the signer key (distinguishing your local key from external signers).
5. **Validated local state & backups.** Both IndexedDB boot (salvaging valid records without wiping your key) and backup restore (strict validation) check `PNG` data URIs, outbox packet shapes, and typed fields, and HTML-escape rendered attributes. Backup exports go through the Consent Gate, never export private keys, and restoring an older/different backup rotates to a fresh device key when needed to prevent `seq` reuse.

## Known Limits

* **Shared browser origins (`file://` and shared hosting) — signing oracle & plaintext originals:** IndexedDB (`the-garden-ring0`) stores your boards, unredacted pin originals, and non-extractable `CryptoKey` handle under the page's browser origin. **Important:** A non-extractable `CryptoKey` stops raw byte export, **not** calling `crypto.subtle.sign()` from another page on the same origin. Because Chromium shares `file://` storage across local HTML files and GitHub Pages shares `common-ground-open.github.io` across org repositories, a co-located page on the same origin can use the stored key as a full **signing oracle** and read unredacted pin originals. For sensitive real-world work, serve `the-garden.html` from its own dedicated loopback origin or isolated browser profile.
* **Top-level navigations & framing:** A `<meta>` CSP blocks script network requests (`fetch`/`XHR`/`WebSocket`) and external subresources, but cannot set HTTP response headers like `frame-ancestors` and does not block top-level link clicks or browser navigations.
* **Backup sensitivity & rollback safety:** Exported backup JSON files contain plaintext boards and unredacted pin originals (never commit `*-backup.json` files). Backups never include raw private signing seeds (and restore rejects backups carrying raw `seed` material). Restoring on a new device — or restoring an older backup whose outbox is behind this browser's recorded high-water `seq` — rotates to a fresh device key per RFC-0001's per-device key model to prevent accidental `seq` forks.
* **Key revocation & rotation:** Device retirement, backdated `key_compromise` taint windows, and key rotation are specified at the protocol level in `RFC-0001` §6.4–§6.5 (inside the companion `the-forest` repo). Standalone local `the-garden.html` does not talk to a server to publish revocations automatically.
* **Pure-JS fallback timing:** The pure-JS Ed25519 fallback matches RFC 8032 vectors, but is **not constant-time**. It is intended for single-user local signing, not an exposed signing service.
* **Manual image redaction:** Guards scan text fields only—they cannot read text inside images. Redacting text inside screenshots is up to the operator.
* **Signature vs. human attention:** A valid signature proves key possession, not that a browser-automation agent did not click Approve.
* **Compromised workstation:** If malware runs as your OS user or inside a browser extension with page access, no client-side page can protect local storage or screen contents.

## Reporting a Vulnerability

1. **Never include real personal data, keys, or screenshots** in a bug report. Use synthetic fixtures (`example.invalid`, `TEST-NET` IPs).
2. Open a private GitHub Security Advisory (preferred) or file a minimal synthetic reproduction.
