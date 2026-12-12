# Security Policy & Threat Model

**The Garden** (`the-garden.html`) is a single-file, local-first browser app designed to keep private context on your device until you explicitly approve a signed export.

## Enforced Controls

1. **Browser-enforced zero-network CSP.** The document ships with `<meta http-equiv="Content-Security-Policy">` locking `default-src 'none'`, `connect-src 'none'`, `img-src data:`, `font-src 'none'`, `frame-src 'none'`, `form-action 'none'`, `base-uri 'none'`, and exact `'sha256-...'` hashes on `script-src` (no `'unsafe-inline'` scripts). `verify.py` parses the HTML DOM (never executing the file) and fails if any directive is weakened, commented out, or has extra sources, or if file digests drift from `RELEASE-HASHES.md`.
2. **Pixel-level burn-in redaction.** Exported PNGs overwrite drawn redaction rectangles with solid black pixels and re-encode fresh image bytes without ancillary metadata chunks. Zero-box pins are explicitly labeled **Unredacted (0 boxes)** and trigger an amber Consent Gate warning.
3. **Best-effort text heuristic guard.** The Export Gate scans outgoing text fields for common secret patterns (emails, API tokens, private keys, JWTs, IPv4/IPv6, dashed SSNs). This is a heuristic safety net, not a guarantee — always inspect the Gate preview before approving.
4. **RFC-0001 §4.7 Ed25519 signing & verification.** Uses non-extractable WebCrypto `CryptoKey` (`Ed25519`) objects stored in `IndexedDB` where supported (with a pure-JS RFC 8032 fallback when WebCrypto Ed25519 is unavailable). Both engines run §4.7 key/scalar pre-checks (canonical base64url, small-order key rejection, `S < L`) before verifying, and bundle verification prominently names the signer key (distinguishing your local key from external signers).
5. **Validated local state & backups.** Both IndexedDB boot and backup restore run strict schema validation (`PNG` data-URI checks, typed fields) and HTML-escape every rendered attribute. Backup exports go through the Consent Gate and never export non-extractable WebCrypto private keys.

## Known Limits

* **Shared browser origins (`file://` and shared hosting):** IndexedDB (`the-garden-ring0`) stores your boards, unredacted pin originals, and non-extractable `CryptoKey` handle (or pure-JS fallback seed if WebCrypto Ed25519 is unavailable) under the page's browser origin. **Important:** Chromium browsers share `file://` storage across local HTML files, and GitHub Pages shares `common-ground-open.github.io` across repositories in the same organization. For sensitive real-world work, serve `the-garden.html` from a dedicated loopback origin (or isolated browser profile) rather than opening untrusted local HTML files in the same profile.
* **Top-level navigations & framing:** A `<meta>` CSP blocks script network requests (`fetch`/`XHR`/`WebSocket`) and external subresources, but cannot set HTTP response headers like `frame-ancestors` and does not block top-level link clicks or browser navigations.
* **Backup sensitivity:** Exported backup JSON files contain plaintext boards and unredacted pin originals (never commit `*-backup.json` files). Because non-extractable private keys stay browser-bound, restoring a backup on a new device generates a fresh device key per RFC-0001's per-device key model (preventing accidental `seq` reuse).
* **Key revocation & rotation:** Device retirement, backdated `key_compromise` taint windows, and key rotation are specified at the protocol level in `RFC-0001` §6.4–§6.5 (inside the companion `the-forest` repo). Standalone local `the-garden.html` does not talk to a server to publish revocations automatically.
* **Pure-JS fallback timing:** The pure-JS Ed25519 fallback matches RFC 8032 vectors, but is **not constant-time**. It is intended for single-user local signing, not an exposed signing service.
* **Manual image redaction:** Guards scan text fields only—they cannot read text inside images. Redacting text inside screenshots is up to the operator.
* **Signature vs. human attention:** A valid signature proves key possession, not that a browser-automation agent did not click Approve.
* **Compromised workstation:** If malware runs as your OS user or inside a browser extension with page access, no client-side page can protect local storage or screen contents.

## Reporting a Vulnerability

1. **Never include real personal data, keys, or screenshots** in a bug report. Use synthetic fixtures (`example.invalid`, `TEST-NET` IPs).
2. Open a private GitHub Security Advisory (preferred) or file a minimal synthetic reproduction.
