# Security Policy & Threat Model

**The Garden** (`the-garden.html`) is a single-file, local-first browser app designed to keep private context on your device until you explicitly approve a signed export.

## Enforced Controls

1. **Browser-enforced zero-network CSP.** The document ships with `<meta http-equiv="Content-Security-Policy">` locking `default-src 'none'`, `connect-src 'none'`, `font-src 'none'`, `frame-src 'none'`, `form-action 'none'`, and exact `'sha256-...'` hashes on `script-src` (no `'unsafe-inline'` scripts). `verify.py` fails if the CSP is weakened or any script hash drifts.
2. **Pixel-level burn-in redaction.** Exported PNGs overwrite redacted rectangles with solid black pixels and re-encode fresh image bytes without source metadata.
3. **Text-field secret-lint guard.** The Export Gate checks outgoing text fields for common secret and personal-data patterns (emails, tokens, private paths, IPs) and blocks approval until redacted.
4. **Ed25519 signing.** Uses WebCrypto Ed25519 where available, with a built-in pure-JS fallback producing identical signatures.

## Known Limits

* **Key storage & `file://` persistence:** The Garden stores its 32-byte Ed25519 private key seed and boards inside your browser's `IndexedDB` (`the-garden-ring0`) for the page's origin. Browsers vary on `file://` storage persistence; if `IndexedDB` is unavailable, the app warns that it is running in memory-only mode. Clearing browser site data destroys the key unless you have saved a JSON backup.
* **Backup sensitivity:** Exported backup JSON files contain your raw private signing key and unredacted pin originals (explicitly warned at export). Keep backups private and never commit `*-backup.json` files.
* **Key revocation & rotation:** Device retirement, backdated `key_compromise` taint windows, and key rotation are specified at the protocol level in `RFC-0001` §6.4–§6.5 (inside the companion `the-forest` repo). Standalone local `the-garden.html` does not talk to a server to publish revocations automatically.
* **Pure-JS fallback timing:** The pure-JS Ed25519 fallback matches RFC 8032 vectors, but is **not constant-time**. It is intended for single-user local signing, not an exposed signing service.
* **Manual image redaction:** Guards scan text fields only—they cannot read text inside images. Redacting text inside screenshots is up to the operator.
* **Signature vs. human attention:** A valid signature proves key possession, not that a browser-automation agent did not click Approve.
* **Compromised workstation:** If malware runs as your OS user or inside a browser extension with page access, no client-side page can protect local storage or screen contents.

## Reporting a Vulnerability

1. **Never include real personal data, keys, or screenshots** in a bug report. Use synthetic fixtures (`example.invalid`, `TEST-NET` IPs).
2. Open a private GitHub Security Advisory (preferred) or file a minimal synthetic reproduction.
