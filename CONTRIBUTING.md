# Contributing to The Garden

Contributions are welcome via GitHub Pull Requests. Every PR automatically runs `python3 verify.py` across Linux, macOS, and Windows before review.

## Scope & Curation

The Garden is a curated minimal reference app for a single person (`+ New seed`, `⊕ Add-ons`). Pull requests for **bug fixes, security hardening, accessibility, and conformance** are always welcome. Please **open an Issue before proposing new UI features or extra chrome** so the calm blank-slate design stays intact.

## Ways to Help

1. **Cross-browser testing** — Open `the-garden.html` in Firefox, Safari, Chrome, and Edge and report any issues with WebCrypto vs. pure-JS Ed25519 signing, `file://` IndexedDB persistence, PNG burn-in redaction, or keyboard controls.
2. **Accessibility & legibility** — Check `>= 4.5:1` contrast in both themes across `85%–150%` text scaling, zero horizontal layout shift when switching rooms, and keyboard operability.
3. **Export Gate & text guards** — Add synthetic test cases for secret detection, selective disclosure verification, or citation checking.

## Hard Contribution Rules

1. **Two clean, zero-dependency editions:**
   - **Live Local App (`app/`):** Node 18+ built-ins only (zero `npm install`). Must bind strictly to `127.0.0.1`, enforce `X-Garden-Token` + `Host`/`Origin` checks, keep local files read-only and `realpath`-jailed, mask API keys from browser responses, and keep signing keys off-limits to any LLM.
   - **Offline Air-Gap Edition (`the-garden.html`):** Must stay a single self-contained file with its strict `Content-Security-Policy` (`default-src 'none'`, `connect-src 'none'`, `img-src data:`, exact `'sha256-...'` hashes on `script-src`, no `'unsafe-inline'` scripts). If you edit inline JS in a reviewed PR, update both the `script-src` SHA-256 hash and [`RELEASE-HASHES.md`](RELEASE-HASHES.md) so `verify.py` passes (reviewers compare `RELEASE-HASHES.md` diffs directly).
2. **Zero real personal data or vendor lock-in.** All sample boards and fixtures must be 100% synthetic (`example.invalid`, `TEST-NET` IPs).
3. **DCO sign-off on every commit (`git commit -s`).** No CLA is required; DCO sign-off confirms your right to contribute under `Apache-2.0` (`LICENSE`).
4. **Verify before opening a PR.** Run `python3 verify.py` (or `python verify.py` on Windows) and confirm exit code `0` (checks both `app/` smoke tests and `the-garden.html` CSP/hashes).
