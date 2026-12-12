# The Garden

**The Garden is an LLM-agnostic, offline-first workspace for blacking out sensitive screenshots, writing private notes, and signing portable decision records—so no AI vendor owns your receipts.** It runs locally in your browser as a single HTML file with no server, no account, and no network access, and works alongside any cloud or local model (ChatGPT, Claude, Gemini, Ollama) via copy/paste.

*Nurture your garden (personal). Tend your grove (team). Steward the forest (public) — on Common Ground.*

**Common Ground** is the umbrella project:
* **The Garden (personal)** — This repository (`the-garden.html`). The runnable offline app for one person.
* **A Grove (team)** — Any private team system that accepts and verifies `grove-packet.v1` packets inside an organization's own walls. *(There is no turnkey Grove app yet.)*
* **The Forest (public)** — The companion [`the-forest`](https://github.com/common-ground-open/the-forest) repository holding the public-domain wire specification (`RFC-0001`) and conformance test suites.

---

## Try It Offline in 60 Seconds

* **Try it in your browser right now:** [**common-ground-open.github.io/the-garden**](https://common-ground-open.github.io/the-garden/) *(served as a static file; once loaded it makes zero network requests — you can unplug your Wi-Fi or check DevTools → Network).*
* **Or run it locally from disk:** *(Note: clicking `the-garden.html` inside GitHub's file browser shows source code, not the app. Download `the-garden.html` from [**Releases**](https://github.com/common-ground-open/the-garden/releases)—or click **Raw → Save As**—then double-click the saved file on your computer.)*

The app opens with a built-in **4-step 60-second walkthrough** and **3 starter scenarios** (*Vendor Invoice Dispute*, *Incident Triage*, and *Personal Bill Check*):

1. Pick a starter scenario (or drop your own PNG/JPG screenshot).
2. On the **Pinboard**, press `P` and drag across the sensitive card, switch to **Redact** (`R`) to paint solid black boxes over the email, token, IP, or member ID, then click **Burn Export Render**.
   - Redacted pixels are overwritten with solid black and re-encoded into a fresh PNG without source metadata.
3. Open **Decisions** (`2`) → choose option **`a`**, **`b`**, or **`c`** → click **Send to Outbox** to walk through:
   - **Secret-lint text guard** (flags stray emails, tokens, and IPs in text fields until redacted)
   - **Selective disclosure toggles** (withhold private rationale as a salted `_sd` commitment)
   - **Ed25519 packet signing (`RFC-0001` Draft 0.2):** Emits compliant `grove-packet.v1` envelopes (`gp`, `kind`, `issuer.key`, `audience`, `issued_at`, `chain`, `provenance`, decoy-padded `_sd` arrays, and `sig` over `grove-packet.v1/sig\n || sha256(JCS)`).
4. Open **Outbox** (`4`) to either:
   - **Use any LLM you already have (offline air-gap):** Click **Copy as gp-render-v1…** and paste the clean block into ChatGPT, Claude, Gemini, or a local Ollama model, then paste the model's answer back into **Paste AI reply → Verify citations** (or click **Paste sample AI reply** to see a real, truncated, and fabricated ID flagged immediately).
   - **Download & verify offline:** Click **Download packet (.json)** and verify the exported file directly with [`the-forest`](https://github.com/common-ground-open/the-forest)’s `gp_cli.py verify` or `gp_cli.mjs verify`.

---

## What It Guarantees

* **Nothing loads from or sends to the internet.** The file carries a strict browser `Content-Security-Policy` (`default-src 'none'; connect-src 'none'; script-src 'sha256-...'`) telling your browser to block every network request and every unapproved script. You can verify this in **DevTools → Network**.
* **Real burn-in image redaction.** Exported PNGs permanently overwrite redacted rectangles with black pixels instead of hiding them under CSS or SVG overlays.
* **Mechanical Export Gate.** Text guards run first, side effects are listed plainly, and aborting creates no packet and writes nothing to the outbox.
* **Offline AI citation check.** The Garden never calls an AI model. If you want AI help, copy a clean export into whatever AI you use and paste the answer back—the citation checker flags any ID that isn't on your board, is cut short, or wasn't in what you exported.
* **High-contrast themes.** Dark (Obsidian Charcoal) and light (Paper Light) themes were checked at `>= 4.5:1` text contrast in headless Chrome across `85%–150%` text scaling.

### What This Does Not Do

* **It cannot prove a human pressed Approve.** A signature proves which local key signed, nothing more. If someone wires an AI agent with browser control to click Approve, the packet bytes look identical. What the protocol provides is accountability back to one enrolled member—so *"the AI did it"* is never an excuse.
* **Image redaction is manual.** Export guards check text fields only. Text inside screenshots is protected only if you paint over it yourself.
* **There is no Grove app yet.** This repo is the personal Garden app; [`the-forest`](https://github.com/common-ground-open/the-forest) holds the wire spec and test suite.
* **The wire spec is still a draft.** `RFC-0001` freezes once two independent implementations pass the full conformance suite.

---

## Want to Plug In an LLM Locally? (Optional `seed/` Companion)

`the-garden.html` above stays **strictly air-gapped (`connect-src 'none'`)** forever. If you clone this repository and want a double-click local workspace that saves to SQLite and optionally connects **read-only** to **Local Ollama**, **LM Studio**, **OpenRouter (paste a key)**, or **OpenAI**:

* Open **[`seed/`](seed/README.md)** and double-click **`Start Seed.bat`** (Windows) or **`Start Seed.command`** (macOS)—zero packages to install (Python 3.9+ stdlib only, bound strictly to `127.0.0.1`, API keys kept in RAM only).

---

## Run the Integrity Check

No packages to install. Requires Python 3.9+ and Node 18+ (CI tests on Python 3.12 and Node 22 across Linux, macOS, and Windows):

```sh
python3 verify.py          # Linux / macOS
py -3 verify.py            # Windows
```

`verify.py` parses every inline `<script>` block with `node --check`, verifies the `<meta http-equiv="Content-Security-Policy">` tag blocks all network directives (`default-src 'none'`, `connect-src 'none'`, no `'unsafe-inline'` in `script-src`), checks that every script SHA-256 hash matches the CSP header byte-for-byte, runs a live Node smoke test signing an `RFC-0001` Draft 0.2 `grove-packet.v1` packet and verifying it independently via `node:crypto`, and confirms zero external `http(s)://` URLs exist.

---

## Licensing

Licensed under [`Apache-2.0`](LICENSE). All built-in sample names, emails (`example.invalid`), IP addresses (`TEST-NET`), and demo tokens are synthetic.
