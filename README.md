# The Garden

> **Consolidated into [`common-ground-open/common-ground`](https://github.com/common-ground-open/common-ground).**
> Active development now lives in the single flagship **`common-ground`** repository (plain-English MCP server for OpenCode / Open WebUI / Claude Desktop + built-in local workspace). This repository remains preserved as a read-only archive for the zero-network offline air-gap HTML edition ([`the-garden.html`](https://common-ground-open.github.io/the-garden/)).

**The Garden is an open-source, LLM-agnostic personal desk — bring your own local models (Ollama / LM Studio) or API key, add only the tools you want, and keep portable signed receipts that no AI vendor owns.**

*Nurture your garden (personal). Tend your grove (shared). Steward the forest (public) — on Common Ground.*

**Common Ground** is the umbrella project:
* **The Garden (just me)** — This repository. Ships in two zero-dependency editions:
  1. **Live Local App (`app/server.mjs`)** — Run locally with `node app/server.mjs` (zero `npm install`). Auto-detects local Ollama / LM Studio models, accepts optional BYO API keys (Anthropic, OpenAI, Gemini, OpenRouter), and starts with just a calm chat box + `+ New seed` + a single opt-in `⊕ Add-ons` button (**Web & Image Search**, **Local Files & Redactor**, **Decision Cards & RFC-0001 Receipts**).
  2. **Offline Air-Gap Edition (`the-garden.html`)** — Single-file browser workspace (`connect-src 'none'`) with zero network access for locked-down machines or pure copy/paste workflows.
* **A Grove (me & others)** — The companion [`the-grove`](https://github.com/common-ground-open/the-grove) shared workspace (from two collaborators up to an enterprise org) that starts solo and adds **`＋ Tenders`**, shared `GROVE_DATA_DIR` storage, plain-code CSV reconciliation, and cross-Tender `grove-packet.v1` verification.
* **The Forest (public)** — The companion [`the-forest`](https://github.com/common-ground-open/the-forest) repository holding the public-domain wire specification (`RFC-0001`) and conformance test suites.

---

## Option 1: Run the Live Local App (Ollama + BYO Keys + Add-ons)

Requires **Node 18+** (zero packages to install):

```sh
node app/server.mjs
# Open http://127.0.0.1:4173 in your browser
```

- **Starts calm:** Just a centered **"Plant a seed"** chat box, `+ New seed`, a single **`⊕ Add-ons`** button, and **`⚙ Settings`** at the bottom-left.
- **Auto-detects local compute:** Probes Ollama (`127.0.0.1:11434`) and LM Studio (`127.0.0.1:1234`) automatically, or lets you plug in your own API key in **Settings** (or via `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY`, `OPENROUTER_API_KEY`).
- **Opt-in Add-ons:** Turn on **Web & Image Search** (CC-licensed images & web summaries in the side Context Pane), **Local Files & Redactor** (read-only local folder access for Markdown/CSV/Word/images with zero editor lock-in + burn-in screenshot redaction), and **Decision Cards & Receipts** (`a / b / c` choices with withheld rationale + native Ed25519 `RFC-0001` signing).
- **Local security boundaries:** Binds strictly to `127.0.0.1`, enforces a per-launch session token (`X-Garden-Token`) and strict `Host`/`Origin` checks, jails folder reads with canonical `realpath` checks, stores keys and data outside git in `~/.common-ground/garden/`, and never exposes API keys to the browser or signing keys to any LLM.

---

## Option 2: Try the Offline Air-Gap Edition in 60 Seconds

* **Try it in your browser right now:** [**common-ground-open.github.io/the-garden**](https://common-ground-open.github.io/the-garden/) *(served as a static file; once loaded it makes zero network requests — you can unplug your Wi-Fi or check DevTools → Network).*
* **Or run it locally from disk:** *(Note: clicking `the-garden.html` inside GitHub's file browser shows source code, not the app. Download `the-garden.html` from [**Releases**](https://github.com/common-ground-open/the-garden/releases)—or click **Raw → Save As**—then double-click the saved file on your computer.)*

The app opens to a calm **"Plant a seed."** blank slate—type a thought or question, paste a screenshot (`Ctrl+V`), or drop an image, and spaces/tools appear progressively as you work. Want to test-drive first? Click **Try a 60-second synthetic sample** for 3 starter scenarios (*Vendor Invoice Dispute*, *Incident Triage*, and *Personal Bill Check*) and the optional 4-step walkthrough:

1. Type a thought to start a decision, drop/paste your own PNG/JPG screenshot, or click **Try a 60-second synthetic sample**.
2. On the **Pinboard**, press `P` and drag across the sensitive card, switch to **Redact** (`R`) to paint solid black boxes over the email, token, IP, or member ID, then click **Save Redacted PNG**.
   - Redacted pixels are overwritten with solid black and re-encoded into a fresh PNG without source metadata.
3. Open **Decisions** (`2`) → choose option **`a`**, **`b`**, or **`c`** → click **Send to Outbox** to walk through:
   - **Secret-lint text guard** (flags stray emails, tokens, and IPs in text fields until redacted)
   - **Selective disclosure toggles** (withhold private rationale as a salted `_sd` commitment)
   - **Ed25519 packet signing (`RFC-0001` Draft 0.2):** Emits compliant `grove-packet.v1` envelopes (`gp`, `kind`, `issuer.key`, `audience`, `issued_at`, `chain`, `body.chosen` + `body.decided_at`, structured `provenance`, decoy-padded `_sd` arrays, and `sig` over `grove-packet.v1/sig\n || sha256(JCS)`). Defaults to Personal (`local-garden` · Ring `0`), with an optional collapsed **Target Grove** drawer in the left rail when addressing packets to a team Grove.
4. Open **Outbox** (`3`) to either:
   - **Use any LLM you already have (offline air-gap):** Click **Copy as gp-render-v1…** and paste the clean block into ChatGPT, Claude, Gemini, or a local Ollama model, then paste the model's answer back into **Paste AI reply → Verify citations** (or click **Paste sample AI reply** to see a real, truncated, and fabricated ID flagged immediately).
   - **Download & verify offline:** Click **Download packet (.json)** and verify the exported file directly with [`the-forest`](https://github.com/common-ground-open/the-forest)’s `gp_cli.py verify` or `gp_cli.mjs verify`.

---

## What the Offline Air-Gap Edition Guarantees

* **Nothing loads from or sends to the internet.** `the-garden.html` carries a strict browser `Content-Security-Policy` (`default-src 'none'; connect-src 'none'; script-src 'sha256-...'`) telling your browser to block every network request and every unapproved script. You can verify this in **DevTools → Network**.
* **Real burn-in image redaction.** Exported PNGs permanently overwrite redacted rectangles with black pixels instead of hiding them under CSS or SVG overlays.
* **Mechanical Export Gate.** Text guards run first, side effects are listed plainly, and aborting creates no packet and writes nothing to the outbox.
* **Offline AI citation check.** `the-garden.html` never calls an AI model. If you want AI help in air-gap mode, copy a clean export into whatever AI you use and paste the answer back—the citation checker flags any ID that isn't on your board, is cut short, or wasn't in what you exported. *(For direct local Ollama/LM Studio or BYO API key chat, use Option 1: `node app/server.mjs`.)*
* **High-contrast themes.** Dark (Obsidian Charcoal) and light (Paper Light) themes were checked at `>= 4.5:1` text contrast in headless Chrome across `85%–150%` text scaling.

### What This Does Not Do

* **It cannot prove a human pressed Approve.** A signature proves which local key signed, nothing more. If someone wires an AI agent with browser control to click Approve, the packet bytes look identical. What the protocol provides is accountability back to one enrolled member—so *"the AI did it"* is never an excuse.
* **Image redaction is manual.** Export guards check text fields only. Text inside screenshots is protected only if you paint over it yourself.
* **Need shared collaboration or team folders?** This repo is the personal Garden app (**just me**); use the companion [`the-grove`](https://github.com/common-ground-open/the-grove) repo for shared work (**me & others**), and [`the-forest`](https://github.com/common-ground-open/the-forest) for the public wire spec and test suite.
* **The wire spec is still a draft.** `RFC-0001` freezes once two independent implementations pass the full conformance suite.

---

## Run the Integrity Check

No packages to install. Requires Python 3.9+ and Node 18+ (CI tests on Python 3.12 and Node 22 across Linux, macOS, and Windows):

```sh
python3 verify.py          # Linux / macOS
python verify.py           # Windows
```

`verify.py` verifies both editions: it syntax-checks `app/server.mjs` + `app/ui.html` and runs `app/smoke_test.mjs` (`8/8` Live Local App security, isolation, key-masking, RFC-0001 Ed25519, and persistence checks), then parses `the-garden.html` and `index.html` with Python's `HTMLParser` (**never executing any script from the HTML**), validates every `Content-Security-Policy` directive token-by-token (`default-src 'none'`, `connect-src 'none'`, `img-src data:`, exact `'sha256-...'` `script-src` hashes), syntax-checks inline JS with `node --check`, confirms zero external `http(s)://` URLs, and checks file SHA-256 digests against [`RELEASE-HASHES.md`](RELEASE-HASHES.md).

---

## Licensing

Licensed under [`Apache-2.0`](LICENSE). All built-in sample names, emails (`example.invalid`), IP addresses (`TEST-NET`), and demo tokens are synthetic.
