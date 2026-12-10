---
name: web-tiles
description: Build, validate, preview, inspect, and pack DASL Web Tiles (.tile CARv1 archives and MASL source directories). Use when creating, editing, debugging, testing, or packaging interactive offline Web Tiles, MASL manifests, or tp-data / tp-size / tp-link tiles.
license: MIT
compatibility: Works offline with Python 3.10+ or Node 18+ using standard libraries only. Headless browser screenshots are optional when Playwright or Chrome is installed.
metadata:
  author: sol pbc
  version: "0.1.0"
---

# DASL Web Tiles

Build self-contained, offline interactive web apps packaged as DASL Web Tiles (`.tile` CARv1 archives with canonical DRISL MASL manifests).

## Core Constraints

Every DASL Web Tile runs offline in an isolated origin with strict CSP:

- **Self-contained only:** Bundle all HTML, CSS, JS, fonts, images, and data in the tile directory. No CDN scripts, remote fonts, remote images, external `fetch()`, WebSockets, analytics, or service workers.
- **Exact resource paths:** `index.html` at the directory root maps to `/`. Every other file maps to `/<relative-path>`. There are no directory indexes (`/about/` does not resolve to `/about/index.html`). Use hash routing (`#/view`) for multiple views.
- **Reserved protocol prefix:** Never put files under `/.well-known/web-tiles/`. Hosts serve optional protocol modules there (`data.js`, `size.js`, `link.js`).
- **Ephemeral browser storage:** `localStorage`, `sessionStorage`, `indexedDB`, and cookies reset on reload (and are disabled in hardened hosts). Keep state in memory or exchange it with the host over `tp-data`.
- **Feature-detect protocols:** Always wrap `await import('/.well-known/web-tiles/data.js')` (and `size.js` / `link.js`) in `try / catch` and degrade gracefully when absent. Register `addDataHandler()` before calling `listen()`.

## Zero-Dependency CLI (`tile-kit`)

This skill ships identical, zero-dependency Python 3.10+ and Node 18+ CLIs. Use whichever runtime is available.

- In Claude Code / Cowork: `${CLAUDE_SKILL_DIR}/scripts/tile-kit.py` or `${CLAUDE_SKILL_DIR}/scripts/tile-kit.mjs`
- In portable / sandboxed copies relative to this `SKILL.md`: `scripts/tile-kit.py` or `scripts/tile-kit.mjs`

| Command | Purpose |
|---|---|
| `init <dir> --name "..." [--description "..."] [--theme-color "#RRGGBB"] [--bg-color "#RRGGBB"] [--icon-text "AB"] [--template <dir>] [--force]` | Scaffold a starter tile directory with `manifest.json`, `index.html`, `style.css`, `app.js`, and a 128x128 PNG `/icon.png`. |
| `validate <dir> [--profile dasl\|locked] [--rules <json>] [--strict] [--json]` | Check manifest fields, resource paths, MIME types, broken internal links, remote URLs, storage/network hazards, caps, and icon validity. |
| `preview <dir> [--host 127.0.0.1] [--port 0] [--strict\|--locked] [--promise-reply] [--allow-links] [--mock-data <json>] [--mock-handler <script>] [--json] [-- <args>]` | Serve the tile on localhost with DASL security headers, live mocks for `data.js` / `size.js` / `link.js`, and `/__preview/{status,events,send,clear}` test endpoints. |
| `pack <dir> -o <out.tile> [--profile dasl\|locked] [--rules <json>] [--strict] [--force] [--json]` | Validate and write a deterministic inline-header CARv1 `.tile` file; prints `manifest_cid`, `car_bytes`, and `sha256`. |
| `inspect <in.tile> [--verify] [--json]` | Cryptographically verify DRISL framing and every block CID, then summarize manifest metadata and resources (`--verify` is accepted; CIDs are always verified). |
| `unpack <in.tile> -o <dir> [--force] [--json]` | Verify and extract an existing `.tile` archive into an editable source directory. |
| `icon <out.png> [--text "WT"] [--bg "#1D4ED8"] [--fg "#FFFFFF"] [--size 128] [--shape grid\|circle]` | Generate a valid raster PNG icon using pure stdlib `zlib` (when `--text` is set it renders 1-3 ASCII chars instead of `--shape`). |

Pass `--json` to any command for structured machine-readable output.

## Workflow

Follow this loop when creating or editing a tile:

1. **Scaffold or unpack**
   - New tile: run `init ./tile-src --name "<Title>" --description "<Short summary>" --icon-text "<1-3 chars>"`.
   - Editing an existing `.tile`: run `unpack existing.tile -o ./tile-src`.

2. **Author the tile**
   - Keep `manifest.json` clean: `name`, `description`, `theme_color` and `background_color` (`#RRGGBB`), `sizing` (`width`, `height`, and optional `fit`), and `icons: [{ "src": "/icon.png", "sizes": "128x128", "purpose": "any" }]`.
   - Put `<meta charset="utf-8">`, `<meta name="viewport" content="width=device-width, initial-scale=1">`, `<link rel="icon" href="/icon.png">`, and a real `<title>` in `index.html`.
   - Design responsively from 360px mobile widths up to desktop, supporting both light and dark modes (`color-scheme: light dark`).
   - If the tile exchanges data with a host, read `references/protocols.md` before writing the `tp-data` client.
   - If the tile targets hardened offline native hosts (no WebAssembly, no browser storage, no workers, no query strings, raster icons required), read `references/locked-view.md` and use `--profile locked`.

3. **Validate until clean**
   - Run `validate ./tile-src --json` (or `--profile locked --json` for hardened hosts).
   - Fix every reported error and review every warning before moving on.

4. **Preview and test interactively**
   - Start `preview ./tile-src --port 0 --json` (add `--strict` for locked-view CSP, `--allow-links` to test accepted `openLink()`, and `--mock-data` or `--mock-handler` for `tp-data` tiles).
   - If headless Chrome or Playwright is available in your environment:
     1. Open the preview URL and capture any `console` errors or `pageerror` exceptions (expect zero). See `references/protocols.md` § 5 for a zero-dependency headless Chrome CDP guide when Playwright is absent.
     2. Exercise at least one core user interaction and check DOM state updates.
     3. For `tp-data` tiles, inspect `GET /__preview/events` and push test payloads via `POST /__preview/send` (or `--mock-data`) to verify bidirectional handling and standalone fallback.
     4. Take screenshots at mobile (`390x700`) and desktop (`720x560`) viewports and visually inspect them for overflow, clipping, or unreadable contrast.
   - Stop the preview server when finished.

5. **Pack and verify the final `.tile`**
   - Run `pack ./tile-src -o <slug>.tile --json` (with `--profile locked --strict` if targeting hardened hosts).
   - Run `inspect <slug>.tile --verify --json` to confirm all block CIDs verify and `manifest_cid` matches.
   - Present the `.tile` file along with its `name`, `manifest_cid`, byte size, and what was verified. Do not publish to AT Protocol unless the user explicitly asks.

## Reference Files

Load these on demand rather than guessing:

- `references/dasl-web-tiles.md`: MASL manifest fields, allowed HTTP headers, DRISL deterministic CBOR, CIDv1, CARv1 wire layout, and ATProto `ing.dasl.masl` publishing details.
- `references/protocols.md`: `tp-data` (including the settle-once request/reply client pattern), `tp-size`, `tp-link`, and the `preview` `--mock-data` / `--mock-handler` NDJSON contract.
- `references/locked-view.md`: Hardened offline-host rules (`--profile locked`) and the `--rules <json>` extension format for host-specific add-on skills.

## Extension Seams for Host-Specific Add-On Skills

Downstream skills for specific tile hosts can layer on top of `web-tiles` without forking it:

- `init --template <dir>` supplies a host-specific starter tile.
- `validate --profile locked --rules <rules.json>` and `pack --profile locked --rules <rules.json>` enforce host-specific caps and static pattern rules.
- `preview --strict --promise-reply --mock-handler <script> -- <args>` runs a host-specific protocol mock over stdin/stdout NDJSON.
