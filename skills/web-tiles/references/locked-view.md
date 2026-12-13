# Hardened Offline Hosts (`--profile locked`)

Standard DASL Web Tiles run in browser iframes with a random origin and CSP. Some native or privacy-hardened tile hosts apply stricter containment (such as WebKit Lockdown Mode, process-isolated WebViews with no network capability, and strict asset caps).

Use `--profile locked` with `tile-kit validate` and `tile-kit pack` (and `--strict` with `tile-kit preview`) whenever a tile must run in hardened offline hosts.

## Constraints Enforced by `--profile locked`

| Area | Rule in `locked` profile | Why |
|---|---|---|
| **WebAssembly** | Forbidden (`.wasm`, `application/wasm`, `\0asm` magic, or `WebAssembly.*` calls). | WebKit Lockdown Mode and hardened sandboxes disable JIT and WebAssembly. Write plain JS. |
| **Browser storage** | Forbidden (`localStorage`, `sessionStorage`, `indexedDB`, `caches`, `document.cookie`). | Disabled in Lockdown Mode and wiped across tile sessions. Persist state through a host `tp-data` protocol instead. |
| **Workers** | Forbidden (`Worker`, `SharedWorker`, `ServiceWorker`). | Hardened hosts set `worker-src 'none'` to prevent background execution channels. |
| **Network APIs** | Forbidden (`fetch('http...')`, `WebSocket`, `EventSource`, `RTCPeerConnection`, `WebTransport`, `sendBeacon`, remote HTML/CSS URLs). | Tiles are offline; outbound requests fail closed or trigger policy errors. |
| **Navigation & popups** | `window.open()` and `target="_blank"` flagged as errors. | Popups and top-frame navigation are blocked; use standard `<a href>` or `tp-link`. |
| **Query strings on tile paths** | Disallowed on internal tile URLs (`href="/page.html?x=1"`, `fetch("/a?b=1")`). | Hardened native custom-scheme / offline loaders match exact paths without query parameters. Use hash routing (`#/state`) or in-memory state. |
| **Raster icons** | First icon required; every icon must be a valid PNG, JPEG, or WebP (verified by magic bytes and dimensions), `<= 256 KiB`, `<= 1024 px` per side. `purpose: "any"` recommended on the first icon. | Native app card grids render raster icons directly and fall back to letter chips for SVG or oversized files. Use `tile-kit icon` if no image tool is installed. |
| **Colors** | `theme_color` and `background_color` must use `#RGB` or `#RRGGBB`. | Native host card palettes parse hex colors directly without CSS color evaluators. |
| **Headers** | Strict 9-header subset: `content-type`, `content-language`, `content-security-policy`, `content-disposition`, `referrer-policy`, `permissions-policy`, `sourcemap`, `speculation-rules`, `x-content-type-options`. No `report-uri` or `report-to` in CSP. | Narrow header allowlist prevents host-side header injection and CSP reporting leaks. |
| **Resource paths** | Leading `/`, `1..=512` bytes, ASCII `[A-Za-z0-9/._~-]` only (no spaces, `%`, non-ASCII characters, `//`, `.`, `..`, trailing `/` except `/`, or `/.well-known/web-tiles`). | Strict intersection accepted identically by hardened native loaders on Linux, Windows, macOS, iOS, and Android. |
| **Package caps** | Max `128` resources, `1 MiB` per resource, `4 MiB` total counted across every resource path (repeated identical blobs count once per path), `1 MiB` DRISL manifest. | Keeps locked-view packages fast and bounded across all native hosts without repeated-CID amplification. Override with `--max-resources`, `--max-asset`, `--max-total`, or `--rules`. |

## Responsive, Audio & Chrome Guidelines

- Do not draw fake browser chrome or OS window titlebars inside the tile; hosts provide their own frame and close affordances.
- Lay out responsively from narrow mobile widths (`360px` to `390px`) up to tablet split panes and desktop windows.
- Support light and dark color schemes via `color-scheme: light dark` and `prefers-color-scheme`.
- If a tile plays optional Web Audio feedback, guard `new AudioContext()` behind `navigator.userActivation?.hasBeenActive` so automated clicks and silent environments do not emit autoplay console warnings.

## Preview CSP Headers

`tile-kit preview` serves these `Content-Security-Policy` headers so you can test containment locally:

- **Default (`preview`):**
  `default-src 'self' blob: data:; script-src 'self' blob: data: 'unsafe-inline' 'unsafe-eval' 'wasm-unsafe-eval'; style-src 'self' blob: data: 'unsafe-inline'; connect-src 'self' blob: data:; frame-src 'self' blob: data:; form-action 'self'; manifest-src 'none'; object-src 'none'; base-uri 'self'`
- **Locked (`preview --strict` or `--locked`):**
  `default-src 'self' blob: data:; script-src 'self' blob: data: 'unsafe-inline' 'unsafe-eval'; style-src 'self' blob: data: 'unsafe-inline'; connect-src 'self'; worker-src 'none'; frame-src 'self' blob: data:; form-action 'self'; manifest-src 'none'; object-src 'none'; base-uri 'self'`

Prefer external `/style.css` and `/app.js` files over inline `<style>` / `<script>` blocks for maximum portability across hosts with tighter CSPs.

## Custom Host Rule Packs (`--rules <rules.json>`)

Host-specific skills can extend `tile-kit validate` and `tile-kit pack` without modifying this skill by passing a JSON rules file:

```json
{
  "profile": "locked",
  "require_description": true,
  "require_icon": true,
  "require_icon_purpose": "any",
  "limits": {
    "max_resources": 128,
    "max_asset_bytes": 1048576,
    "max_total_bytes": 4194304,
    "max_manifest_bytes": 1048576,
    "max_icon_bytes": 262144,
    "max_icon_dim": 1024
  },
  "forbid_patterns": [
    {
      "id": "no_eval",
      "pattern": "\\beval\\s*\\(",
      "files": "\\.(?:js|mjs|html)$",
      "severity": "error",
      "message": "avoid eval() in host-specific tiles"
    }
  ],
  "require_patterns": [
    {
      "id": "uses_tp_data",
      "pattern": "/\\.well-known/web-tiles/data\\.js",
      "files": "\\.(?:js|mjs|html)$",
      "severity": "warning",
      "message": "expected tile to import tp-data"
    }
  ]
}
```
