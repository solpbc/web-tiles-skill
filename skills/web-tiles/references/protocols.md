# DASL Web Tiles Protocols Reference

Tiles cannot make arbitrary network requests. Instead, hosts expose optional ES modules under `/.well-known/web-tiles/<name>.js`.

Always import protocols inside `try / catch` and degrade gracefully when a host does not provide a module. Never bundle copies of protocol modules inside a tile.

## 1. Data Passing (`/.well-known/web-tiles/data.js`, `tp-data`)

Exports:

- `addDataHandler(fn)`: register a callback receiving structured-clone payloads sent by the host.
- `removeDataHandler(fn)`: unregister a callback.
- `listen()`: signal to the host that the tile is ready to receive messages. Register handlers *before* calling `listen()`.
- `sendData(payload)`: send a structured-clone value (plain objects, arrays, primitives, `Date`, `Uint8Array`, `Map`, `Set`; no functions or DOM nodes) to the host.

### Standard event pattern

```js
let sendData = null;

try {
  const data = await import('/.well-known/web-tiles/data.js');
  sendData = data.sendData;
  data.addDataHandler((payload) => {
    if (!payload || typeof payload !== 'object') return;
    handleHostMessage(payload);
  });
  data.listen();
  sendData({ ready: true, accepts: ['state', 'theme'] });
} catch {
  // Standalone fallback when tp-data is absent.
}
```

### Defensive request/reply + push pattern (settle-once)

In web hosts, `sendData(payload)` returns `undefined` and replies arrive via `addDataHandler`. Some native hosts also resolve a Promise returned by `sendData(payload)` *in addition to* invoking `addDataHandler`. When a tile combines unsolicited host pushes (`on_ready`, live updates) with correlated RPCs, pass an `onPush` callback, track settled request IDs so dual-delivery replies are never forwarded twice, and call `listen()` only after handler registration:

```js
export function createRpcClient(dataMod, { onPush } = {}) {
  let seq = 0;
  const pending = new Map();
  const settledIds = new Set();

  function settle(msg, fromPromise = false) {
    if (!msg || typeof msg !== 'object') return false;
    if (typeof msg.id === 'string') {
      if (settledIds.has(msg.id)) return true;
      const entry = pending.get(msg.id);
      if (entry) {
        pending.delete(msg.id);
        settledIds.add(msg.id);
        clearTimeout(entry.timer);
        entry.resolve(msg);
        return true;
      }
      if (fromPromise) return false;
    }
    if (!fromPromise && typeof onPush === 'function') onPush(msg);
    return false;
  }

  dataMod.addDataHandler((msg) => settle(msg, false));

  function call(op, params = {}, timeoutMs = 10000) {
    const id = `req_${++seq}`;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new Error(`tp-data request timed out: ${op}`));
      }, timeoutMs);
      pending.set(id, { resolve, timer });
      try {
        const maybePromise = dataMod.sendData({ id, op, params });
        if (maybePromise && typeof maybePromise.then === 'function') {
          maybePromise.then(
            (directReply) => {
              if (directReply && typeof directReply === 'object') {
                settle({ id, ...directReply }, true);
              }
            },
            (err) => {
              if (pending.delete(id)) {
                clearTimeout(timer);
                reject(err);
              }
            },
          );
        }
      } catch (err) {
        if (pending.delete(id)) {
          clearTimeout(timer);
          reject(err);
        }
      }
    });
  }

  return { call, listen: () => dataMod.listen() };
}
```

Usage: `const rpc = createRpcClient(dataMod, { onPush: handleHostPush }); rpc.listen();`

Design tips for `tp-data`:
- Treat every incoming payload as untrusted input; validate shapes before rendering and never assign raw strings to `innerHTML`.
- Keep individual JSON payloads compact (under 64 KiB for compatibility with strict native hosts).
- Answer host commands with explicit `{ ok: true, ... }` or `{ ok: false, error }` shapes.

## 2. Sizing (`/.well-known/web-tiles/size.js`, `tp-size`)

Prefer declarative sizing in `manifest.json` first:

```json
"sizing": {
  "width": 520,
  "height": 360,
  "minHeight": 200,
  "maxHeight": 800,
  "fit": "height"
}
```

When using `fit: "height"` or `"both"`, do not set `height: 100%` or `height: 100vh` on `html` or `body`.

Script API (optional):
- `requestSize({ width?, height? })` -> Promise resolving to `{ width, height, limits }` (actual granted CSS pixels and host limits).
- `addSizeHandler(fn)` / `removeSizeHandler(fn)` / `listen()` -> notified whenever host size or limits change.
- `fitContent({ width?, height? })` -> dynamically observes document root size and returns a cancel function.

## 3. Links (`/.well-known/web-tiles/link.js`, `tp-link`)

- Ordinary `<a href="https://example.com">` elements ask the host to open the external link on user click (`target` is ignored; `window.open()` returns `null`).
- From script, import `openLink(url)` and call it from a user gesture:

```js
try {
  const { openLink } = await import('/.well-known/web-tiles/link.js');
  const { opened } = await openLink('https://example.com/');
  if (!opened) showCopyableUrl('https://example.com/');
} catch {
  showCopyableUrl('https://example.com/');
}
```

- Relative URLs are rejected by `openLink`. Hosts may refuse or ignore link requests, so display important URLs visibly too.
- Never embed private data in outbound link URLs.

## 4. Testing Protocols Locally with `tile-kit preview`

`tile-kit preview <dir> --port 0 --json` serves the tile at `http://127.0.0.1:<port>/` with DASL security headers, working local mocks for `data.js`, `size.js`, and `link.js`, and prints a single startup JSON line:

```json
{"ok": true, "url": "http://127.0.0.1:41235/", "port": 41235, "dir": "/path/to/tile", "locked": false, "protocols": ["data.js", "size.js", "link.js"]}
```

### Control and bridge endpoints for automated testing

- `GET /__preview/status`: server metadata and connected SSE client count.
- `GET /__preview/events`: returns a JSON array `[...]` where each item has `protocol` (`"data"`, `"size"`, `"link"`, or `"host"`), `kind` (`"ready"`, `"data"`, `"send"`, `"request"`, `"open"`), optional `payload`, and `ts`.
- `POST /__preview/send`: push a JSON payload down to the tile's `addDataHandler` listeners (`{"payload": {...}}`).
- `POST /__preview/clear`: clear recorded events.
- `GET /__preview/stream`: Server-Sent Events stream consumed by mock `data.js`.
- `POST /__preview/ready`: triggers `on_ready` mock replies (`{"direct": true}` returns them directly in `replies` without SSE broadcast; `{}` also broadcasts to connected SSE streams).
- `POST /__preview/data`: sends a tile `sendData` payload (`{"payload": {...}}`) and returns `{"ok": true, "replies": [...]}`.
- Flags: `--strict` / `--locked` enforce locked CSP and reject query strings; `--allow-links` makes mock `openLink()` return `{ opened: true }` (default `false`); `--promise-reply` returns a resolving Promise from `sendData()`.

### Static fixtures (`--mock-data <file.json>`)

Pass a JSON fixture file:

```json
{
  "on_ready": [{ "type": "init", "items": ["Alpha", "Beta"] }],
  "responses": {
    "ping": { "ok": true, "pong": true }
  },
  "echo": false
}
```

`responses` matches on `payload.op`, `payload.type`, `payload.action`, or `payload.method` and automatically copies `payload.id` onto the reply if omitted.

### Pluggable mock handlers (`--mock-handler <script>`)

Downstream host toolkits and protocol-specific skills can plug into `tile-kit preview` without modifying this skill:

```bash
python3 scripts/tile-kit.py preview ./my-tile --strict --mock-handler ./my-mock.py -- --scenario normal
```

Protocol over stdin/stdout (one compact JSON line per call):
- Preview writes: `{"event": "ready"}` or `{"event": "data", "payload": <value>}`
- Handler writes: `{"replies": [<payload1>, ...]}` (or `{"replies": []}` for no reply)

Use `--promise-reply` alongside `--mock-handler` or `--mock-data` to test settle-once clients against hosts that settle both the `sendData()` Promise and `addDataHandler`.

## 5. Headless Chrome Verification Without Playwright

When `google-chrome` or `chromium` is installed (and Playwright is not), Node 22+ built-in `WebSocket` can drive Chrome DevTools Protocol (CDP) directly with zero dependencies:

1. Start Chrome headless with `--headless=new --no-sandbox --remote-debugging-port=0 --user-data-dir=<tmp> about:blank` and read `DevTools listening on ws://...` from stderr.
2. Connect with `new WebSocket(wsUrl)`, call `Target.createTarget` + `Target.attachToTarget` (`flatten: true`), then enable `Runtime.enable`, `Log.enable`, `Network.enable`, and `Page.enable` to capture `Runtime.consoleAPICalled`, `Runtime.exceptionThrown`, `Log.entryAdded`, `Network.loadingFailed`, and HTTP 4xx/5xx `Network.responseReceived` events.
3. Call `Emulation.setDeviceMetricsOverride` (`390x700` and `720x560`), navigate via `Page.navigate`, evaluate DOM assertions with `Runtime.evaluate`, and save screenshots via `Page.captureScreenshot` (base64 PNG).
4. Stop both Chrome and the preview server in a `finally` block.
