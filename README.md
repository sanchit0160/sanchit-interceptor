# Sanchit Interceptor — Web Security Workbench & HTTP Proxy

[![CI](https://github.com/sanchit0160/sanchit-interceptor/actions/workflows/ci.yml/badge.svg)](https://github.com/sanchit0160/sanchit-interceptor/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-f59e0b.svg)](LICENSE)
[![Version](https://img.shields.io/badge/version-1.0.0-orange.svg)](manifest.json)
[![Manifest V3](https://img.shields.io/badge/Chrome-Manifest%20V3-blue.svg)](manifest.json)

> **Sanchit Interceptor** is an in-browser web security workbench and HTTP proxy extension built on Chrome Manifest V3 and the Chrome DevTools Protocol (`CDP`). It brings request inspection, live interception, a cross-origin Repeater, Decoder/JWT analysis, Target scope filtering, and an LCS Comparer directly into Chromium browsers—with native **`.sanchit`** project files, **`.burp` / `.xml`** Burp Suite portability, and **HAR 1.2** support.

---

## ⚡ Key Highlights

* **100% In-Browser Execution**: Runs directly inside Chromium browsers (Chrome, Brave, Edge) using `chrome.debugger`—no external proxy daemon, local CA certificate installation, or Java runtime required.
* **Native `.sanchit` Project Container**: Saves and restores captured HTTP exchanges, headers, bodies, cookies, timings, user notes, highlights, Repeater tabs, and scope rules in a structured JSON container (`SANCHIT_BURP_PROJECT_V1`).
* **Burp Suite XML Bi-Directional Portability**: Drag and drop Burp Suite exports (`.burp` / `.xml`) with automatic Base64 payload decoding, and export captured sessions back to Burp Suite XML format.
* **Cross-Origin Repeater**: Issue modified HTTP requests across origins from the background service worker (`<all_urls>`).
* **LCS Comparer Suite**: Diff HTTP requests, responses, or arbitrary payloads by words, lines, or 16-byte hex dumps with synchronized side-by-side scrolling, unified view, and difference navigation (`F7`).
* **Dedicated Raw HTTP Streams**: Inspect raw HTTP request and response wire text alongside structured header, body, cookie, timing, hex, and sandboxed HTML preview tabs.
* **Decoder & JWT Inspector**: Encode/decode URL, Base64, Hex, and HTML entities, compute hashes (MD5, SHA-1, SHA-256), auto-detect formats, and inspect JWT headers, payload claims, and expiration timestamps.

---

## 🧰 The Toolset

### 1. ⚡ Proxy & Traffic History
* **Live HTTP History**: Real-time traffic capture via CDP indexing sequence numbers, timestamps, HTTP methods, status codes, hosts, paths, MIME groups, response sizes, and durations.
* **Deep Search & Filters**: Case-insensitive full-text search across URLs, hosts, paths, methods, MIME groups, status codes, user notes, headers, and request/response bodies, plus filters for method, status class (`2xx`–`5xx`), MIME group, host, and scope.
* **Segmented Inspector Bar**:
  * **REQ Group**: `Headers` (Key-Value table) | `Body` (formatted) | `Raw` (Raw HTTP request wire format).
  * **RES Group**: `Headers` (Key-Value table) | `Body` (formatted) | `Raw` (Raw HTTP response wire format).
  * **Analysis Group**: `Cookies` (Request & `Set-Cookie` breakdown) | `Timing` (Blocked, DNS, Connect, SSL, Send, Wait, Receive breakdown).
  * **Viewers Group**: `Hex` (16-byte hex dump, first 16 KB) | `Preview` (Sandboxed `iframe` HTML render).
* **Live WebSocket Monitor**: Real-time capture and inspection of inbound and outbound WebSocket frames (`Network.webSocket*`).
* **Binary Preservation**: Preserves non-text response bodies via Base64 encoding (up to 5 MB per response).

### 2. 🛑 Intercept (Live Request Tampering)
* **Real-Time Pausing**: Pauses in-flight tab requests before transmission using CDP `Fetch.enable`.
* **Tamper & Forward**: Edit the target URL, HTTP method, request headers, and request body in raw HTTP format before forwarding.
* **Drop Request**: Abort paused requests (`Fetch.failRequest`) to test client-side error handling.
* **Queue Management**: Global intercept switch in the top bar with a live queued request counter.

### 3. 🔄 Repeater
* **Tabbed Crafter**: Create, rename, and manage multiple persisted request tabs in IndexedDB.
* **1-Click Send**: Send selected requests directly from History (`Ctrl+R` or right-click context menu).
* **Background Execution**: Dispatches requests via the background service worker (`redirect: 'manual'`).
* **Response Inspector**: Switch between `Pretty`, `Raw`, `Headers`, and sandboxed `Render` response views.
* **Comparer Connectors**: Use `⚖️ Compare Req` and `⚖️ Compare Res` to load Repeater payloads directly into Comparer.

### 4. 🔤 Decoder & JWT Inspector
* **Transformations**: URL encode/decode, Base64 encode/decode (UTF-8 safe), Hex encode/decode, and HTML entity encode/decode.
* **Cryptographic Hashes**: UI actions for MD5 (pure JS), SHA-1, and SHA-256 (Web Crypto API; `core/crypto-utils.js` `computeHash` also supports SHA-384 and SHA-512).
* **Smart Format Detector**: Auto-detects JWT, Base64, Hex, URL-encoded, and HTML-entity inputs as you type.
* **JWT Analyzer**: Decodes JWT header and payload claims with a `valid` / `expired` banner based on `exp`.

### 5. 🎯 Target & Site Map
* **Host Site Map**: Groups captured traffic by host with an endpoint overview panel.
* **Target Scope Rules**: Filter HTTP history to in-scope targets using wildcard subdomains (e.g. `*.example.com`) or host/URL substring rules.

### 6. ⚖️ Comparer (Diff Engine)
* **Compare Modes**:
  * **Compare Words**: Inline token-level diff highlighting within modified lines using Longest Common Subsequence (`LCS`).
  * **Compare Lines**: Line-by-line diffing.
  * **Compare Bytes**: Converts inputs to 16-byte hex dump lines and diffs them byte-by-byte.
* **Views & Options**: Synchronized side-by-side scrolling, inline unified diff view, `Ignore Whitespace`, `Ignore Case`, and `Swap A ⇄ B`.
* **Difference Navigation**: Jump across changes with `▲ Prev Diff` / `▼ Next Diff` or `F7` / `Shift+F7`.
* **History Slot Loaders**: Load `Full`, `Req`, `Res`, or `Body` from any captured item into Source A or Source B.

---

## 💾 Supported Project & Capture Formats

* **`.sanchit` Project Container**: Structured JSON project file (`SANCHIT_BURP_PROJECT_V1`) containing summary statistics, requests, responses, notes, highlights, Repeater tabs, and scope rules. Save via **Save .sanchit** (`Ctrl+S`) and load via **Load File** (`Ctrl+O`).
* **`.burp` / `.xml` (Burp Suite XML)**: Drag and drop Burp Suite item exports with Base64 payload decoding, or export captured traffic via **Export ▾ -> Export Burp XML (.burp)**.
* **`.har` (HAR 1.2) & `.json`**: Import and export standard HAR 1.2 archives and raw JSON request arrays.

### Try with Included Samples
Two sanitized sample fixtures are included in [`samples/`](samples/) so you can explore the workbench immediately without attaching to a live tab:
* [`samples/sample-project.sanchit`](samples/sample-project.sanchit) — Sample `.sanchit` workspace with captured API exchanges, JWT responses, scope rules, and Repeater tabs.
* [`samples/burp-export-sample.burp`](samples/burp-export-sample.burp) — Sample Burp Suite XML export with Base64-encoded request/response payloads.

---

## ⌨️ Keyboard Shortcuts

| Shortcut | Action |
| :--- | :--- |
| `Ctrl+R` / `Cmd+R` | Send selected request to Repeater |
| `Ctrl+S` / `Cmd+S` | Save current session as `.sanchit` project |
| `Ctrl+O` / `Cmd+O` | Open Load File modal |
| `Ctrl+F` / `Cmd+F` | Focus search filter bar |
| `F7` / `ArrowDown` | Next difference (in Comparer view) |
| `Shift+F7` / `ArrowUp` | Previous difference (in Comparer view) |
| `ArrowUp` / `ArrowDown` | Navigate request history rows |
| `Right Click` (Row) | Open context menu |
| `Escape` | Close active modal, export menu, or context menu |

---

## 📦 Installation & Usage

### Option 1: Install from GitHub Releases (Recommended)
1. Download the latest `sanchit-interceptor-v*.zip` from [GitHub Releases](https://github.com/sanchit0160/sanchit-interceptor/releases) and extract it to a folder.
2. Open your Chromium browser (Chrome, Brave, or Edge) and navigate to `chrome://extensions/`.
3. Enable **Developer mode** (top-right toggle).
4. Click **Load unpacked** and select the extracted folder.

### Option 2: Load Directly from Source
1. Clone this repository:
   ```bash
   git clone https://github.com/sanchit0160/sanchit-interceptor.git
   cd sanchit-interceptor
   ```
2. Open your Chromium browser and navigate to `chrome://extensions/`.
3. Enable **Developer mode** (top-right toggle).
4. Click **Load unpacked** and select the cloned `sanchit-interceptor` directory (or run `npm run package` first to stage a minimal build in `dist/unpacked/`).

### Getting Started
1. Pin and click the **Sanchit Interceptor** toolbar icon, then click **Open Sanchit Interceptor**.
2. Click **Attach** to begin capturing traffic on the active tab, or click **Load File** (`Ctrl+O`) and drop a sample file from [`samples/`](samples/).

---

## 🔐 Extension Permissions

Sanchit Interceptor requests the following Manifest V3 permissions strictly for local in-browser inspection and testing:

| Permission | Purpose |
| :--- | :--- |
| `debugger` | Attaches via Chrome DevTools Protocol (`Network`, `Page`, `Fetch`) to inspect traffic, WebSockets, and pause/modify requests. |
| `storage` & `unlimitedStorage` | Stores preferences and large HTTP captures locally in browser storage/IndexedDB. |
| `tabs` | Identifies the active tab to attach to and opens or focuses the workbench tab (`log.html`). |
| `downloads` | Declared for extension export workflows. |
| `alarms` | Keeps the background service worker responsive during long sessions. |
| `<all_urls>` | Enables the Repeater service worker to issue test HTTP requests across origins. |

---

## 📁 Project Structure

```text
.
├── manifest.json            # Chrome Extension Manifest V3 configuration
├── background.js            # CDP service worker (capture, Fetch intercept, Repeater)
├── db.js                    # IndexedDB persistence layer
├── popup.html / .js / .css  # Extension toolbar popup
├── options.html / .js       # Extension options page
├── log.html / .js / .css    # Main workbench UI and controller
├── core/
│   ├── http-parser.js       # Raw HTTP request/response parser and formatter
│   ├── sanchit-format.js    # .sanchit project container serializer/parser
│   ├── burp-xml-parser.js   # Burp Suite XML (.burp) parser/exporter
│   ├── har-parser.js        # HAR 1.2 parser/exporter
│   ├── crypto-utils.js      # Encoders, decoders, hashes, JWT & format detection
│   └── diff-engine.js       # LCS line, word, and byte/hex diff engine
├── icons/                   # Extension icons (16, 48, 128 px)
├── samples/                 # Sample .sanchit and .burp fixtures
├── scripts/
│   └── package-extension.mjs # Packages runtime extension into dist/
└── test/
    ├── run-tests.js         # Core unit tests
    └── validate-extension.js # Manifest, syntax, sample, and hygiene checks
```

---

## 🧪 Running Tests & Validation

Requires Node.js `>=18` (zero external npm dependencies):

```bash
# Run core unit tests
npm test
# or: node test/run-tests.js

# Run extension manifest, syntax, sample, and hygiene validation
npm run validate

# Run both validation and unit tests
npm run check
```

---

## ⚠️ Responsible Use

This tool is intended exclusively for **authorized security testing, debugging, and educational research**. Only intercept, replay, or test web applications that you own or have explicit permission to assess. See [SECURITY.md](SECURITY.md) for vulnerability reporting and security guidelines.

---

## 🤝 Contributing

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) before opening an issue or pull request.

---

## 📄 Author & License

**Sanchit Interceptor** — Created & maintained by **Sanchit**.

Copyright &copy; 2026 Sanchit. Distributed under the [MIT License](LICENSE).
