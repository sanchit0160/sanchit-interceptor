# Changelog

All notable changes to **Sanchit Interceptor** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-10-11

### Added
- Chrome Manifest V3 extension architecture powered by Chrome DevTools Protocol (`chrome.debugger`).
- **Proxy & HTTP History**: Real-time request/response capture with headers, bodies (including Base64 binary preservation), cookies, timing breakdown, hex dump, sandboxed HTML preview, and WebSocket frame logging.
- **Intercept**: Live request pausing (`Fetch.enable`), raw HTTP editing, forwarding, and dropping.
- **Repeater**: Multi-tab request crafter with IndexedDB persistence and cross-origin service-worker execution.
- **Decoder & JWT Inspector**: URL, Base64, Hex, and HTML encode/decode, MD5/SHA-1/SHA-256 hashing, format auto-detection, and JWT claim/expiration inspection.
- **Target & Site Map**: Host hierarchy view and wildcard/substring Target Scope filtering.
- **Comparer**: LCS diff engine supporting word, line, and byte/hex modes, side-by-side synchronized scrolling, unified diff view, and `F7` diff navigation.
- **Import & Export**: Native `.sanchit` project format, bi-directional Burp Suite XML (`.burp` / `.xml`), HAR 1.2, and raw JSON support.
- Automated core test suite (`test/run-tests.js`) and sample fixtures (`samples/`).
