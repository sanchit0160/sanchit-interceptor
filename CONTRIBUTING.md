# Contributing to Sanchit Interceptor

Thank you for your interest in contributing to **Sanchit Interceptor**!

## Development Setup

This project is written in vanilla JavaScript (ES modules), HTML, and CSS with no bundler or external runtime dependencies.

1. Fork and clone the repository:
   ```bash
   git clone https://github.com/sanchit0160/sanchit-interceptor.git
   cd sanchit-interceptor
   ```
2. Load the extension in a Chromium browser:
   - Open `chrome://extensions/`
   - Enable **Developer mode**
   - Click **Load unpacked** and select the repository root
3. After making changes, click the **Reload** icon on the extension card in `chrome://extensions/` and refresh the workbench tab.

## Running Checks

Ensure Node.js `>=18` is installed, then run:

```bash
npm run check
```

This runs both:
- `npm run validate` (`node test/validate-extension.js`): validates `manifest.json`, checks JavaScript syntax across all `.js` files, verifies sample fixtures, and runs basic repository hygiene checks.
- `npm test` (`node test/run-tests.js`): runs the core module unit test suite.

## Pull Request Guidelines

- Keep pull requests focused and concise.
- Add or update unit tests in `test/run-tests.js` when modifying `core/` modules.
- Update `README.md` if you add user-facing features, shortcuts, or permissions.
- Do not commit sensitive capture files, credentials, `.zip`/`.crx`/`.pem` artifacts, or machine-specific paths.
- Ensure `npm run check` passes before submitting.

## Reporting Bugs & Requesting Features

Please use the GitHub issue templates when filing a bug report or feature request, and include browser version, OS, and reproduction steps when applicable.
