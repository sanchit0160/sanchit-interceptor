/**
 * Sanchit Interceptor — Extension & Repository Validation Script
 *
 * Verifies:
 * 1. manifest.json structure and referenced extension assets
 * 2. JavaScript syntax across all project files
 * 3. Sample .sanchit and .burp fixtures parse cleanly
 * 4. Repository hygiene (no hardcoded local filesystem paths in docs)
 */

import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { parseSanchitProject } from '../core/sanchit-format.js';
import { parseBurpXml } from '../core/burp-xml-parser.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

let passed = 0;
let failed = 0;

function check(condition, message) {
  if (condition) {
    passed++;
    console.log(`  ✓ ${message}`);
  } else {
    failed++;
    console.error(`  ✗ FAIL: ${message}`);
  }
}

function assertFileExists(relPath, label) {
  const fullPath = path.join(ROOT, relPath);
  check(fs.existsSync(fullPath), `${label || relPath} exists`);
}

function collectJsFiles(dir) {
  const results = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (['.git', 'node_modules', 'dist', 'build'].includes(entry.name)) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...collectJsFiles(full));
    } else if (entry.isFile() && (entry.name.endsWith('.js') || entry.name.endsWith('.mjs'))) {
      results.push(full);
    }
  }
  return results;
}

console.log('\n=== Validating: manifest.json & Extension Assets ===');
const manifestPath = path.join(ROOT, 'manifest.json');
const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));

check(manifest.manifest_version === 3, 'manifest_version is 3');
check(typeof manifest.name === 'string' && manifest.name.length > 0, 'manifest.name is set');
check(/^\d+\.\d+\.\d+/.test(manifest.version || ''), 'manifest.version follows semver');
check(
  typeof manifest.description === 'string' &&
  manifest.description.length > 0 &&
  manifest.description.length <= 132,
  `manifest.description is present and <= 132 chars (${(manifest.description || '').length})`
);

if (manifest.background?.service_worker) {
  assertFileExists(manifest.background.service_worker, `service_worker (${manifest.background.service_worker})`);
}
if (manifest.action?.default_popup) {
  assertFileExists(manifest.action.default_popup, `default_popup (${manifest.action.default_popup})`);
}
if (manifest.options_page) {
  assertFileExists(manifest.options_page, `options_page (${manifest.options_page})`);
}

for (const [size, iconPath] of Object.entries(manifest.icons || {})) {
  assertFileExists(iconPath, `icons[${size}] (${iconPath})`);
}
for (const [size, iconPath] of Object.entries(manifest.action?.default_icon || {})) {
  assertFileExists(iconPath, `action.default_icon[${size}] (${iconPath})`);
}

console.log('\n=== Validating: JavaScript Syntax ===');
const jsFiles = collectJsFiles(ROOT);
for (const file of jsFiles) {
  const rel = path.relative(ROOT, file).replace(/\\/g, '/');
  try {
    execFileSync(process.execPath, ['--check', file], { stdio: 'pipe' });
    check(true, `syntax ok: ${rel}`);
  } catch (err) {
    check(false, `syntax error in ${rel}: ${err.stderr?.toString() || err.message}`);
  }
}

console.log('\n=== Validating: Sample Fixtures ===');
const sanchitSample = fs.readFileSync(path.join(ROOT, 'samples/sample-project.sanchit'), 'utf8');
const parsedSanchit = parseSanchitProject(sanchitSample);
check(parsedSanchit.requests.length === 3, 'samples/sample-project.sanchit parses 3 requests');
check(parsedSanchit.repeaterTabs.length === 2, 'samples/sample-project.sanchit parses 2 repeater tabs');

const burpSample = fs.readFileSync(path.join(ROOT, 'samples/burp-export-sample.burp'), 'utf8');
const parsedBurp = parseBurpXml(burpSample);
check(parsedBurp.requests.length === 2, 'samples/burp-export-sample.burp parses 2 items');

console.log('\n=== Validating: Repository Hygiene ===');
const readme = fs.readFileSync(path.join(ROOT, 'README.md'), 'utf8');
check(!/[a-zA-Z]:\\Users\\/i.test(readme), 'README.md has no hardcoded Windows user paths');
check(!/\/Users\/[^/\s]+/i.test(readme), 'README.md has no hardcoded macOS user paths');
check(fs.existsSync(path.join(ROOT, 'LICENSE')), 'LICENSE exists');
check(fs.existsSync(path.join(ROOT, '.gitignore')), '.gitignore exists');

console.log(`\n========================================`);
console.log(`Validation Results: ${passed} PASSED, ${failed} FAILED`);
console.log(`========================================\n`);

if (failed > 0) {
  process.exit(1);
}
