/**
 * Sanchit Interceptor — Extension Packager
 *
 * Stages only runtime extension files (excluding tests, samples, CI, and master artwork)
 * into dist/unpacked/ and creates dist/sanchit-interceptor-v<version>.zip.
 */

import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, 'manifest.json'), 'utf8'));
const version = manifest.version;
const distDir = path.join(ROOT, 'dist');
const stageDir = path.join(distDir, 'unpacked');
const zipName = `sanchit-interceptor-v${version}.zip`;
const zipPath = path.join(distDir, zipName);

const INCLUDE_FILES = [
  'manifest.json',
  'background.js',
  'db.js',
  'log.html',
  'log.js',
  'log.css',
  'options.html',
  'options.js',
  'popup.html',
  'popup.js',
  'popup.css',
  'LICENSE',
  'icons/icon16.png',
  'icons/icon48.png',
  'icons/icon128.png',
];

const INCLUDE_DIRS = ['core'];

fs.rmSync(stageDir, { recursive: true, force: true });
fs.rmSync(zipPath, { force: true });
fs.mkdirSync(stageDir, { recursive: true });

for (const rel of INCLUDE_FILES) {
  const src = path.join(ROOT, rel);
  const dest = path.join(stageDir, rel);
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  fs.copyFileSync(src, dest);
}

for (const dir of INCLUDE_DIRS) {
  fs.cpSync(path.join(ROOT, dir), path.join(stageDir, dir), { recursive: true });
}

if (process.platform === 'win32') {
  const escapedStage = stageDir.replace(/'/g, "''");
  const escapedZip = zipPath.replace(/'/g, "''");
  execFileSync(
    'powershell',
    [
      '-NoProfile',
      '-Command',
      `Compress-Archive -Path '${escapedStage}\\*' -DestinationPath '${escapedZip}' -Force`,
    ],
    { stdio: 'inherit' }
  );
} else {
  execFileSync('zip', ['-r', '-q', zipPath, '.'], { cwd: stageDir, stdio: 'inherit' });
}

console.log(`Packaged ${zipPath}`);
