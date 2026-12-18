// SPDX-License-Identifier: Apache-2.0
import fs from 'node:fs';
import path from 'node:path';

const PKG_ROOT = path.resolve(import.meta.dirname, '..');
const SRC_STYLES = path.join(PKG_ROOT, 'src', 'styles');
const DIST_STYLES = path.join(PKG_ROOT, 'dist', 'styles');
const SRC_CLIENT = path.join(PKG_ROOT, 'src', 'client');
const DIST_CLIENT = path.join(PKG_ROOT, 'dist', 'client');

fs.cpSync(SRC_STYLES, DIST_STYLES, { recursive: true });
fs.cpSync(SRC_CLIENT, DIST_CLIENT, { recursive: true });

const REQUIRED_FILES = [
  'dist/styles/jt-tokens.css',
  'dist/styles/jt-base.css',
  'dist/styles/jt-chrome.css',
  'dist/styles/jt-components.css',
  'dist/styles/jt-taac-bridge.css',
  'dist/client/console-client.js',
  'assets/fonts/inter-latin.woff2',
  'assets/brand/logo-cyan.png',
  'assets/brand/logo-cyan-rev.png',
];

for (const rel of REQUIRED_FILES) {
  const full = path.join(PKG_ROOT, rel);
  if (!fs.existsSync(full) || fs.statSync(full).size === 0) {
    throw new Error(`ERR_MISSING_UI_ASSET: Missing or empty required UI asset '${rel}'`);
  }
}

console.log(`[copy-ui-assets] copied styles + client, verified ${REQUIRED_FILES.length} required files`);
