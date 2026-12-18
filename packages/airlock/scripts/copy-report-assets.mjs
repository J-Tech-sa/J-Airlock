#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
import fs from 'node:fs';
import path from 'node:path';

const PKG_ROOT = path.resolve(import.meta.dirname, '..');
const SRC_STYLES = path.join(PKG_ROOT, 'src', 'report', 'styles');
const DIST_STYLES = path.join(PKG_ROOT, 'dist', 'report', 'styles');
const SRC_CLIENT = path.join(PKG_ROOT, 'src', 'report', 'client');
const DIST_CLIENT = path.join(PKG_ROOT, 'dist', 'report', 'client');

function main() {
  fs.mkdirSync(DIST_STYLES, { recursive: true });
  fs.mkdirSync(DIST_CLIENT, { recursive: true });

  fs.cpSync(SRC_STYLES, DIST_STYLES, { recursive: true });
  fs.cpSync(SRC_CLIENT, DIST_CLIENT, { recursive: true });

  const requiredAssets = [
    path.join(DIST_STYLES, 'jt-tokens.css'),
    path.join(DIST_STYLES, 'jt-base.css'),
    path.join(DIST_STYLES, 'jt-chrome.css'),
    path.join(DIST_STYLES, 'jt-components.css'),
    path.join(DIST_STYLES, 'proof-pack.css'),
    path.join(DIST_CLIENT, 'proof-pack-controls.js'),
  ];

  for (const assetPath of requiredAssets) {
    if (!fs.existsSync(assetPath)) {
      throw new Error(`ERR_REPORT_ASSET_COPY_FAILED: Expected copied asset missing at ${assetPath}`);
    }
  }
}

main();
