// SPDX-License-Identifier: Apache-2.0
import { chmodSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const PKG_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const BIN_PATH = path.join(PKG_ROOT, 'dist', 'cli-bin.js');
const EXPECTED_SHEBANG = '#!/usr/bin/env node';
const EXPECTED_MODE = 0o755;
const checkOnly = process.argv.includes('--check');

function main() {
  let content;
  try {
    content = readFileSync(BIN_PATH, 'utf8');
  } catch (err) {
    console.error(`[finalize-cli-bin] Missing ${BIN_PATH}: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  }
  const firstLine = content.split(/\r?\n/, 1)[0] ?? '';
  if (firstLine !== EXPECTED_SHEBANG) {
    console.error(`[finalize-cli-bin] Invalid shebang in ${BIN_PATH}: expected "${EXPECTED_SHEBANG}", got "${firstLine}"`);
    process.exit(1);
  }
  if (!checkOnly) {
    chmodSync(BIN_PATH, EXPECTED_MODE);
  }
  const actualMode = statSync(BIN_PATH).mode & 0o777;
  if (actualMode !== EXPECTED_MODE) {
    console.error(
      `[finalize-cli-bin] Mode mismatch on ${BIN_PATH}: expected 0${EXPECTED_MODE.toString(8)}, got 0${actualMode.toString(8)}`,
    );
    process.exit(1);
  }
  console.log(`[finalize-cli-bin] ${checkOnly ? 'CHECK' : 'OK'} ${BIN_PATH} mode=0${actualMode.toString(8)} shebang=ok`);
}

main();
