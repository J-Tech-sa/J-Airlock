#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
import { runAirlockCli } from './cli.js';

async function main(): Promise<void> {
  const result = await runAirlockCli(process.argv.slice(2));
  if (result.stdout.length > 0) {
    process.stdout.write(result.stdout.endsWith('\n') ? result.stdout : `${result.stdout}\n`);
  }
  if (result.stderr.length > 0) {
    process.stderr.write(result.stderr.endsWith('\n') ? result.stderr : `${result.stderr}\n`);
  }
  process.exitCode = result.exitCode;
}

main().catch((err: unknown) => {
  const message = err instanceof Error ? err.message : String(err);
  process.stderr.write(`${JSON.stringify({ ok: false, error: { code: 'ERR_CLI_FATAL', message } })}\n`);
  process.exitCode = 1;
});
