// SPDX-License-Identifier: Apache-2.0
import { mkdir, mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { createRegistry, createRuntime, PiiSessionVault, ROLE_RANKS } from '@j-tech-sa/taac';
import { AirlockTransactionHost, runAirlockRewindCommand } from '@j-tech-sa/airlock/openapi';
import { createJFlightRecorder } from '@j-tech-sa/airlock/recorder';
import type { CliDeps, CliRunResult, CliServerHandle, ParsedCliCommand } from '../args.js';

type RewindCmd = Extract<ParsedCliCommand, { readonly kind: 'rewind' }>;
type UiCmd = Extract<ParsedCliCommand, { readonly kind: 'ui' }>;

export function isLoopbackBindHost(rawHost: string): boolean {
  const trimmed = rawHost.trim().toLowerCase();
  const unwrapped = trimmed.startsWith('[') && trimmed.endsWith(']') ? trimmed.slice(1, -1) : trimmed;
  return unwrapped === '127.0.0.1' || unwrapped === '::1' || unwrapped === 'localhost';
}

function formatErr(code: string, message: string, json: boolean, exitCode: 1 | 2): CliRunResult {
  return {
    exitCode,
    stdout: '',
    stderr: json ? JSON.stringify({ ok: false, error: { code, message } }) : `${code}: ${message}`,
  };
}

export async function waitForServerShutdown(
  handle: CliServerHandle,
  abortSignal: AbortSignal | undefined,
  onReady: CliDeps['onServerReady'],
): Promise<void> {
  await onReady?.(handle);
  if (abortSignal?.aborted) {
    await handle.close();
    return;
  }
  await new Promise<void>((resolve) => {
    let closed = false;
    const shutdown = (): void => {
      if (closed) return;
      closed = true;
      cleanup();
      void handle.close().finally(resolve);
    };
    const cleanup = (): void => {
      abortSignal?.removeEventListener('abort', shutdown);
      process.removeListener('SIGINT', shutdown);
      process.removeListener('SIGTERM', shutdown);
    };
    abortSignal?.addEventListener('abort', shutdown, { once: true });
    process.once('SIGINT', shutdown);
    process.once('SIGTERM', shutdown);
  });
}

export async function runRewindCliCommand(cmd: RewindCmd): Promise<CliRunResult> {
  if (cmd.role === 'auditor' || ROLE_RANKS[cmd.role] < ROLE_RANKS.team) {
    return formatErr(
      'ERR_FORBIDDEN',
      `Role "${cmd.role}" is denied mutation/rewind privileges (HTTP 403).`,
      cmd.json,
      1,
    );
  }
  const { SqliteWalUndoLedger } = await import('@j-tech-sa/taac/node');
  const ledger = new SqliteWalUndoLedger(cmd.dbPath ?? ':memory:');
  try {
    const registry = await createRegistry([]);
    const piiVault = new PiiSessionVault();
    const runtime = createRuntime({ registry, undoLedger: ledger, piiVault });
    const host = new AirlockTransactionHost({ runtime, undoLedger: ledger, piiVault });
    const stdoutLines: string[] = [];
    const stderrLines: string[] = [];
    const nowMs = Date.now();
    const outcome = await runAirlockRewindCommand(cmd.rawArgs, {
      host,
      context: {
        callerId: `cli-rewind-${cmd.role}`,
        callerRole: cmd.role,
        tenantId: cmd.tenantId,
        idempotencyKey: `cli-rewind-${nowMs}`,
        ports: {},
        computeStateHash: async () => '',
        nowIso: () => new Date().toISOString(),
        nowMs: () => Date.now(),
      },
      writeStdout: (line) => stdoutLines.push(line),
      writeStderr: (line) => stderrLines.push(line),
    });
    return {
      exitCode: outcome.exitCode,
      stdout: stdoutLines.join('\n'),
      stderr: stderrLines.join('\n'),
    };
  } catch (err) {
    return formatErr('ERR_REWIND_FAILED', err instanceof Error ? err.message : String(err), cmd.json, 1);
  } finally {
    ledger.close();
  }
}

export async function runUiCommand(cmd: UiCmd, deps: CliDeps): Promise<CliRunResult> {
  if (!isLoopbackBindHost(cmd.host)) {
    return formatErr(
      'ERR_NON_LOOPBACK_FORBIDDEN',
      `Console bind host "${cmd.host}" is forbidden. Only loopback (127.0.0.1, ::1, localhost) is allowed.`,
      cmd.json,
      1,
    );
  }
  const uiMod = await import('@j-tech-sa/airlock-ui');
  if (!uiMod.isLoopbackHost(cmd.host)) {
    return formatErr(
      'ERR_NON_LOOPBACK_FORBIDDEN',
      `Console bind host "${cmd.host}" failed loopback verification.`,
      cmd.json,
      1,
    );
  }
  await import('@j-tech-sa/taac/node');
  let tempDir: string | undefined;
  let recorder: Awaited<ReturnType<typeof createJFlightRecorder>> | undefined;
  try {
    const flightPath =
      cmd.flightDir !== undefined
        ? cmd.flightDir.endsWith('.jsonl')
          ? path.resolve(cmd.flightDir)
          : path.join(path.resolve(cmd.flightDir), 'airlock.jflight.jsonl')
        : path.join((tempDir = await mkdtemp(path.join(os.tmpdir(), 'j-airlock-ui-'))), 'airlock.jflight.jsonl');
    await mkdir(path.dirname(flightPath), { recursive: true });
    recorder = await createJFlightRecorder({ filePath: flightPath });
    const handle = await uiMod.startDrawerServer({
      host: cmd.host,
      port: cmd.port,
      profileId: cmd.profileId,
      recorder,
      flightPath,
      ...(cmd.dbPath !== undefined ? { dbPath: path.resolve(cmd.dbPath) } : {}),
    });
    const serverHandle: CliServerHandle = {
      url: handle.url,
      host: handle.host,
      port: handle.port,
      async close() {
        await handle.close();
      },
    };
    await waitForServerShutdown(serverHandle, deps.abortSignal, deps.onServerReady);
    const stdout = cmd.json
      ? JSON.stringify({
          ok: true,
          url: handle.url,
          host: handle.host,
          port: handle.port,
          profileId: cmd.profileId,
          lang: cmd.lang,
          theme: cmd.theme,
          wanEgressBytes: 0,
        })
      : `[j-airlock ui] stopped ${handle.url} (profile=${cmd.profileId}, lang=${cmd.lang}, theme=${cmd.theme})`;
    return { exitCode: 0, stdout, stderr: '' };
  } catch (err) {
    return formatErr('ERR_UI_SERVER_FAILED', err instanceof Error ? err.message : String(err), cmd.json, 1);
  } finally {
    recorder?.destroy();
    if (tempDir !== undefined) {
      await rm(tempDir, { recursive: true, force: true });
    }
  }
}
