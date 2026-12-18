// SPDX-License-Identifier: Apache-2.0
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import type { OcsfEventRecord } from '@j-tech-sa/sigma';
import {
  AIRLOCK_SIEM_DIALECTS,
  exportAirlockSigmaPack,
  generateSyntheticOcsfReplayEvents,
  runDuckDbReplay,
  type AirlockSiemDialect,
} from '@j-tech-sa/airlock/recorder';
import type { CliDeps, CliRunResult, ParsedCliCommand } from '../args.js';

type ExportSiemCmd = Extract<ParsedCliCommand, { readonly kind: 'export-siem' }>;
type ReplayCmd = Extract<ParsedCliCommand, { readonly kind: 'replay' }>;

const DIALECT_SET = new Set<string>(AIRLOCK_SIEM_DIALECTS);
const DUCKDB_INSTALL_HINT = 'Install the optional DuckDB addon with: pnpm add @duckdb/node-api';

function formatErr(code: string, message: string, json: boolean, exitCode: 1 | 2, hint?: string): CliRunResult {
  const errorObj = { code, message, ...(hint !== undefined ? { hint } : {}) };
  return {
    exitCode,
    stdout: '',
    stderr: json ? JSON.stringify({ ok: false, error: errorObj }) : `${code}: ${message}${hint ? ` (${hint})` : ''}`,
  };
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

async function loadReplayEvents(inputPath: string | undefined): Promise<readonly OcsfEventRecord[]> {
  if (inputPath === undefined) {
    return generateSyntheticOcsfReplayEvents(24);
  }
  const text = await readFile(path.resolve(inputPath), 'utf8');
  const events: OcsfEventRecord[] = [];
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const trimmed = (lines[i] ?? '').trim();
    if (!trimmed) continue;
    const parsed: unknown = JSON.parse(trimmed);
    if (!isPlainObject(parsed)) {
      throw new Error(`Invalid JSONL event object at line ${i + 1}`);
    }
    const ocsf = isPlainObject(parsed['ocsfEvent']) ? parsed['ocsfEvent'] : parsed;
    events.push(ocsf as OcsfEventRecord);
  }
  return events;
}

export async function runExportSiemCommand(cmd: ExportSiemCmd): Promise<CliRunResult> {
  let dialects: readonly AirlockSiemDialect[] | undefined;
  if (cmd.dialect !== 'all') {
    const requested = cmd.dialect.split(',').map((item) => item.trim()).filter(Boolean);
    for (const d of requested) {
      if (!DIALECT_SET.has(d)) {
        return formatErr(
          'ERR_INVALID_DIALECT',
          `Unknown dialect "${d}". Expected "all" or one of: ${AIRLOCK_SIEM_DIALECTS.join(', ')}`,
          cmd.json,
          2,
        );
      }
    }
    dialects = requested as AirlockSiemDialect[];
  }
  try {
    const pack = exportAirlockSigmaPack(dialects !== undefined ? { dialects } : undefined);
    if (cmd.outputDir !== undefined) {
      const outAbs = path.resolve(cmd.outputDir);
      await mkdir(outAbs, { recursive: true });
      await writeFile(path.join(outAbs, 'siem-export.json'), `${JSON.stringify(pack, null, 2)}\n`, 'utf8');
      for (const dialect of pack.dialects) {
        await writeFile(
          path.join(outAbs, `${dialect}.json`),
          `${JSON.stringify(pack.byDialect[dialect], null, 2)}\n`,
          'utf8',
        );
      }
    }
    const ok = pack.failedCompilations === 0;
    const stdout = cmd.json
      ? JSON.stringify({ ok, ...pack })
      : `[j-airlock export-siem] rules=${pack.totalRules} dialects=${pack.dialects.length} passed=${pack.passedCompilations}/${pack.totalCompilations} sha256=${pack.packSha256}`;
    return { exitCode: ok ? 0 : 1, stdout, stderr: '' };
  } catch (err) {
    return formatErr('ERR_EXPORT_SIEM_FAILED', err instanceof Error ? err.message : String(err), cmd.json, 1);
  }
}

export async function runReplayCommand(cmd: ReplayCmd, deps: CliDeps): Promise<CliRunResult> {
  let events: readonly OcsfEventRecord[];
  try {
    events = await loadReplayEvents(cmd.inputPath);
  } catch (err) {
    return formatErr('ERR_REPLAY_INPUT_INVALID', err instanceof Error ? err.message : String(err), cmd.json, 2);
  }
  try {
    const result = await runDuckDbReplay(events, {
      ...(cmd.memoryLimit !== undefined ? { memoryLimit: cmd.memoryLimit } : {}),
      ...(deps.duckdbModuleLoader !== undefined ? { moduleLoader: deps.duckdbModuleLoader } : {}),
    });
    const stdout = cmd.json
      ? JSON.stringify({ ok: true, wanEgressBytes: 0, ...result })
      : `[j-airlock replay] events=${result.totalEvents} rules=${result.totalRules} matches=${result.totalMatches} sha256=${result.resultSha256}`;
    return { exitCode: 0, stdout, stderr: '' };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    const errCode = typeof err === 'object' && err !== null && 'code' in err ? String((err as { code?: unknown }).code ?? '') : '';
    const isDuckDbUnavailable =
      deps.duckdbModuleLoader !== undefined ||
      errCode === 'ERR_SIGMA_DUCKDB_UNAVAILABLE' ||
      errCode === 'ERR_MODULE_NOT_FOUND' ||
      errCode === 'MODULE_NOT_FOUND' ||
      /duckdb|cannot find (?:module|package)|native binding|unavailable/i.test(message);
    if (isDuckDbUnavailable) {
      return formatErr('ERR_SIGMA_DUCKDB_UNAVAILABLE', message, cmd.json, 1, DUCKDB_INSTALL_HINT);
    }
    return formatErr('ERR_REPLAY_FAILED', message, cmd.json, 1);
  }
}
