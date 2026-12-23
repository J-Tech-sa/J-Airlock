// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { runAirlockCli } from '../cli.js';
import { parseCliArgv } from '../args.js';

const execFileAsync = promisify(execFile);
const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
const PKG_ROOT = path.resolve(THIS_DIR, '..', '..', '..');
const BIN_PATH = path.join(PKG_ROOT, 'dist', 'cli-bin.js');

const BANNED_STATUTE_RE = new RegExp(`\\bArt(?:icle|\\.)\\s*${'3'}${'3'}\\b|\\u0627\\u0644\\u0645\\u0627\\u062f\\u0629\\s*${'3'}${'3'}`, 'i');

const SAMPLE_OPENAPI_JSON = JSON.stringify({
  openapi: '3.1.0',
  info: { title: 'Airlock Test API', version: '1.0.0' },
  servers: [{ url: 'https://api.example.invalid' }],
  paths: {
    '/customers/{id}': {
      get: {
        operationId: 'getCustomer',
        summary: 'Read customer record',
        parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'string' } }],
        responses: {
          '200': {
            description: 'OK',
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  properties: {
                    id: { type: 'string' },
                    nationalId: { type: 'string' },
                  },
                },
              },
            },
          },
        },
      },
    },
  },
});

describe('airlock-cli argv and core subcommands', () => {
  it('parses bare -- <mcp-cmd> as proxy command', () => {
    const parsed = parseCliArgv(['--', 'node', 'server.js', '--flag']);
    assert.equal(parsed.kind, 'proxy');
    if (parsed.kind === 'proxy') {
      assert.equal(parsed.mcpCommand, 'node');
      assert.deepEqual(parsed.mcpArgs, ['server.js', '--flag']);
    }
  });

  it('returns help and version with 0 B stderr and zero banned statute leaks', async () => {
    const help = await runAirlockCli(['--help']);
    assert.equal(help.exitCode, 0);
    assert.equal(help.stderr, '');
    assert.match(help.stdout, /PDPL Art\. 29/);
    assert.match(help.stdout, /--ndmo-classification/);
    assert.match(help.stdout, /--retention-days/);
    assert.equal(BANNED_STATUTE_RE.test(help.stdout), false);

    const ver = await runAirlockCli(['--version']);
    assert.equal(ver.exitCode, 0);
    assert.equal(ver.stderr, '');
    assert.equal(ver.stdout, '1.1.0');
  });

  it('runs demo --json in < 5s with 0 B WAN, 409 drift, 2-step LIFO rewind, and 0 B stderr', async () => {
    const t0 = performance.now();
    const res = await runAirlockCli(['demo', '--json']);
    const elapsed = performance.now() - t0;
    assert.equal(res.exitCode, 0, res.stderr);
    assert.equal(res.stderr, '');
    assert.ok(elapsed < 5000, `demo exceeded 5s: ${elapsed}ms`);
    assert.equal(BANNED_STATUTE_RE.test(res.stdout), false);

    const data = JSON.parse(res.stdout) as {
      ok: boolean;
      wanEgressBytes: number;
      vramMib: number;
      driftAndLifo: { driftBlocked: boolean; driftStatusCode: number; driftErrorCode: string; lifoUndoOrder: string[]; lifoVerified: boolean };
    };
    assert.equal(data.ok, true);
    assert.equal(data.wanEgressBytes, 0);
    assert.equal(data.vramMib, 0);
    assert.equal(data.driftAndLifo.driftBlocked, true);
    assert.equal(data.driftAndLifo.driftStatusCode, 409);
    assert.equal(data.driftAndLifo.driftErrorCode, 'ERR_DRYRUN_STATE_DRIFT');
    assert.equal(data.driftAndLifo.lifoVerified, true);
    assert.deepEqual(data.driftAndLifo.lifoUndoOrder, ['#SAGA-103', '#ACT-101']);
  });

  it('runs doctor --json with 0 B stderr', async () => {
    const res = await runAirlockCli(['doctor', '--json']);
    assert.equal(res.exitCode, 0, res.stderr);
    assert.equal(res.stderr, '');
    const data = JSON.parse(res.stdout) as { ok: boolean; wanEgressBytes: number; vramMib: number };
    assert.equal(data.ok, true);
    assert.equal(data.wanEgressBytes, 0);
    assert.equal(data.vramMib, 0);
  });

  it('runs wrap-openapi, report, audit-verify, and export-siem (6 dialects, 168/168)', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'airlock-cli-test-'));
    try {
      const specPath = path.join(tmp, 'api.openapi.json');
      const wrapOut = path.join(tmp, 'wrap-out');
      const packOut = path.join(tmp, 'proof-pack');
      const siemOut = path.join(tmp, 'siem-out');
      await writeFile(specPath, SAMPLE_OPENAPI_JSON, 'utf8');

      const wrapRes = await runAirlockCli(['wrap-openapi', specPath, '--out', wrapOut, '--json']);
      assert.equal(wrapRes.exitCode, 0, wrapRes.stderr);
      assert.equal(wrapRes.stderr, '');
      const wrapJson = JSON.parse(wrapRes.stdout) as { ok: boolean; toolCount: number };
      assert.equal(wrapJson.ok, true);
      assert.ok(wrapJson.toolCount >= 1);
      const savedCatalog = await readFile(path.join(wrapOut, 'compact-catalog.txt'), 'utf8');
      assert.ok(savedCatalog.length > 0);

      const reportRes = await runAirlockCli(['report', '--out', packOut, '--profile', 'gcc-enterprise', '--report-id', 'CLI-TEST-01', '--ndmo-classification', 'restricted', '--retention-days', '90', '--json']);
      assert.equal(reportRes.exitCode, 0, reportRes.stderr);
      assert.equal(reportRes.stderr, '');
      const reportJson = JSON.parse(reportRes.stdout) as { ok: boolean; ndmoGovernance?: { classification: string; retentionDays: number } };
      assert.equal(reportJson.ok, true);
      assert.deepEqual(reportJson.ndmoGovernance, { classification: 'restricted', retentionDays: 90 });

      const badTier = await runAirlockCli(['report', '--ndmo-classification', 'secret', '--json']);
      assert.equal(badTier.exitCode, 2);
      assert.match(badTier.stderr, /ERR_INVALID_NDMO_CLASSIFICATION/);

      const badDaysNeg = await runAirlockCli(['report', '--retention-days', '-1', '--json']);
      assert.equal(badDaysNeg.exitCode, 2);
      assert.match(badDaysNeg.stderr, /ERR_INVALID_NDMO_RETENTION_DAYS/);

      const badDaysFloat = await runAirlockCli(['report', '--retention-days', '1.5', '--json']);
      assert.equal(badDaysFloat.exitCode, 2);
      assert.match(badDaysFloat.stderr, /ERR_INVALID_NDMO_RETENTION_DAYS/);

      const badDaysHigh = await runAirlockCli(['report', '--retention-days', '36501', '--json']);
      assert.equal(badDaysHigh.exitCode, 2);
      assert.match(badDaysHigh.stderr, /ERR_INVALID_NDMO_RETENTION_DAYS/);

      const verifyRes = await runAirlockCli(['audit-verify', packOut, '--json']);
      assert.equal(verifyRes.exitCode, 0, verifyRes.stderr);
      assert.equal(verifyRes.stderr, '');
      assert.equal(BANNED_STATUTE_RE.test(verifyRes.stdout), false);
      const verifyJson = JSON.parse(verifyRes.stdout) as { ok: boolean; exitCode: number; piiFindings: number };
      assert.equal(verifyJson.ok, true);
      assert.equal(verifyJson.exitCode, 0);
      assert.equal(verifyJson.piiFindings, 0);

      const siemRes = await runAirlockCli(['export-siem', '--dialect', 'all', '--out', siemOut, '--json']);
      assert.equal(siemRes.exitCode, 0, siemRes.stderr);
      assert.equal(siemRes.stderr, '');
      const siemJson = JSON.parse(siemRes.stdout) as {
        ok: boolean;
        dialects: string[];
        passedCompilations: number;
        totalCompilations: number;
      };
      assert.equal(siemJson.ok, true);
      assert.equal(siemJson.dialects.length, 6);
      assert.equal(siemJson.passedCompilations, 168);
      assert.equal(siemJson.totalCompilations, 168);
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });

  it('fails closed on replay when DuckDB loader throws ERR_SIGMA_DUCKDB_UNAVAILABLE', async () => {
    const res = await runAirlockCli(['replay', '--json'], {
      duckdbModuleLoader: async () => {
        throw new Error('duckdb native binding missing');
      },
    });
    assert.equal(res.exitCode, 1);
    const err = JSON.parse(res.stderr) as { ok: boolean; error: { code: string; hint?: string } };
    assert.equal(err.ok, false);
    assert.equal(err.error.code, 'ERR_SIGMA_DUCKDB_UNAVAILABLE');
    assert.match(err.error.hint ?? '', /@duckdb\/node-api/);
  });

  it('enforces 4-role RBAC auditor deny and missing transaction usage on rewind', async () => {
    const denyRes = await runAirlockCli(['rewind', '--role', 'auditor', '--json', 'tx_missing_01']);
    assert.equal(denyRes.exitCode, 1);
    const denyJson = JSON.parse(denyRes.stderr) as { ok: boolean; error: { code: string } };
    assert.equal(denyJson.ok, false);
    assert.equal(denyJson.error.code, 'ERR_FORBIDDEN');

    const missingTxRes = await runAirlockCli(['rewind', '--json']);
    assert.equal(missingTxRes.exitCode, 2);

    const notFoundRes = await runAirlockCli(['rewind', '--role', 'team', '--json', 'tx_does_not_exist']);
    assert.equal(notFoundRes.exitCode, 1);
  });

  it('rejects 0.0.0.0 on ui and starts/stops cleanly on loopback 127.0.0.1', async () => {
    const badHost = await runAirlockCli(['ui', '--host', '0.0.0.0', '--json']);
    assert.equal(badHost.exitCode, 1);
    assert.match(badHost.stderr, /ERR_NON_LOOPBACK_FORBIDDEN/);

    const ac = new AbortController();
    let seenUrl = '';
    const uiRes = await runAirlockCli(['ui', '--host', '127.0.0.1', '--port', '0', '--json'], {
      abortSignal: ac.signal,
      onServerReady: async (handle) => {
        seenUrl = handle.url;
        assert.match(handle.url, /^http:\/\/127\.0\.0\.1:\d+/);
        ac.abort();
      },
    });
    assert.equal(uiRes.exitCode, 0, uiRes.stderr);
    assert.ok(seenUrl.startsWith('http://127.0.0.1:'));

    const demoAc = new AbortController();
    let demoUiUrl = '';
    const demoUiRes = await runAirlockCli(['demo', '--ui', '--host', '127.0.0.1', '--port', '0', '--json'], {
      abortSignal: demoAc.signal,
      onServerReady: async (handle) => {
        demoUiUrl = handle.url;
        const resp = await fetch(`${handle.url}/api/state`);
        assert.equal(resp.status, 200);
        const body = (await resp.json()) as { records: Array<{ id: string }> };
        const ids = body.records.map((r) => r.id);
        assert.ok(ids.includes('#ACT-101'));
        assert.ok(ids.includes('#DRIFT-102'));
        assert.ok(ids.includes('#SAGA-103'));
        demoAc.abort();
      },
    });
    assert.equal(demoUiRes.exitCode, 0, demoUiRes.stderr);
    assert.ok(demoUiUrl.startsWith('http://127.0.0.1:'));
  });

  it('executes dist/cli-bin.js with mode 0755 and emits 0 bytes on stderr across core commands', async () => {
    const mode = (await stat(BIN_PATH)).mode & 0o777;
    assert.equal(mode, 0o755);

    const tmp = await mkdtemp(path.join(os.tmpdir(), 'airlock-bin-test-'));
    try {
      const packOut = path.join(tmp, 'pack');
      const invocations: readonly (readonly string[])[] = [
        ['--help'],
        ['doctor', '--json'],
        ['demo', '--json'],
        ['export-siem', '--json'],
        ['report', '--out', packOut, '--json'],
        ['audit-verify', packOut, '--json'],
      ];
      for (const args of invocations) {
        const { stdout, stderr } = await execFileAsync(process.execPath, [BIN_PATH, ...args], {
          env: { ...process.env, CUDA_VISIBLE_DEVICES: '' },
          timeout: 15_000,
        });
        assert.equal(stderr, '', `Expected 0 B stderr for ${args.join(' ')}, got: ${stderr}`);
        assert.ok(stdout.length > 0, `Expected stdout for ${args.join(' ')}`);
        assert.equal(BANNED_STATUTE_RE.test(stdout), false);
      }
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });
});
