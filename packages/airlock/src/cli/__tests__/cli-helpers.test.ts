// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { describe, it } from 'node:test';
import { AIRLOCK_ERROR_CODES } from '../../schema/index.js';
import {
  createExportSiemPackTool,
  createMcpClientSnippetBundle,
  createProofPackToolRegistry,
  generateSovereignProofPack,
  parseAirlockRewindArgv,
  runAirlockDemo,
  runAirlockDoctor,
  runAirlockRewindCommand,
  verifySovereignProofPack,
} from '../index.js';

describe('Programmatic CLI Helpers (@j-tech-sa/airlock/cli)', () => {
  it('runs offline demo in < 5 s with 0.0 B WAN, 0.0 MiB VRAM, PII masking, policy denials, and verified PQ Proof Pack', async () => {
    const res = await runAirlockDemo({ profileId: 'saudi-sme' });
    assert.equal(res.ok, true);
    assert.equal(res.profileId, 'saudi-sme');
    assert.equal(res.wanEgressBytes, 0);
    assert.equal(res.vramMib, 0);
    assert.ok(res.elapsedMs < 5_000, `Expected < 5000 ms demo elapsed, got ${res.elapsedMs} ms`);
    assert.equal(res.piiMasking.rawPiiLeaked, 0);
    assert.equal(res.piiMasking.roundTripVerified, true);
    assert.equal(res.piiMasking.ramWiped, true);
    assert.ok(res.piiMasking.tokensMinted >= 2);
    assert.equal(res.policyDenials.nonPrcBlocked, true);
    assert.equal(res.policyDenials.nonPrcErrorCode, AIRLOCK_ERROR_CODES.PRC_EXTERNAL_DENIED);
    assert.equal(res.policyDenials.zatcaVatBlocked, true);
    assert.equal(res.policyDenials.zatcaErrorCode, AIRLOCK_ERROR_CODES.ZATCA_VAT_PRESERVE_EXTERNAL_DENIED);
    assert.equal(res.proofPack.publicKeyBytes, 1952);
    assert.equal(res.proofPack.signatureBytes, 3309);
    assert.equal(res.proofPack.verified, true);
    assert.equal(res.proofPack.exitCode, 0);
    assert.ok(res.proofPack.entriesVerified >= 3);
  });

  it('runs offline doctor checks with ML-DSA-65 self-test, loopback enforcement, and 0 B stderr', async () => {
    const report = await runAirlockDoctor();
    assert.equal(report.ok, true);
    assert.equal(report.wanEgressBytes, 0);
    assert.equal(report.vramMib, 0);

    const byId = new Map(report.checks.map((c) => [c.id, c]));
    assert.equal(byId.get('node_version')?.status, 'pass');
    assert.equal(byId.get('door1_default_off')?.status, 'pass');
    assert.equal(byId.get('node_sqlite_lazy')?.status, 'pass');
    assert.equal(byId.get('ml_dsa_65_selftest')?.status, 'pass');
    assert.equal(byId.get('loopback_bind')?.status, 'pass');
    assert.ok(byId.get('optional_duckdb') !== undefined);
    assert.ok(byId.get('optional_decision_llama') !== undefined);

    const nonLoopback = await runAirlockDoctor({ host: '0.0.0.0' });
    assert.equal(nonLoopback.ok, false);
    assert.equal(
      nonLoopback.checks.find((c) => c.id === 'loopback_bind')?.status,
      'fail',
    );

    // Subprocess check: importing ./cli and running runAirlockDoctor emits 0 B on stderr (no SQLite ExperimentalWarning)
    const cliUrl = new URL('../index.js', import.meta.url).href;
    const script = [
      `const m = await import(${JSON.stringify(cliUrl)});`,
      `const rep = await m.runAirlockDoctor();`,
      `if (!rep.ok) process.exit(2);`,
      `process.stdout.write('OK');`,
    ].join(' ');
    const proc = spawnSync(process.execPath, ['--input-type=module', '-e', script], {
      encoding: 'utf8',
      env: { ...process.env, CUDA_VISIBLE_DEVICES: '' },
    });
    assert.equal(proc.status, 0, `Subprocess failed: ${proc.stderr}`);
    assert.equal(proc.stderr, '');
    assert.equal(proc.stdout, 'OK');
  });

  it('generates Blueprint-aligned MCP client snippets and re-exports all 6 sibling CLI helpers', () => {
    const bundle = createMcpClientSnippetBundle();
    assert.equal(bundle.claudeDesktop.configPath, 'claude_desktop_config.json');
    assert.equal(bundle.claudeCode.configPath, '.mcp.json');
    assert.equal(bundle.cursor.configPath, '.cursor/mcp.json');

    const cd = JSON.parse(bundle.claudeDesktop.json) as { mcpServers: Record<string, { command: string; args: string[] }> };
    assert.equal(cd.mcpServers['filesystem-airlocked']?.command, 'npx');
    assert.ok(cd.mcpServers['filesystem-airlocked']?.args.includes('@j-tech-sa/airlock-cli'));
    assert.ok(cd.mcpServers['filesystem-airlocked']?.args.includes('--'));

    const cc = JSON.parse(bundle.claudeCode.json) as { mcpServers: Record<string, { type: string; command: string; args: string[] }> };
    assert.equal(cc.mcpServers['repo-airlocked']?.type, 'stdio');
    assert.equal(cc.mcpServers['repo-airlocked']?.command, 'pnpm');
    assert.ok(cc.mcpServers['repo-airlocked']?.args.includes('dlx'));

    const cur = JSON.parse(bundle.cursor.json) as { mcpServers: Record<string, { command: string; args: string[] }> };
    assert.equal(cur.mcpServers['ops-airlocked']?.command, 'j-airlock');
    assert.ok(cur.mcpServers['ops-airlocked']?.args.includes('strict-airgap'));

    assert.equal(typeof parseAirlockRewindArgv, 'function');
    assert.equal(typeof runAirlockRewindCommand, 'function');
    assert.equal(typeof generateSovereignProofPack, 'function');
    assert.equal(typeof verifySovereignProofPack, 'function');
    assert.equal(typeof createProofPackToolRegistry, 'function');
    assert.equal(typeof createExportSiemPackTool, 'function');
  });
});
