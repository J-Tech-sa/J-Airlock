// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { AirlockTransactionHost } from '@j-tech-sa/airlock/openapi';
import {
  assertZeroPiiSevenSurfaces,
  createJFlightRecorder,
  sweepSevenSurfaces,
} from '@j-tech-sa/airlock/recorder';
import { PiiSessionVault, createRegistry, createRuntime, defineTool, generateCsprngHex, pii, z } from '@j-tech-sa/taac';
import { SqliteWalUndoLedger } from '@j-tech-sa/taac/node';
import {
  AirlockConsoleHost,
  CONSOLE_I18N,
  STRICT_CONSOLE_CSP,
  createDrawerHonoApp,
  isLoopbackHost,
  projectHostStateToConsoleRecords,
  renderDrawerHtml,
  scanUiTextHygiene,
  startDrawerServer,
  type ConsolePendingActionInput,
} from '../index.js';

const PKG_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const BANNED_ART_RE = new RegExp('\\bArt(?:icle|\\.)\\s*3' + '3\\b|المادة\\s*(?:3' + '3|٣' + '٣)', 'i');
const CANARIES = ['1088000001', '2088000002', 'SA0000000000000000000002', '+966550000002', 'operator@example.sa'] as const;
const bi = (en: string, ar: string) => ({ en, ar });

function makeCustody(ocsfAction: string, payloadObj: Record<string, unknown>, maskedIds: readonly string[]) {
  return {
    preconditionSha256: 'a'.repeat(64),
    ocsfAction,
    signatureAlgo: 'Ed25519 + ML-DSA-65',
    signatureCheck: bi('{{Ed25519 + ML-DSA-65}} · Anchored', '{{Ed25519 + ML-DSA-65}} · موثّق'),
    maskedIds,
    rawPayload: JSON.stringify(payloadObj),
  };
}

function makeFixtureActions(vault: PiiSessionVault, tenantId: string): ConsolePendingActionInput[] {
  const ref = vault.tokenize(CANARIES[0], 'national_id', tenantId);
  const altRef = vault.tokenize(CANARIES[1], 'iqama', tenantId);
  return [
    {
      id: '#ACT-101', policyGroup: 'sar-cap', navViews: ['queue', 'policy'], status: 'pending',
      amountDisplay: '3,100 SAR', amountSar: 3100, timeUtc: '10:00:01Z', reviewKind: 'diff_approval',
      risk: 'medium', reversible: true, minRole: 'team', requiresStepUp: true,
      title: bi('Escalated Order Approval', 'اعتماد طلب مصعّد'),
      policyLabel: bi('> 2,500 SAR · team (30)', 'يتجاوز {{2,500 SAR}} · {{team (30)}}'),
      pdplTag: bi('PDPL Art. 29 · Masked', 'المادة 29 · مقنّع'),
      toolId: 'ops.order.apply',
      toolInput: { actionId: '#ACT-101', amountSar: 3100, subjectRef: ref },
      changes: [{ field: bi('Subject Ref', 'مرجع المستفيد'), value: ref, mono: true, changeType: 'modified' }],
      custody: makeCustody('airlock.ops.order.apply', { id: '#ACT-101', ref }, [ref]),
    },
    {
      id: '#DRIFT-102', policyGroup: 'rewind-drift', navViews: ['queue', 'policy'], status: 'blocked',
      amountDisplay: '1,200 SAR', amountSar: 1200, timeUtc: '10:01:02Z', reviewKind: 'drift_block',
      risk: 'high', reversible: true, minRole: 'user',
      title: bi('Concurrent State Drift Block', 'حظر تعارض الحالة المتزامن'),
      policyLabel: bi('409 State Drift', '{{409}} تعارض الحالة'),
      pdplTag: bi('PDPL Art. 29 · Masked', 'المادة 29 · مقنّع'),
      toolId: 'ops.drift.preview',
      toolInput: { actionId: '#DRIFT-102', previewedAmount: 1000, currentAmount: 1200, subjectRef: altRef },
      errorBanner: bi('{{409 ERR_DRYRUN_STATE_DRIFT}} — State changed before apply.', '{{409 ERR_DRYRUN_STATE_DRIFT}} — تغيّرت الحالة قبل التطبيق.'),
      changes: [{ field: bi('Current Amount', 'القيمة الحالية'), value: '1,200 SAR', mono: true, changeType: 'added' }],
      custody: makeCustody('airlock.ops.drift.block', { id: '#DRIFT-102', altRef }, [altRef]),
    },
    {
      id: '#BLOCK-104', policyGroup: 'zatca-pdpl', navViews: ['queue', 'policy'], status: 'blocked',
      amountDisplay: '4,000 SAR', amountSar: 4000, timeUtc: '10:02:03Z', reviewKind: 'policy_block',
      risk: 'high', reversible: false, minRole: 'admin',
      title: bi('Restricted Export Policy Block', 'حظر تصدير مقيّد'),
      policyLabel: bi('403 Policy · 0.0 B WAN', '{{403}} سياسة · {{0.0 B WAN}}'),
      pdplTag: bi('PDPL Art. 29 · 0.0 B WAN', 'المادة 29 · {{0.0 B WAN}}'),
      custody: makeCustody('airlock.egress.deny', { id: '#BLOCK-104', wanBytes: 0 }, ['ref:block_104']),
    },
    {
      id: '#AUTO-105', policyGroup: 'sar-cap', navViews: ['queue', 'receipts'], status: 'applied',
      amountDisplay: '450 SAR', amountSar: 450, timeUtc: '10:03:04Z', reviewKind: 'receipt',
      risk: 'low', reversible: true, minRole: 'user',
      title: bi('Autonomous Low-Risk Update', 'تحديث تلقائي منخفض المخاطر'),
      policyLabel: bi('Autonomous <= 2,500 SAR', 'تلقائي ضمن {{2,500 SAR}}'),
      pdplTag: bi('PDPL Art. 29 · Masked', 'المادة 29 · مقنّع'),
      receipt: {
        receiptId: 'rcpt_auto_105', inputHash: 'aaaa...1111', outputHash: 'bbbb...2222',
        sigCheck: bi('{{Ed25519 + ML-DSA-65}} · Anchored', '{{Ed25519 + ML-DSA-65}} · موثّق'),
        executedAt: '2026-12-18 10:03:04Z', undone: false,
      },
      custody: makeCustody('airlock.ops.auto.apply', { id: '#AUTO-105' }, ['ref:auto_105']),
    },
    {
      id: '#RO-106', policyGroup: 'tier-a', navViews: ['queue', 'policy', 'receipts'], status: 'completed',
      amountDisplay: '0 SAR', amountSar: 0, timeUtc: '10:04:05Z', reviewKind: 'readonly',
      risk: 'low', reversible: false, minRole: 'user',
      title: bi('Read-Only Inspection (Tier A)', 'فحص للقراءة فقط (Tier A)'),
      policyLabel: bi('Tier A Read-Only', 'قراءة فقط ({{Tier A}})'),
      pdplTag: bi('PDPL Art. 29 · Scrubbed', 'المادة 29 · منقّى'),
      custody: makeCustody('airlock.mcp.read', { id: '#RO-106', reversible: false }, ['ref:ro_106']),
    },
  ];
}

async function createTestTransactionHost(dbPath: string, tenantId: string, failOnce: Set<string>) {
  const secret = generateCsprngHex(32);
  const ledger = new SqliteWalUndoLedger({ dbPath });
  const vault = new PiiSessionVault({ sessionSecret: secret });
  const mockPorts = () => ({ computeStateHash: (inp: { actionId?: string }) => `state:${String(inp?.actionId ?? 'ok')}` });
  const orderTool = defineTool({
    id: 'ops.order.apply', version: '1.0.0', summary: 'Apply escalated order', mutates: true,
    policy: { minRole: 'team', requireDryRunBeforeExecute: true, reversibility: 'reversible', riskLevel: 'medium', requiresStepUp: true, plane: 'plane-2' },
    input: z.object({ actionId: z.string(), amountSar: z.number().positive(), subjectRef: pii(z.string(), { category: 'national_id' }) }),
    output: z.object({ actionId: z.string(), status: z.string() }),
    dryRun: async (inp, ctx) => ({
      canExecute: true, preconditionStateHash: await ctx.computeStateHash(inp), riskLevel: 'medium', reversible: true,
      diff: { before: { status: 'pending', amountSar: 2500 }, after: { status: 'applied', amountSar: inp.amountSar } },
    }),
    execute: async (inp) => ({ data: { actionId: inp.actionId, status: 'applied' }, undoPayload: { actionId: inp.actionId } }),
    undo: async () => ({ undone: true }),
    goldenTests: [{ name: 'order-rt', mockPorts, input: { actionId: '#ACT-101', amountSar: 3100, subjectRef: CANARIES[0] }, expectOutput: (o) => o.status === 'applied', verifyUndo: true }],
  });
  const driftTool = defineTool({
    id: 'ops.drift.preview', version: '1.0.0', summary: 'Preview drift state', mutates: true,
    policy: { minRole: 'user', requireDryRunBeforeExecute: true, reversibility: 'reversible', riskLevel: 'high', plane: 'plane-2' },
    input: z.object({ actionId: z.string(), previewedAmount: z.number(), currentAmount: z.number(), subjectRef: pii(z.string(), { category: 'iqama' }) }),
    output: z.object({ actionId: z.string(), status: z.string() }),
    dryRun: async (inp, ctx) => ({
      canExecute: inp.previewedAmount === inp.currentAmount, preconditionStateHash: await ctx.computeStateHash(inp), riskLevel: 'high', reversible: true,
      diff: { before: { amount: inp.previewedAmount }, after: { amount: inp.currentAmount } },
    }),
    execute: async (inp) => ({ data: { actionId: inp.actionId, status: 'applied' }, undoPayload: { actionId: inp.actionId } }),
    undo: async () => ({ undone: true }),
    goldenTests: [{ name: 'drift-rt', mockPorts, input: { actionId: '#DRIFT-102', previewedAmount: 1000, currentAmount: 1000, subjectRef: CANARIES[1] }, expectOutput: (o) => o.status === 'applied', verifyUndo: true }],
  });
  const makeStep = (id: string, trap: boolean) => defineTool({
    id, version: '1.0.0', summary: `Saga step ${id}`, mutates: true,
    policy: { minRole: 'team', reversibility: 'reversible', riskLevel: 'high', plane: 'plane-2' },
    input: z.object({ key: z.string(), subjectRef: pii(z.string(), { category: 'national_id' }) }),
    output: z.object({ ok: z.boolean() }),
    execute: async (inp) => ({ data: { ok: true }, undoPayload: { key: inp.key } }),
    undo: async (payload: { key: string }) => {
      if (trap && failOnce.delete(payload.key)) throw new Error('Transient compensation error');
      return { undone: true };
    },
    goldenTests: [{ name: `${id}-rt`, mockPorts, input: { key: 'boot', subjectRef: CANARIES[0] }, expectOutput: (o) => o.ok, verifyUndo: true }],
  });
  const registry = await createRegistry({ tools: [orderTool, driftTool, makeStep('ops.saga.a', false), makeStep('ops.saga.b', true), makeStep('ops.saga.c', false)], requireExplicitReversibility: true });
  const runtime = createRuntime({ registry, undoLedger: ledger, piiVault: vault, systemSecret: secret, recipient: 'human', scrubUnannotatedOutputs: true });
  const txHost = new AirlockTransactionHost({ runtime, undoLedger: ledger, piiVault: vault, sessionId: tenantId });
  return { txHost, ledger, vault, runtime, secret };
}

describe('J-Airlock UI Console Host, Live Projection, GPU Gate & 7-Surface PII Sweep', () => {
  const tempDirs: string[] = [];
  after(async () => {
    for (const d of tempDirs) await rm(d, { recursive: true, force: true });
  });

  it('defaults to calm empty state with zero fabricated records', async () => {
    assert.deepEqual(projectHostStateToConsoleRecords({ recoveryRecords: [] }), []);
    const host = await AirlockConsoleHost.create({ profileId: 'strict-airgap' });
    try {
      const state = await host.getState();
      assert.equal(state.records.length, 0);
      assert.equal(state.profileId, 'strict-airgap');
      assert.equal(state.toolCatalogCount, 7);
      assert.equal(state.gpuGate.enabled, false);
      assert.equal(state.gpuGate.status, 'off');
      assert.equal(state.wanEgressBytes, 0);

      const app = createDrawerHonoApp(host);
      const res = await app.request('/');
      assert.equal(res.status, 200);
      assert.equal(res.headers.get('content-security-policy'), STRICT_CONSOLE_CSP);
      const html = await res.text();
      assert.ok(html.includes('strict-airgap'));
      assert.ok(html.includes('data-testid="empty-inspector"'));
      assert.equal(html.includes('<style'), false);
      assert.equal(/\sstyle=/.test(html), false);
      assert.equal(BANNED_ART_RE.test(html), false);
      assert.deepEqual(scanUiTextHygiene(html.replace(/<[^>]+>/g, ' '), 'en'), []);

      const arHtml = renderDrawerHtml({ locale: 'ar', theme: 'light', role: 'auditor', profileId: 'gcc-enterprise', records: [] });
      assert.ok(arHtml.includes('data-testid="auditor-ro-banner"'));
      assert.ok(arHtml.includes('gcc-enterprise'));
    } finally {
      await host.close();
    }
  });

  it('projects live AirlockTransactionHost + JFlightRecorder state, handles actions, GPU gate, assets, and passes 7-surface PII sweep', async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), 'jairlock-ui-'));
    tempDirs.push(tmpDir);
    const dbPath = path.join(tmpDir, 'ledger.db');
    const flightPath = path.join(tmpDir, 'flight.jsonl');
    const jsonSummaryPath = path.join(tmpDir, 'summary.json');
    const tenantId = 'tenant-ui-live';
    const failOnce = new Set<string>(['saga-103']);
    const { txHost, ledger, vault, secret } = await createTestTransactionHost(dbPath, tenantId, failOnce);
    const recorder = await createJFlightRecorder({ filePath: flightPath, piiVault: vault, keyId: 'k-ui-1' });
    const host = await AirlockConsoleHost.create({ transactionHost: txHost, recorder, tenantId, systemSecret: secret });
    const stdoutChunks: string[] = [];
    const stderrChunks: string[] = [];
    const caughtErrors: unknown[] = [];

    try {
      for (const item of makeFixtureActions(vault, tenantId)) await host.registerPendingAction(item);
      await recorder.recordEvent({
        questionId: 'q_ui_1', modelTopOption: 'allow', humanSelectedOption: 'allow',
        language: 'en', domain: 'ops', contextSnippet: `Approved action ref for ${CANARIES[0]}`,
      });
      await recorder.flush();

      // Trigger real UNDO_FAILED recovery record (#SAGA-103)
      const subjectRef = vault.tokenize(CANARIES[0], 'national_id', tenantId);
      const sagaCtx = {
        tenantId, callerId: 'op', callerRole: 'team' as const, recipient: 'human' as const,
        idempotencyKey: 'saga-103-init', ports: {},
        computeStateHash: async () => 'state:saga', nowIso: () => new Date().toISOString(), nowMs: () => Date.now(),
      };
      await assert.rejects(() =>
        txHost.executeSaga(
          sagaCtx,
          async (tx) => {
            await tx.execute('ops.saga.a', { key: 'saga-103', subjectRef });
            await tx.execute('ops.saga.b', { key: 'saga-103', subjectRef });
            throw new Error('Force LIFO compensation failure');
          },
          { autoDryRun: true, recipient: 'human' },
        ),
      );
      const failedRecovery = txHost.recoveryStore.listByTenant(tenantId, 'UNDO_FAILED')[0];
      assert.ok(failedRecovery, 'Expected persisted UNDO_FAILED recovery record');
      const sagaUiId = `#${failedRecovery.transactionId}`;
      const app = createDrawerHonoApp(host);

      // Static assets served from dist/ or src/ fallback + Strict CSP
      for (const assetPath of ['/styles/taac-ui.css', '/styles/jt-tokens.css', '/client/console-client.js', '/assets/fonts/inter-latin.woff2', '/assets/brand/logo-cyan.png']) {
        const res = await app.request(assetPath);
        assert.equal(res.status, 200, `Expected 200 for ${assetPath}`);
      }
      const catTeam = (await (await app.request('/taac/catalog', { headers: { 'x-caller-role': 'team' } })).json()) as { total: number };
      const catAud = (await (await app.request('/taac/catalog', { headers: { 'x-caller-role': 'auditor' } })).json()) as { total: number };
      assert.equal(catTeam.total, 7);
      assert.equal(catAud.total, 2);

      // Auditor 403 on all 5 action ops + /api/gpu-gate
      for (const op of ['approve', 'reject', 'revert', 'resume', 'rerun']) {
        const r = await app.request(`/api/actions/%23ACT-101/${op}`, {
          method: 'POST', headers: { 'content-type': 'application/json', 'x-caller-role': 'auditor' }, body: JSON.stringify({ confirmed: true }),
        });
        assert.equal(r.status, 403);
        const body = (await r.json()) as { error: { code: string } };
        assert.equal(body.error.code, 'ERR_FORBIDDEN');
        caughtErrors.push(body);
      }
      const gpuAud = await app.request('/api/gpu-gate', {
        method: 'POST', headers: { 'content-type': 'application/json', 'x-caller-role': 'auditor' }, body: JSON.stringify({ enabled: true }),
      });
      assert.equal(gpuAud.status, 403);
      assert.equal(((await gpuAud.json()) as { error: { code: string } }).error.code, 'ERR_FORBIDDEN');

      // Fail-closed 503 on /api/gpu-gate enable without weights
      const gpu503 = await app.request('/api/gpu-gate', {
        method: 'POST', headers: { 'content-type': 'application/json', 'x-caller-role': 'team' }, body: JSON.stringify({ enabled: true }),
      });
      assert.equal(gpu503.status, 503);
      assert.equal(((await gpu503.json()) as { error: { code: string } }).error.code, 'ERR_DECISION_WEIGHTS_UNAVAILABLE');

      // Step-up 403 without confirm checkbox
      const noCheck = await app.request('/api/actions/%23ACT-101/approve', {
        method: 'POST', headers: { 'content-type': 'application/json', 'x-caller-role': 'team' }, body: JSON.stringify({ confirmed: false }),
      });
      assert.equal(noCheck.status, 403);
      assert.equal(((await noCheck.json()) as { error: { code: string } }).error.code, 'ERR_STEPUP_REQUIRED');

      // User 403 on > 2,500 SAR
      const userDeny = await app.request('/api/actions/%23ACT-101/approve', {
        method: 'POST', headers: { 'content-type': 'application/json', 'x-caller-role': 'user' }, body: JSON.stringify({ confirmed: true }),
      });
      assert.equal(userDeny.status, 403);

      // Approve -> receipt + revert -> UNDONE
      const appRes = await app.request('/api/actions/%23ACT-101/approve', {
        method: 'POST', headers: { 'content-type': 'application/json', 'x-caller-role': 'team' }, body: JSON.stringify({ confirmed: true }),
      });
      assert.equal(appRes.status, 200);
      const appJson = (await appRes.json()) as { action: { status: string; receipt: { undoToken: string } } };
      assert.equal(appJson.action.status, 'applied');
      stdoutChunks.push(JSON.stringify(appJson.action.receipt));

      const revRes = await app.request('/api/actions/%23ACT-101/revert', {
        method: 'POST', headers: { 'content-type': 'application/json', 'x-caller-role': 'team' }, body: '{}',
      });
      assert.equal(revRes.status, 200);
      assert.equal(((await revRes.json()) as { action: { status: string } }).action.status, 'pending');
      assert.equal((await ledger.getUndoRecord(appJson.action.receipt.undoToken))?.status, 'UNDONE');

      // Reject with PII canary -> scrubbed
      const rejRes = await app.request('/api/actions/%23ACT-101/reject', {
        method: 'POST', headers: { 'content-type': 'application/json', 'x-caller-role': 'team' },
        body: JSON.stringify({ reason: `Declined ${CANARIES[0]} ${CANARIES[3]}` }),
      });
      assert.equal(rejRes.status, 200);
      const rejJson = (await rejRes.json()) as { feedback: { piiScrubbed: boolean; agentPrompt: string } };
      assert.equal(rejJson.feedback.piiScrubbed, true);
      assert.equal(rejJson.feedback.agentPrompt.includes(CANARIES[0]), false);

      // Rerun preview on drift block (#DRIFT-102)
      const rerunRes = await app.request('/api/actions/%23DRIFT-102/rerun', {
        method: 'POST', headers: { 'content-type': 'application/json', 'x-caller-role': 'team' }, body: '{}',
      });
      assert.equal(rerunRes.status, 200);

      // Resume live UNDO_FAILED recovery record via AirlockTransactionHost.rewindTransaction
      const resumeRes = await app.request(`/api/actions/${encodeURIComponent(sagaUiId)}/resume`, {
        method: 'POST', headers: { 'content-type': 'application/json', 'x-caller-role': 'team' }, body: '{}',
      });
      assert.equal(resumeRes.status, 200);
      const resJson = (await resumeRes.json()) as { action: { status: string; lifoSteps: Array<{ state: string }> } };
      assert.equal(resJson.action.status, 'rewound');
      assert.ok(resJson.action.lifoSteps.every((s) => s.state === 'undone'));

      const stateText = await (await app.request('/api/state')).text();
      await writeFile(jsonSummaryPath, stateText, 'utf8');
      stderrChunks.push(JSON.stringify({ gate: 'a4-ui', wanEgressBytes: 0 }));

      // Verify DB + WAL exist and pass 7-surface zero-PII sweep
      const dbBuf = await readFile(dbPath);
      const walBuf = await readFile(`${dbPath}-wal`);
      assert.ok(dbBuf.byteLength > 0 && walBuf.byteLength > 0);
      const sweep = await sweepSevenSurfaces({
        dbPaths: [dbPath], dbWalPaths: [`${dbPath}-wal`], jsonlPaths: [flightPath],
        jsonPaths: [jsonSummaryPath], stdoutChunks, stderrChunks, errors: caughtErrors,
        knownCanaries: CANARIES, includeCorporateTin: true,
      });
      assertZeroPiiSevenSurfaces(sweep, { requireNonEmptySurfaces: true });
      assert.equal(Object.keys(CONSOLE_I18N.en).length, Object.keys(CONSOLE_I18N.ar).length);
    } finally {
      await host.close();
      recorder.destroy();
      await ledger.close();
      vault.clear();
    }
  });

  it('rejects non-loopback hosts, serves on 127.0.0.1, and blocks external WAN', async () => {
    assert.equal(isLoopbackHost('127.0.0.1'), true);
    assert.equal(isLoopbackHost('::1'), true);
    assert.equal(isLoopbackHost('0.0.0.0'), false);
    assert.equal(isLoopbackHost('example.com'), false);

    await assert.rejects(() => startDrawerServer({ host: '0.0.0.0', port: 0 }), /ERR_NON_LOOPBACK_FORBIDDEN/);
    await assert.rejects(() => startDrawerServer({ host: 'example.com', port: 0 }), /ERR_NON_LOOPBACK_FORBIDDEN/);

    const srv = await startDrawerServer({ port: 0 });
    try {
      const res = await fetch(`${srv.url}/styles/taac-ui.css`);
      assert.equal(res.status, 200);
      await assert.rejects(() => fetch('https://example.com/'), /ERR_WAN_EGRESS_NONZERO/);
    } finally {
      await srv.close();
    }
  });
});
