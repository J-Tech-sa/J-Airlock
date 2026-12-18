// SPDX-License-Identifier: Apache-2.0
import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {
  createRegistry,
  createRuntime,
  defineTool,
  InMemoryUndoLedger,
  PiiSessionVault,
  TaacError,
  z,
  type ToolContext,
} from '@j-tech-sa/taac';
import { runAirlockDemo, runAirlockDoctor } from '@j-tech-sa/airlock/cli';
import type { CliDeps, CliRunResult, CliServerHandle, ParsedCliCommand } from '../args.js';
import { isLoopbackBindHost, waitForServerShutdown } from './rewind-ui.js';

type DemoCmd = Extract<ParsedCliCommand, { readonly kind: 'demo' }>;
type DoctorCmd = Extract<ParsedCliCommand, { readonly kind: 'doctor' }>;

interface DemoLedgerPorts {
  readonly state: { version: number; readonly records: Map<string, string> };
  readonly undoOrder: string[];
  computeStateHash(input: { readonly key: string }): Promise<string>;
}

interface DemoDriftAndLifoResult {
  readonly driftBlocked: boolean;
  readonly driftStatusCode: number;
  readonly driftErrorCode: string;
  readonly lifoUndoOrder: readonly string[];
  readonly lifoVerified: boolean;
}

function createDemoStateTool() {
  return defineTool({
    id: 'demo.state_record',
    version: '1.0.0',
    summary: 'Record a reversible synthetic state entry for offline drift and LIFO rewind verification',
    mutates: true,
    policy: {
      minRole: 'team',
      plane: 'plane-2',
      reversibility: 'reversible',
      requireDryRunBeforeExecute: true,
      riskLevel: 'medium',
    },
    input: z.object({
      key: z.string().min(1),
      value: z.string().min(1),
    }),
    output: z.object({
      key: z.string(),
      value: z.string(),
      version: z.number(),
    }),
    async dryRun(input, ctx: ToolContext<DemoLedgerPorts>) {
      const previous = ctx.ports.state.records.get(input.key) ?? null;
      return {
        canExecute: true,
        preconditionStateHash: await ctx.ports.computeStateHash(input),
        summary: `Set ${input.key} = ${input.value}`,
        reversible: true,
        reversibility: 'reversible',
        diff: { before: previous, after: input.value },
      };
    },
    async execute(input, ctx: ToolContext<DemoLedgerPorts>) {
      const previous = ctx.ports.state.records.get(input.key) ?? null;
      const previousVersion = ctx.ports.state.version;
      ctx.ports.state.records.set(input.key, input.value);
      ctx.ports.state.version += 1;
      return {
        data: { key: input.key, value: input.value, version: ctx.ports.state.version },
        undoPayload: { key: input.key, previous, previousVersion },
      };
    },
    async undo(rawUndoPayload, ctx: ToolContext<DemoLedgerPorts>) {
      const payload = rawUndoPayload as {
        readonly key: string;
        readonly previous: string | null;
        readonly previousVersion: number;
      };
      ctx.ports.undoOrder.push(payload.key);
      if (payload.previous === null) {
        ctx.ports.state.records.delete(payload.key);
      } else {
        ctx.ports.state.records.set(payload.key, payload.previous);
      }
      ctx.ports.state.version = payload.previousVersion;
      return { undone: true, key: payload.key };
    },
    goldenTests: [
      {
        name: 'demo_state_record_roundtrip',
        mockPorts: (): DemoLedgerPorts => {
          const state = { version: 1, records: new Map<string, string>() };
          return {
            state,
            undoOrder: [],
            async computeStateHash(input) {
              return `hash:${input.key}:v${state.version}`;
            },
          };
        },
        input: { key: 'sample-key', value: 'sample-value' },
        expectOutput: (out) => out.key === 'sample-key' && out.value === 'sample-value',
        verifyUndo: true,
      },
    ],
  });
}

async function runOfflineDriftAndLifoDemo(): Promise<DemoDriftAndLifoResult> {
  const tool = createDemoStateTool();
  const state = { version: 1, records: new Map<string, string>([['#ACT-101', 'v0']]) };
  const undoOrder: string[] = [];
  const ports: DemoLedgerPorts = {
    state,
    undoOrder,
    async computeStateHash(input) {
      return `hash:${input.key}:v${state.version}`;
    },
  };
  const undoLedger = new InMemoryUndoLedger();
  const piiVault = new PiiSessionVault();
  const registry = await createRegistry([tool]);
  const runtime = createRuntime({
    registry,
    undoLedger,
    piiVault,
    ports,
    computeStateHash: (rawInput) => ports.computeStateHash(rawInput as { readonly key: string }),
    requireComputeStateHash: true,
  });
  const ctx = {
    callerId: 'demo-operator',
    callerRole: 'team' as const,
    tenantId: 'demo-tenant',
    idempotencyKey: 'demo-drift-102',
    ports,
    computeStateHash: (rawInput: unknown) => ports.computeStateHash(rawInput as { readonly key: string }),
    nowIso: () => new Date().toISOString(),
    nowMs: () => Date.now(),
  };

  let driftBlocked = false;
  let driftStatusCode = 0;
  let driftErrorCode = '';
  const dryRunReceipt = await runtime.dryRun('demo.state_record', ctx, { key: '#DRIFT-102', value: 'next' });
  state.version += 1;
  try {
    await runtime.execute(
      'demo.state_record',
      {
        ...ctx,
        ...(dryRunReceipt.dryRunApprovalToken !== undefined
          ? { dryRunApprovalToken: dryRunReceipt.dryRunApprovalToken }
          : {}),
      },
      { key: '#DRIFT-102', value: 'next' },
    );
  } catch (err) {
    if (err instanceof TaacError) {
      driftBlocked = err.statusCode === 409 && err.code === 'ERR_DRYRUN_STATE_DRIFT';
      driftStatusCode = err.statusCode;
      driftErrorCode = err.code;
    }
  }

  const txCtx = { ...ctx, idempotencyKey: 'demo-saga-103' };
  const txReceipt = await runtime.withTransaction(txCtx, async (tx) => {
    const step1 = await tx.dryRun('demo.state_record', { key: '#ACT-101', value: 'step-1' });
    await tx.execute('demo.state_record', { key: '#ACT-101', value: 'step-1' }, { dryRunApprovalToken: step1.dryRunApprovalToken });
    const step2 = await tx.dryRun('demo.state_record', { key: '#SAGA-103', value: 'step-2' });
    await tx.execute('demo.state_record', { key: '#SAGA-103', value: 'step-2' }, { dryRunApprovalToken: step2.dryRunApprovalToken });
    return { committed: true };
  });
  if (!txReceipt.groupUndoToken) {
    throw new Error('Demo transaction did not return a groupUndoToken');
  }
  await runtime.undo(txReceipt.groupUndoToken, { context: txCtx });
  const lifoVerified = undoOrder.length === 2 && undoOrder[0] === '#SAGA-103' && undoOrder[1] === '#ACT-101';
  piiVault.clear();

  return {
    driftBlocked,
    driftStatusCode,
    driftErrorCode,
    lifoUndoOrder: undoOrder,
    lifoVerified,
  };
}

function formatErr(code: string, message: string, json: boolean, exitCode: 1 | 2): CliRunResult {
  return {
    exitCode,
    stdout: '',
    stderr: json ? JSON.stringify({ ok: false, error: { code, message } }) : `${code}: ${message}`,
  };
}

async function runDemoUiServer(cmd: DemoCmd, deps: CliDeps): Promise<CliServerHandle | { readonly error: CliRunResult }> {
  if (!isLoopbackBindHost(cmd.host)) {
    return {
      error: formatErr(
        'ERR_NON_LOOPBACK_FORBIDDEN',
        `Demo UI bind host "${cmd.host}" is forbidden. Only loopback (127.0.0.1, ::1, localhost) is allowed.`,
        cmd.json,
        1,
      ),
    };
  }
  const uiMod = await import('@j-tech-sa/airlock-ui');
  if (!uiMod.isLoopbackHost(cmd.host)) {
    return {
      error: formatErr('ERR_NON_LOOPBACK_FORBIDDEN', `Host "${cmd.host}" failed loopback check.`, cmd.json, 1),
    };
  }
  const tempDir = await mkdtemp(path.join(os.tmpdir(), 'j-airlock-demo-ui-'));
  const dbPath = path.join(tempDir, 'demo-undo.sqlite');
  const flightPath = path.join(tempDir, 'demo.jflight.jsonl');
  const nowUtc = new Date().toISOString();
  const handle = await uiMod.startDrawerServer({
    host: cmd.host,
    port: cmd.port,
    profileId: cmd.profileId,
    dbPath,
    flightPath,
    seedDemoHost: async (host) => {
      await host.registerPendingAction({
        id: '#ACT-101',
        policyGroup: 'rewind-drift',
        navViews: ['queue'],
        status: 'pending',
        amountDisplay: 'SAR 0.00',
        amountSar: 0,
        timeUtc: nowUtc,
        reviewKind: 'diff_approval',
        risk: 'medium',
        reversible: true,
        minRole: 'team',
        title: { en: 'Synthetic reversible state update', ar: 'تحديث حالة اصطناعي قابل للتراجع' },
        policyLabel: { en: 'Reversible Tool Gate', ar: 'بوابة الأداة القابلة للتراجع' },
        pdplTag: { en: 'PDPL Art. 29 Masked', ar: 'مقنع وفق المادة 29' },
        toolId: 'demo.state_record',
        custody: {
          preconditionSha256: '0'.repeat(64),
          ocsfAction: 'demo_state_update',
          signatureAlgo: 'ed25519+ml-dsa-65',
          signatureCheck: { en: 'Local demo signature pending', ar: 'توقيع العرض المحلي قيد الانتظار' },
          maskedIds: ['pii_ref:0000000000000001'],
          rawPayload: '{"key":"#ACT-101","value":"step-1"}',
        },
      });
      await host.registerPendingAction({
        id: '#DRIFT-102',
        policyGroup: 'rewind-drift',
        navViews: ['queue', 'rewind'],
        status: 'blocked',
        amountDisplay: 'SAR 0.00',
        amountSar: 0,
        timeUtc: nowUtc,
        reviewKind: 'drift_block',
        risk: 'high',
        reversible: true,
        minRole: 'team',
        title: { en: 'Simulated 409 precondition state drift guard', ar: 'محاكاة حارس انحراف الحالة 409' },
        policyLabel: { en: 'TOCTOU Drift Guard (409)', ar: 'حارس انحراف الحالة (409)' },
        pdplTag: { en: 'PDPL Art. 29 Masked', ar: 'مقنع وفق المادة 29' },
        errorBanner: {
          en: 'HTTP 409 ERR_DRYRUN_STATE_DRIFT blocked execution after state version changed.',
          ar: 'أوقف HTTP 409 ERR_DRYRUN_STATE_DRIFT التنفيذ بعد تغيّر إصدار الحالة.',
        },
        custody: {
          preconditionSha256: '1'.repeat(64),
          ocsfAction: 'dryrun_state_drift_blocked',
          signatureAlgo: 'ed25519+ml-dsa-65',
          signatureCheck: { en: 'Blocked before execution', ar: 'تم الإيقاف قبل التنفيذ' },
          maskedIds: ['pii_ref:0000000000000002'],
          rawPayload: '{"key":"#DRIFT-102","status":409}',
        },
      });
      await host.registerPendingAction({
        id: '#SAGA-103',
        policyGroup: 'rewind-drift',
        navViews: ['rewind', 'receipts'],
        status: 'failed_undo',
        amountDisplay: 'SAR 0.00',
        amountSar: 0,
        timeUtc: nowUtc,
        reviewKind: 'partial_rewind',
        risk: 'high',
        reversible: true,
        minRole: 'team',
        title: { en: '2-step LIFO saga rewind demonstration', ar: 'عرض تراجع LIFO من خطوتين' },
        policyLabel: { en: 'LIFO Saga Rewind', ar: 'تراجع LIFO للمعاملات' },
        pdplTag: { en: 'PDPL Art. 29 Masked', ar: 'مقنع وفق المادة 29' },
        lifoSteps: [
          {
            id: 'step-2',
            state: 'undone',
            title: { en: 'Revert #SAGA-103', ar: 'التراجع عن #SAGA-103' },
            detail: { en: 'Compensated first in LIFO order', ar: 'تم التعويض أولاً بترتيب LIFO' },
          },
          {
            id: 'step-1',
            state: 'pending',
            title: { en: 'Revert #ACT-101', ar: 'التراجع عن #ACT-101' },
            detail: { en: 'Awaiting resume rollback', ar: 'بانتظار استكمال التراجع' },
          },
        ],
        custody: {
          preconditionSha256: '2'.repeat(64),
          ocsfAction: 'lifo_rewind_demo',
          signatureAlgo: 'ed25519+ml-dsa-65',
          signatureCheck: { en: 'Chain anchored locally', ar: 'السلسلة موثقة محلياً' },
          maskedIds: ['pii_ref:0000000000000003'],
          rawPayload: '{"steps":["#SAGA-103","#ACT-101"]}',
        },
      });
    },
  });
  return {
    url: handle.url,
    host: handle.host,
    port: handle.port,
    async close() {
      try {
        await handle.close();
      } finally {
        await rm(tempDir, { recursive: true, force: true });
      }
    },
  };
}

export async function runDemoCommand(cmd: DemoCmd, deps: CliDeps): Promise<CliRunResult> {
  try {
    const coreDemo = await runAirlockDemo({
      profileId: cmd.profileId,
      ...(cmd.outputDir !== undefined ? { outputDir: cmd.outputDir } : {}),
      cleanupTempDir: cmd.outputDir === undefined,
    });
    const driftAndLifo = await runOfflineDriftAndLifoDemo();
    const ok = coreDemo.ok && driftAndLifo.driftBlocked && driftAndLifo.lifoVerified;

    let uiUrl: string | undefined;
    if (cmd.ui) {
      const uiResult = await runDemoUiServer(cmd, deps);
      if ('error' in uiResult) {
        return uiResult.error;
      }
      uiUrl = uiResult.url;
      await waitForServerShutdown(uiResult, deps.abortSignal, deps.onServerReady);
    }

    const payload = {
      ok,
      profileId: coreDemo.profileId,
      elapsedMs: coreDemo.elapsedMs,
      wanEgressBytes: 0 as const,
      vramMib: 0 as const,
      piiMasking: coreDemo.piiMasking,
      policyDenials: coreDemo.policyDenials,
      driftAndLifo,
      proofPack: coreDemo.proofPack,
      pdplCitation: 'PDPL Art. 29',
      ...(uiUrl !== undefined ? { uiUrl } : {}),
    };
    const stdout = cmd.json
      ? JSON.stringify(payload)
      : [
          `[j-airlock demo] ok=${String(ok)} profile=${coreDemo.profileId} elapsed=${coreDemo.elapsedMs.toFixed(1)}ms wan=0B vram=0MiB`,
          `  piiTokens=${coreDemo.piiMasking.tokensMinted} rawLeaked=0 drift=${driftAndLifo.driftStatusCode}/${driftAndLifo.driftErrorCode} lifo=${driftAndLifo.lifoUndoOrder.join('->')}`,
          `  proofPack=${coreDemo.proofPack.reportId} verified=${String(coreDemo.proofPack.verified)} entries=${coreDemo.proofPack.entriesVerified}`,
          ...(uiUrl !== undefined ? [`  ui=${uiUrl}`] : []),
        ].join('\n');
    return { exitCode: ok ? 0 : 1, stdout, stderr: '' };
  } catch (err) {
    return formatErr('ERR_DEMO_FAILED', err instanceof Error ? err.message : String(err), cmd.json, 1);
  }
}

export async function runDoctorCommand(cmd: DoctorCmd): Promise<CliRunResult> {
  try {
    const report = await runAirlockDoctor({ host: cmd.host });
    const passed = cmd.strict ? report.strictOk : report.ok;
    const stdout = cmd.json
      ? JSON.stringify({ ...report, pdplCitation: 'PDPL Art. 29' })
      : [
          `[j-airlock doctor] ok=${String(report.ok)} strictOk=${String(report.strictOk)} node=${report.nodeVersion} wan=0B vram=0MiB`,
          ...report.checks.map((c) => `  [${c.status.toUpperCase()}] ${c.id}: ${c.detail}`),
        ].join('\n');
    return { exitCode: passed ? 0 : 1, stdout, stderr: '' };
  } catch (err) {
    return formatErr('ERR_DOCTOR_FAILED', err instanceof Error ? err.message : String(err), cmd.json, 1);
  }
}
