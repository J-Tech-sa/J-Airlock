// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  PiiSessionVault,
  TaacError,
  createRegistry,
  createRuntime,
  defineTool,
  markAuthoritativeComputeStateHash,
  z,
  type ExtendedToolContext,
  type Role,
} from '@j-tech-sa/taac';
import { SqliteWalUndoLedger } from '@j-tech-sa/taac/node';
import {
  AIRLOCK_ERROR_CODES,
  AirlockForbiddenError,
  CompensationFailedError,
  DryRunStateDriftError,
  JFlightOcsfRecordSchema,
  UndoResumeConflictError,
} from '../../schema/index.js';
import { InMemoryAirlockTelemetrySink, assertZeroRawPiiInRecord } from '../../recorder/index.js';
import { createTierBOpenApiHost } from '../../proxy/index.js';
import {
  AirlockTransactionHost,
  RULE_W_BANNED_TERMS,
  buildPartialUndoRecoveryCard,
  createAirlockRewindTool,
  findRuleWViolations,
  runAirlockRewindCommand,
} from '../index.js';

interface GenericBackendState {
  readonly holds: Set<string>;
  readonly slots: Set<string>;
  readonly invoices: Set<string>;
  readonly callLog: string[];
  readonly undoCounts: { hold: number; slot: number; invoice: number };
  priceHalalas: number;
  slotUndoFault: { remaining: number; rawPiiEcho: string } | null;
}

function createGenericOrderHarness(opts?: {
  readonly undoLedger?: SqliteWalUndoLedger | undefined;
  readonly summaryJsonPath?: string | undefined;
  readonly jflightJsonlPath?: string | undefined;
}) {
  const state: GenericBackendState = {
    holds: new Set(),
    slots: new Set(),
    invoices: new Set(),
    callLog: [],
    undoCounts: { hold: 0, slot: 0, invoice: 0 },
    priceHalalas: 85_000,
    slotUndoFault: null,
  };

  const getQuoteTool = defineTool({
    id: 'orders.getQuote',
    version: '1.0.0',
    summary: 'Fetch current item quote',
    mutates: false,
    policy: { minRole: 'auditor', plane: 'plane-2' },
    input: z.object({ sku: z.string().min(1) }),
    output: z.object({ sku: z.string(), priceHalalas: z.number() }),
    async execute(input) {
      return { data: { sku: input.sku, priceHalalas: state.priceHalalas } };
    },
    goldenTests: [{ name: 'quote_ok', input: { sku: 'SKU-1' }, expectOutput: (o) => o.priceHalalas > 0 }],
  });

  const holdItemTool = defineTool({
    id: 'orders.holdItem',
    version: '1.0.0',
    summary: 'Hold inventory item',
    mutates: true,
    policy: { minRole: 'team', plane: 'plane-2', reversibility: 'reversible', requireDryRunBeforeExecute: true },
    input: z.object({ orderId: z.string().min(1), nationalId: z.string().min(1) }),
    output: z.object({ holdId: z.string() }),
    async dryRun(input, ctx) {
      return {
        canExecute: true,
        summary: `Hold item for ${input.orderId}`,
        affectedEntities: [input.orderId],
        reversible: true,
        preconditionStateHash: await ctx.computeStateHash(input),
      };
    },
    async execute(input) {
      state.holds.add(input.orderId);
      state.callLog.push('hold_item');
      return { data: { holdId: `h_${input.orderId}` }, undoPayload: { orderId: input.orderId } };
    },
    async undo(payload) {
      const { orderId } = payload as { orderId: string };
      state.holds.delete(orderId);
      state.undoCounts.hold += 1;
      state.callLog.push('cancel_hold');
    },
    goldenTests: [
      { name: 'hold_ok', input: { orderId: 'boot-1', nationalId: '1099000001' }, expectOutput: (o) => o.holdId === 'h_boot-1' },
    ],
  });

  const reserveSlotTool = defineTool({
    id: 'orders.reserveSlot',
    version: '1.0.0',
    summary: 'Reserve delivery slot',
    mutates: true,
    policy: { minRole: 'team', plane: 'plane-2', reversibility: 'reversible', requireDryRunBeforeExecute: true },
    input: z.object({ orderId: z.string().min(1), phone: z.string().min(1) }),
    output: z.object({ slotId: z.string() }),
    async dryRun(input, ctx) {
      return {
        canExecute: true,
        summary: `Reserve slot for ${input.orderId}`,
        affectedEntities: [input.orderId],
        reversible: true,
        preconditionStateHash: await ctx.computeStateHash(input),
      };
    },
    async execute(input) {
      state.slots.add(input.orderId);
      state.callLog.push('reserve_slot');
      return { data: { slotId: `s_${input.orderId}` }, undoPayload: { orderId: input.orderId } };
    },
    async undo(payload) {
      if (state.slotUndoFault && state.slotUndoFault.remaining > 0) {
        state.slotUndoFault.remaining -= 1;
        throw new Error(`HTTP 500 upstream slot service error: ${state.slotUndoFault.rawPiiEcho}`);
      }
      const { orderId } = payload as { orderId: string };
      state.slots.delete(orderId);
      state.undoCounts.slot += 1;
      state.callLog.push('release_slot');
    },
    goldenTests: [
      { name: 'slot_ok', input: { orderId: 'boot-1', phone: '+966550000001' }, expectOutput: (o) => o.slotId === 's_boot-1' },
    ],
  });

  const submitInvoiceTool = defineTool({
    id: 'finance.submitInvoice',
    version: '1.0.0',
    summary: 'Submit order invoice',
    mutates: true,
    policy: { minRole: 'team', plane: 'plane-2', reversibility: 'reversible', requireDryRunBeforeExecute: true },
    input: z.object({ orderId: z.string().min(1), saudiIban: z.string().min(1), zatcaTin: z.string().min(1) }),
    output: z.object({ invoiceId: z.string() }),
    async dryRun(input, ctx) {
      return {
        canExecute: true,
        summary: `Submit invoice for ${input.orderId}`,
        affectedEntities: [input.orderId],
        reversible: true,
        preconditionStateHash: await ctx.computeStateHash(input),
      };
    },
    async execute(input) {
      state.invoices.add(input.orderId);
      state.callLog.push('submit_invoice');
      return { data: { invoiceId: `inv_${input.orderId}` }, undoPayload: { orderId: input.orderId } };
    },
    async undo(payload) {
      const { orderId } = payload as { orderId: string };
      state.invoices.delete(orderId);
      state.undoCounts.invoice += 1;
      state.callLog.push('void_invoice');
    },
    goldenTests: [
      {
        name: 'inv_ok',
        input: { orderId: 'boot-1', saudiIban: 'SA0000000000000000000001', zatcaTin: '300000000000003' },
        expectOutput: (o) => o.invoiceId === 'inv_boot-1',
      },
    ],
  });

  const undoLedger = opts?.undoLedger ?? new SqliteWalUndoLedger(':memory:');
  const piiVault = new PiiSessionVault();
  const telemetrySink = new InMemoryAirlockTelemetrySink();

  return (async () => {
    const registry = await createRegistry({
      tools: [getQuoteTool, holdItemTool, reserveSlotTool, submitInvoiceTool],
    });
    // Reset boot-test side effects cleanly
    state.holds.clear();
    state.slots.clear();
    state.invoices.clear();
    state.callLog.length = 0;
    state.undoCounts.hold = 0;
    state.undoCounts.slot = 0;
    state.undoCounts.invoice = 0;

    const runtime = createRuntime({ registry, undoLedger, piiVault });
    const host = new AirlockTransactionHost({
      runtime,
      undoLedger,
      piiVault,
      telemetrySink,
      ...(opts?.summaryJsonPath !== undefined ? { summaryJsonPath: opts.summaryJsonPath } : {}),
      ...(opts?.jflightJsonlPath !== undefined ? { jflightJsonlPath: opts.jflightJsonlPath } : {}),
    });
    const rewindTool = createAirlockRewindTool(host);

    const computeStateHash = markAuthoritativeComputeStateHash(async () => `price:${state.priceHalalas}`);
    const makeCtx = (params: { tenantId: string; callerId: string; callerRole: Role; idempotencyKey: string }): ExtendedToolContext => ({
      ...params,
      recipient: 'ai',
      ports: {},
      computeStateHash,
      nowIso: () => new Date().toISOString(),
      nowMs: () => Date.now(),
    });

    const runOrderSaga = (
      ctx: ExtendedToolContext,
      orderId: string,
      onBeforeStep?: (toolId: string) => void,
    ) =>
      host.executeSaga(ctx, async (tx) => {
        const holdIn = { orderId, nationalId: '1099000001' };
        const dry0 = await tx.dryRun('orders.holdItem', holdIn);
        onBeforeStep?.('orders.holdItem');
        const hold = await tx.execute('orders.holdItem', holdIn, {
          ...(dry0.dryRunApprovalToken !== undefined ? { dryRunApprovalToken: dry0.dryRunApprovalToken } : {}),
        });

        const slotIn = { orderId, phone: '+966550000001' };
        const dry1 = await tx.dryRun('orders.reserveSlot', slotIn);
        onBeforeStep?.('orders.reserveSlot');
        const slot = await tx.execute('orders.reserveSlot', slotIn, {
          ...(dry1.dryRunApprovalToken !== undefined ? { dryRunApprovalToken: dry1.dryRunApprovalToken } : {}),
        });

        const invIn = {
          orderId,
          saudiIban: 'SA0000000000000000000001',
          zatcaTin: '300000000000003',
        };
        const dry2 = await tx.dryRun('finance.submitInvoice', invIn);
        onBeforeStep?.('finance.submitInvoice');
        const invoice = await tx.execute('finance.submitInvoice', invIn, {
          ...(dry2.dryRunApprovalToken !== undefined ? { dryRunApprovalToken: dry2.dryRunApprovalToken } : {}),
        });
        return { hold: hold.data, slot: slot.data, invoice: invoice.data };
      });

    return { state, runtime, registry, undoLedger, piiVault, telemetrySink, host, rewindTool, makeCtx, runOrderSaga };
  })();
}

function assertCardClean(card: ReturnType<typeof buildPartialUndoRecoveryCard>): void {
  for (const [key, val] of Object.entries(card)) {
    if (typeof val !== 'string') continue;
    assert.deepEqual(findRuleWViolations(val), [], `Plain-language violation in recoveryCard.${key}: ${val}`);
  }
}

function assertErrorZeroRawPii(err: unknown, rawNeedles: readonly string[]): void {
  const serialized = JSON.stringify({
    message: err instanceof Error ? err.message : String(err),
    details: (err as { details?: unknown })?.details ?? null,
  });
  assertZeroRawPiiInRecord(JSON.parse(serialized), { includeCorporateTin: true });
  for (const needle of rawNeedles) {
    assert.equal(serialized.includes(needle), false, `Raw needle leaked in error: ${needle}`);
  }
}

describe('Tier B Transaction Host, SQLite WAL Pragmas, TOCTOU 409, LIFO & Partial-Rewind Recovery', () => {
  it('enforces SqliteWalUndoLedger WAL pragmas on file-backed DB and 4-role RBAC auditor 403', async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), 'airlock-wal-pragmas-'));
    const dbPath = path.join(tmpDir, 'ledger.db');
    const ledger = new SqliteWalUndoLedger(dbPath);
    const harness = await createGenericOrderHarness({ undoLedger: ledger });
    try {
      const pragmas = harness.host.verifyWalPragmas();
      assert.equal(pragmas.isFileBacked, true);
      assert.equal(pragmas.journalMode, 'wal');
      assert.equal(pragmas.busyTimeoutMs, 5000);
      assert.equal(pragmas.synchronous, 1);

      const auditorCtx = harness.makeCtx({ tenantId: 't-rbac', callerId: 'aud-1', callerRole: 'auditor', idempotencyKey: 'idem-aud-1' });
      await assert.rejects(
        () => harness.runOrderSaga(auditorCtx, 'ord-aud'),
        (err: unknown) => err instanceof AirlockForbiddenError && err.code === AIRLOCK_ERROR_CODES.FORBIDDEN && err.status === 403,
      );
      await assert.rejects(
        () => harness.host.rewindTransaction('tx_missing', auditorCtx),
        (err: unknown) => err instanceof AirlockForbiddenError && err.code === AIRLOCK_ERROR_CODES.FORBIDDEN && err.status === 403,
      );

      const rewindReg = await createRegistry({ tools: [harness.rewindTool] });
      const rewindRt = createRuntime({ registry: rewindReg, undoLedger: ledger, piiVault: harness.piiVault });
      await assert.rejects(
        () => rewindRt.execute('airlock.rewind', { ...auditorCtx, irreversibleConfirmed: true }, { transactionId: 'tx_missing' }),
        (err: unknown) => err instanceof TaacError && err.code === AIRLOCK_ERROR_CODES.FORBIDDEN && err.statusCode === 403,
      );
    } finally {
      await ledger.close();
      await rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('proves N=20 409 ERR_DRYRUN_STATE_DRIFT on state drift and N=20 exact LIFO rewind order', async () => {
    const harness = await createGenericOrderHarness();
    try {
      for (let i = 0; i < 20; i += 1) {
        harness.state.priceHalalas = 85_000 + i;
        const ctx = harness.makeCtx({ tenantId: 't-drift', callerId: 'team-1', callerRole: 'team', idempotencyKey: `idem-drift-${i}` });
        await assert.rejects(
          () =>
            harness.runOrderSaga(ctx, `ord-drift-${i}`, (toolId) => {
              if (toolId === 'orders.reserveSlot') {
                harness.state.priceHalalas += 500;
              }
            }),
          (err: unknown) => {
            assert.ok(err instanceof DryRunStateDriftError);
            assert.equal(err.code, AIRLOCK_ERROR_CODES.DRYRUN_STATE_DRIFT);
            assert.equal(err.status, 409);
            assertErrorZeroRawPii(err, ['1099000001', 'SA0000000000000000000001', '+966550000001']);
            return true;
          },
        );
        assert.equal(harness.state.holds.size, 0);
        assert.equal(harness.state.slots.size, 0);
        assert.equal(harness.state.invoices.size, 0);
      }

      for (let i = 0; i < 20; i += 1) {
        const ctx = harness.makeCtx({ tenantId: 't-lifo', callerId: 'team-1', callerRole: 'team', idempotencyKey: `idem-commit-${i}` });
        const logBefore = harness.state.callLog.length;
        const commit = await harness.runOrderSaga(ctx, `ord-ok-${i}`);
        assert.equal(commit.status, 'COMMITTED');
        assert.ok(commit.groupUndoToken?.startsWith('grp_undo_'));
        assert.deepEqual(harness.state.callLog.slice(logBefore), ['hold_item', 'reserve_slot', 'submit_invoice']);

        const rewindBefore = harness.state.callLog.length;
        const rewindRes = await harness.host.rewindTransaction(commit.transactionId, ctx);
        assert.equal(rewindRes.status, 'UNDONE');
        assert.equal(rewindRes.duplicateCompensations, 0);
        assertCardClean(rewindRes.recoveryCard);
        assert.deepEqual(harness.state.callLog.slice(rewindBefore), ['void_invoice', 'release_slot', 'cancel_hold']);
        assert.equal(harness.state.holds.size, 0);
        assert.equal(harness.state.slots.size, 0);
        assert.equal(harness.state.invoices.size, 0);
      }

      assertZeroRawPiiInRecord(harness.telemetrySink.listEvents(), { includeCorporateTin: true });
    } finally {
      await harness.undoLedger.close();
    }
  });

  it('closes partial-rewind HTTP 500 recovery: UNDO_FAILED, plain-language recovery card, --resume, idempotency, .jflight & TierBOpenApiHost', async () => {
    assert.equal(RULE_W_BANNED_TERMS.length, 29);
    assert.deepEqual(findRuleWViolations('SQLite WAL TOCTOU JCS synthetic'), ['TOCTOU', 'JCS', 'SQLite', 'WAL']);
    assert.deepEqual(findRuleWViolations('synthetic data without jargon'), []);

    const tmpDir = await mkdtemp(path.join(os.tmpdir(), 'airlock-rewind-'));
    const dbPath = path.join(tmpDir, 'rewind.db');
    const summaryPath = path.join(tmpDir, 'recovery-summary.json');
    const jflightPath = path.join(tmpDir, 'events.jflight.jsonl');
    const ledger = new SqliteWalUndoLedger(dbPath);
    const harness = await createGenericOrderHarness({
      undoLedger: ledger,
      summaryJsonPath: summaryPath,
      jflightJsonlPath: jflightPath,
    });

    try {
      const teamCtx = harness.makeCtx({ tenantId: 't-ws3', callerId: 'ops-1', callerRole: 'team', idempotencyKey: 'idem-ws3-1' });
      const commit = await harness.runOrderSaga(teamCtx, 'ord-partial-1');
      const [holdTok, slotTok, invTok] = commit.steps.map((s) => s.undoToken!) as [string, string, string];

      harness.state.slotUndoFault = {
        remaining: 1,
        rawPiiEcho: 'Citizen 1099000001 IBAN SA0000000000000000000001 VAT 300000000000003',
      };

      await assert.rejects(
        () => harness.host.rewindTransaction(commit.transactionId, teamCtx),
        (err: unknown) => {
          assert.ok(err instanceof CompensationFailedError);
          assert.equal(err.code, AIRLOCK_ERROR_CODES.COMPENSATION_FAILED);
          assert.equal(err.status, 500);
          assertErrorZeroRawPii(err, ['1099000001', 'SA0000000000000000000001', '300000000000003']);
          const d = err.details as {
            status: string;
            failedStepIndex: number;
            failedToolId: string;
            rolledBackUndoTokens: string[];
            uncompensatedUndoTokens: string[];
            recoveryCard: ReturnType<typeof buildPartialUndoRecoveryCard>;
          };
          assert.equal(d.status, 'UNDO_FAILED');
          assert.equal(d.failedToolId, 'orders.reserveSlot');
          assert.equal(d.failedStepIndex, 1);
          assert.deepEqual(d.rolledBackUndoTokens, [invTok]);
          assert.deepEqual(d.uncompensatedUndoTokens, [slotTok, holdTok]);
          assertCardClean(d.recoveryCard);
          assert.equal(d.recoveryCard.resumeCommand, `j-airlock rewind --resume ${commit.transactionId}`);
          return true;
        },
      );

      assert.equal((await ledger.getUndoRecord(invTok))?.status, 'UNDONE');
      assert.equal((await ledger.getUndoRecord(slotTok))?.status, 'COMPENSATION_FAILED');
      assert.equal((await ledger.getUndoRecord(holdTok))?.status, 'ACTIVE');

      // Without --resume -> 409 ERR_UNDO_RESUME_CONFLICT
      await assert.rejects(
        () => harness.host.rewindTransaction(commit.transactionId, teamCtx),
        (err: unknown) => err instanceof UndoResumeConflictError && err.code === AIRLOCK_ERROR_CODES.UNDO_RESUME_CONFLICT && err.status === 409,
      );

      // Resume via CLI helper -> completes remaining steps with 0 duplicate compensations
      harness.state.slotUndoFault = null;
      const stdoutLines: string[] = [];
      const stderrLines: string[] = [];
      const resumeRes = await runAirlockRewindCommand(['--resume', commit.transactionId], {
        host: harness.host,
        context: teamCtx,
        writeStdout: (s) => stdoutLines.push(s),
        writeStderr: (s) => stderrLines.push(s),
      });
      assert.equal(resumeRes.exitCode, 0);
      assert.equal(stderrLines.length, 0);
      assert.equal(resumeRes.result?.status, 'UNDONE');
      assert.equal(resumeRes.result?.resumed, true);
      assert.equal(resumeRes.result?.duplicateCompensations, 0);
      assert.deepEqual(resumeRes.result?.skippedAlreadyUndoneTokens, [invTok]);
      assert.deepEqual(resumeRes.result?.newlyUndoneTokens, [slotTok, holdTok]);
      assertCardClean(resumeRes.result!.recoveryCard);
      assertZeroRawPiiInRecord(JSON.parse(stdoutLines[0]!), { includeCorporateTin: true });

      // Second --resume is idempotent no-op
      const idempRes = await runAirlockRewindCommand(['--resume', commit.transactionId], {
        host: harness.host,
        context: teamCtx,
        writeStdout: (s) => stdoutLines.push(s),
        writeStderr: (s) => stderrLines.push(s),
      });
      assert.equal(idempRes.exitCode, 0);
      assert.equal(idempRes.result?.alreadyCompleted, true);
      assert.deepEqual(idempRes.result?.newlyUndoneTokens, []);
      assert.deepEqual(harness.state.undoCounts, { hold: 1, slot: 1, invoice: 1 });

      // Verify persisted .jflight JSONL & recovery summary JSON via async readFile
      const jsonlLines = (await readFile(jflightPath, 'utf8')).trim().split('\n');
      assert.equal(jsonlLines.length, 3);
      for (const line of jsonlLines) {
        const parsed = JFlightOcsfRecordSchema.parse(JSON.parse(line));
        assertZeroRawPiiInRecord(parsed, { includeCorporateTin: true });
      }
      assertZeroRawPiiInRecord(JSON.parse(await readFile(summaryPath, 'utf8')), { includeCorporateTin: true });

      // TierBOpenApiHost routes (/taac/catalog, /airlock/rewind) + forged header 403
      const httpHost = createTierBOpenApiHost({
        bundle: { wrapped: { runtime: harness.runtime }, host: harness.host, piiVault: harness.piiVault },
        contextFactory: (c) => {
          const role = (c.req.header('x-session-role') as Role | undefined) ?? 'team';
          return { tenantId: 't-ws3', callerId: 'http-op', callerRole: role, recipient: 'ai' };
        },
      });
      const audCatRes = await httpHost.handleRequest(
        new Request('http://127.0.0.1/taac/catalog', { headers: { 'x-session-role': 'auditor' } }),
      );
      assert.equal(audCatRes.status, 200);
      const audCat = (await audCatRes.json()) as { tools: Array<{ id: string }>; total: number };
      assert.equal(audCat.total, 1);
      assert.equal(audCat.tools[0]?.id, 'orders.getQuote');

      const forgedRes = await httpHost.handleRequest(
        new Request('http://127.0.0.1/airlock/rewind', {
          method: 'POST',
          headers: { 'content-type': 'application/json', 'x-caller-role': 'admin' },
          body: JSON.stringify({ transactionId: commit.transactionId }),
        }),
      );
      assert.equal(forgedRes.status, 403);
      assert.equal(((await forgedRes.json()) as { error: { code: string } }).error.code, 'ERR_RBAC_DENIED');

      const audRewindRes = await httpHost.handleRequest(
        new Request('http://127.0.0.1/airlock/rewind', {
          method: 'POST',
          headers: { 'content-type': 'application/json', 'x-session-role': 'auditor' },
          body: JSON.stringify({ transactionId: commit.transactionId, resume: true }),
        }),
      );
      assert.equal(audRewindRes.status, 403);
      assert.equal(((await audRewindRes.json()) as { error: { code: string } }).error.code, 'ERR_FORBIDDEN');

      const okRewindRes = await httpHost.handleRequest(
        new Request('http://127.0.0.1/airlock/rewind', {
          method: 'POST',
          headers: { 'content-type': 'application/json', 'x-session-role': 'team' },
          body: JSON.stringify({ transactionId: commit.transactionId, resume: true }),
        }),
      );
      assert.equal(okRewindRes.status, 200);
      assert.equal(((await okRewindRes.json()) as { status: string }).status, 'UNDONE');

      // Mid-chain rollback failure (__taac.transaction__ group recovery) + CLI arg validation
      let midTxId = '';
      await assert.rejects(
        () =>
          harness.runOrderSaga(
            harness.makeCtx({ tenantId: 't-ws3', callerId: 'ops-1', callerRole: 'team', idempotencyKey: 'idem-mid-1' }),
            'ord-mid-fail',
            (toolId) => {
              if (toolId === 'finance.submitInvoice') {
                harness.state.slotUndoFault = { remaining: 1, rawPiiEcho: 'Mid-chain fault 1099000001' };
                throw new Error('Invoice gateway outage 1099000001');
              }
            },
          ),
        (err: unknown) => {
          assert.ok(err instanceof CompensationFailedError);
          assertErrorZeroRawPii(err, ['1099000001']);
          midTxId = (err.details as { transactionId: string }).transactionId;
          return true;
        },
      );
      const badCli = await runAirlockRewindCommand([], { host: harness.host, context: teamCtx, writeStderr: (s) => stderrLines.push(s) });
      assert.equal(badCli.exitCode, 2);
      const conflictCli = await runAirlockRewindCommand([midTxId], { host: harness.host, context: teamCtx, writeStderr: (s) => stderrLines.push(s) });
      assert.equal(conflictCli.exitCode, 1);

      harness.state.slotUndoFault = null;
      const midResume = await runAirlockRewindCommand(['--resume', midTxId], { host: harness.host, context: teamCtx, writeStdout: (s) => stdoutLines.push(s) });
      assert.equal(midResume.exitCode, 0);
      assert.equal(midResume.result?.status, 'UNDONE');
      assert.equal(harness.state.holds.size, 0);
      assert.equal(harness.state.slots.size, 0);
    } finally {
      await ledger.close();
      await rm(tmpDir, { recursive: true, force: true });
    }
  });
});
