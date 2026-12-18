// SPDX-License-Identifier: Apache-2.0
import {
  PiiSessionVault, TRANSACTION_GROUP_TOOL_ID, checkRbac, defineTool, executeWithTransaction, z,
  type ExtendedToolContext, type RecipientSurface, type Runtime, type ToolContext, type ToolDefinition,
  type TransactionCommitReceipt, type TransactionOptions, type TransactionScope,
} from '@j-tech-sa/taac';
import type { SqliteWalUndoLedger } from '@j-tech-sa/taac/node';
import {
  AIRLOCK_ERROR_CODES, AirlockError, AirlockForbiddenError, CompensationFailedError, DryRunStateDriftError,
  UndoResumeConflictError, type AirlockProfileId, type AirlockTelemetryEventInput,
} from '../schema/index.js';
import { InMemoryAirlockTelemetrySink, assertZeroRawPiiInRecord, mintCleanHexToken, type AirlockTelemetrySink } from '../recorder/index.js';
import {
  AirlockRecoveryStore, appendJFlightOcsfLine, buildDoor2TelemetryInput, buildPartialUndoRecoveryCard,
  extractErrorCode, extractErrorDetailsRecord, makeRewindGroupTokenPrefix, parseAirlockRewindArgv,
  persistMidChainFailedGroupRecord, scrubErrorObject, scrubStringsDeep, verifyWalLedgerPragmas, writeSummaryJson,
  type BilingualRuleWRecoveryCard, type JFlightChainCursor, type PartialUndoRecoveryRecord, type WalPragmaStatus,
} from './rewind-recovery.js';

export interface AirlockTransactionHostOptions {
  readonly runtime: Runtime<any>;
  readonly undoLedger: SqliteWalUndoLedger;
  readonly piiVault?: PiiSessionVault | undefined;
  readonly telemetrySink?: AirlockTelemetrySink | undefined;
  readonly airlockProfile?: AirlockProfileId | undefined;
  readonly sessionId?: string | undefined;
  readonly summaryJsonPath?: string | undefined;
  readonly jflightJsonlPath?: string | undefined;
}

export interface ExecuteSagaOptions extends TransactionOptions {
  readonly summaryJsonPath?: string | undefined;
  readonly jflightJsonlPath?: string | undefined;
}

export interface RewindTransactionOptions {
  readonly resume?: boolean | undefined;
  readonly recipient?: RecipientSurface | undefined;
  readonly summaryJsonPath?: string | undefined;
  readonly jflightJsonlPath?: string | undefined;
}

export interface RewindTransactionResult {
  readonly transactionId: string;
  readonly groupUndoToken: string;
  readonly status: 'UNDONE';
  readonly resumed: boolean;
  readonly alreadyCompleted: boolean;
  readonly skippedAlreadyUndoneTokens: readonly string[];
  readonly newlyUndoneTokens: readonly string[];
  readonly duplicateCompensations: number;
  readonly recoveryCard: BilingualRuleWRecoveryCard;
  readonly wanEgressBytes: 0;
}

export class AirlockTransactionHost {
  readonly runtime: Runtime<any>;
  readonly undoLedger: SqliteWalUndoLedger;
  readonly piiVault: PiiSessionVault;
  readonly recoveryStore: AirlockRecoveryStore;
  private readonly telemetrySink: AirlockTelemetrySink;
  private readonly airlockProfile: AirlockProfileId;
  private readonly sessionId: string;
  private readonly summaryJsonPath: string | undefined;
  private readonly jflightJsonlPath: string | undefined;
  private readonly jflightCursor: JFlightChainCursor;
  private jflightQueue: Promise<void> = Promise.resolve();

  constructor(options: AirlockTransactionHostOptions) {
    this.runtime = options.runtime;
    this.undoLedger = options.undoLedger;
    this.piiVault = options.piiVault ?? options.runtime.piiVault ?? new PiiSessionVault();
    this.recoveryStore = new AirlockRecoveryStore(this.undoLedger);
    this.telemetrySink = options.telemetrySink ?? new InMemoryAirlockTelemetrySink();
    this.airlockProfile = options.airlockProfile ?? 'saudi-sme';
    this.sessionId = options.sessionId ?? 'airlock-tx-host';
    this.summaryJsonPath = options.summaryJsonPath;
    this.jflightJsonlPath = options.jflightJsonlPath;
    this.jflightCursor = { chainId: mintCleanHexToken(`jflight_${Date.now().toString(36)}_`, 8), seq: 0, prevSha256: '0'.repeat(64) };
  }

  verifyWalPragmas(): WalPragmaStatus {
    return verifyWalLedgerPragmas(this.undoLedger);
  }

  private async emitTelemetry(input: AirlockTelemetryEventInput, jflightPathOverride?: string): Promise<void> {
    const cleanInput = scrubStringsDeep(input, this.piiVault, input.tenantId);
    const emitted = this.telemetrySink.emit(cleanInput);
    const target = jflightPathOverride ?? this.jflightJsonlPath;
    if (!target) return;
    const task = this.jflightQueue.then(() => appendJFlightOcsfLine(target, emitted, this.piiVault, this.jflightCursor, cleanInput.tenantId).then(() => undefined));
    this.jflightQueue = task.catch(() => undefined);
    await task;
  }

  private async emitAuditorDeny(ctx: ExtendedToolContext, toolId: string, jflightPath?: string): Promise<never> {
    await this.emitTelemetry(
      {
        sessionId: ctx.sessionId ?? this.sessionId, tenantId: ctx.tenantId, actorRole: 'auditor', airlockDoor: 'policy_gate',
        airlockProfile: this.airlockProfile, toolId, action: 'deny', status: 'FORBIDDEN', errorCode: AIRLOCK_ERROR_CODES.FORBIDDEN,
        httpStatus: 403, severityId: 4, wanEgressBytes: 0, unmapped: { gate_action: 'deny', gate_reason_code: 'AUDITOR_READ_ONLY' },
      },
      jflightPath,
    );
    throw new AirlockForbiddenError(`Auditors are strictly read-only and cannot invoke '${toolId}'`);
  }

  private async saveAndWriteSummary(rec: PartialUndoRecoveryRecord, sumPath?: string): Promise<PartialUndoRecoveryRecord> {
    const saved = this.recoveryStore.save(rec, this.piiVault);
    const target = sumPath ?? this.summaryJsonPath;
    if (target) await writeSummaryJson(target, saved, buildPartialUndoRecoveryCard(saved), this.piiVault, saved.tenantId);
    return saved;
  }

  private async recordPartialFailureAndThrow(params: {
    readonly baseRecord: PartialUndoRecoveryRecord; readonly failedStepIndex: number; readonly failedToolId: string | null;
    readonly rolledBackUndoTokens: readonly string[]; readonly uncompensatedUndoTokens: readonly string[];
    readonly failureMessage: string; readonly ctx: ExtendedToolContext;
    readonly summaryJsonPath?: string | undefined; readonly jflightJsonlPath?: string | undefined;
  }): Promise<never> {
    const failed = await this.saveAndWriteSummary(
      {
        ...params.baseRecord, status: 'UNDO_FAILED', rolledBackUndoTokens: params.rolledBackUndoTokens,
        uncompensatedUndoTokens: params.uncompensatedUndoTokens, failedStepIndex: params.failedStepIndex,
        failedToolId: params.failedToolId, failureCode: AIRLOCK_ERROR_CODES.COMPENSATION_FAILED,
        failureSummary: params.failureMessage, updatedAtIso: params.ctx.nowIso(),
      },
      params.summaryJsonPath,
    );
    const recoveryCard = buildPartialUndoRecoveryCard(failed);
    await this.emitTelemetry(
      buildDoor2TelemetryInput({
        sessionId: params.ctx.sessionId ?? this.sessionId, tenantId: failed.tenantId, actorRole: params.ctx.callerRole,
        airlockProfile: this.airlockProfile, toolId: params.failedToolId ?? 'airlock.rewind', action: 'partial_undo_recovery',
        status: 'UNDO_FAILED', errorCode: AIRLOCK_ERROR_CODES.COMPENSATION_FAILED, httpStatus: 500, ledgerStatus: 'COMPENSATION_FAILED',
        undoToken: failed.groupUndoToken || null, lifoGroupId: failed.transactionId, lifoStepIndex: params.failedStepIndex,
      }),
      params.jflightJsonlPath,
    );
    const details = scrubStringsDeep(
      {
        transactionId: failed.transactionId, groupUndoToken: failed.groupUndoToken, status: 'UNDO_FAILED' as const,
        failedStepIndex: params.failedStepIndex, failedToolId: params.failedToolId, rolledBackUndoTokens: failed.rolledBackUndoTokens,
        uncompensatedUndoTokens: failed.uncompensatedUndoTokens, recoveryCard, wanEgressBytes: 0,
      },
      this.piiVault,
      failed.tenantId,
    );
    assertZeroRawPiiInRecord({ message: params.failureMessage, details }, { includeCorporateTin: true });
    throw new CompensationFailedError(params.failureMessage, details);
  }

  private async handleExecuteSagaError(err: unknown, ctx: ExtendedToolContext, options?: ExecuteSagaOptions): Promise<never> {
    const scrubbed = scrubErrorObject(err instanceof Error ? err : new Error(String(err)), this.piiVault, ctx.tenantId);
    const code = extractErrorCode(scrubbed);
    const details = extractErrorDetailsRecord(scrubbed);
    if (code === AIRLOCK_ERROR_CODES.DRYRUN_STATE_DRIFT) {
      assertZeroRawPiiInRecord({ message: scrubbed.message, details }, { includeCorporateTin: true });
      await this.emitTelemetry(
        buildDoor2TelemetryInput({
          sessionId: ctx.sessionId ?? this.sessionId, tenantId: ctx.tenantId, actorRole: ctx.callerRole, airlockProfile: this.airlockProfile,
          toolId: TRANSACTION_GROUP_TOOL_ID, action: 'toctou_state_drift', status: 'ROLLED_BACK', errorCode: AIRLOCK_ERROR_CODES.DRYRUN_STATE_DRIFT,
          httpStatus: 409, ledgerStatus: 'UNDONE', undoToken: null,
          lifoGroupId: typeof details['transactionId'] === 'string' ? details['transactionId'] : null, lifoStepIndex: null, toctouDriftDetected: true,
        }),
        options?.jflightJsonlPath,
      );
      throw new DryRunStateDriftError(scrubbed.message, details);
    }
    if (code === AIRLOCK_ERROR_CODES.COMPENSATION_FAILED) {
      const txId = typeof details['transactionId'] === 'string' && details['transactionId'] ? details['transactionId'] : `tx_failed_${Date.now().toString(36)}`;
      const rolledBack = Array.isArray(details['rolledBackUndoTokens']) ? details['rolledBackUndoTokens'].filter((v): v is string => typeof v === 'string') : [];
      const uncompensated = Array.isArray(details['uncompensatedUndoTokens']) ? details['uncompensatedUndoTokens'].filter((v): v is string => typeof v === 'string') : [];
      const failedStepIndex = typeof details['failedStepIndex'] === 'number' ? details['failedStepIndex'] : 0;
      const failedToolId = typeof details['failedToolId'] === 'string' ? details['failedToolId'] : null;
      const forwardTokens = [...rolledBack, ...uncompensated].reverse();
      const groupUndoToken = mintCleanHexToken(makeRewindGroupTokenPrefix(ctx.tenantId), 12);
      await persistMidChainFailedGroupRecord({
        ledger: this.undoLedger, groupUndoToken, txId, tenantId: ctx.tenantId, callerId: ctx.callerId,
        forwardTokens, failedToolId, failureMessage: scrubbed.message,
      });
      const nowIso = ctx.nowIso();
      await this.recordPartialFailureAndThrow({
        baseRecord: {
          transactionId: txId, groupUndoToken, tenantId: ctx.tenantId, callerId: ctx.callerId, status: 'UNDO_FAILED',
          totalMutatingSteps: forwardTokens.length, allUndoTokens: forwardTokens, rolledBackUndoTokens: rolledBack,
          uncompensatedUndoTokens: uncompensated, failedStepIndex, failedToolId, failureCode: AIRLOCK_ERROR_CODES.COMPENSATION_FAILED,
          failureSummary: scrubbed.message, createdAtIso: nowIso, updatedAtIso: nowIso,
        },
        failedStepIndex, failedToolId, rolledBackUndoTokens: rolledBack, uncompensatedUndoTokens: uncompensated,
        failureMessage: scrubbed.message, ctx, summaryJsonPath: options?.summaryJsonPath, jflightJsonlPath: options?.jflightJsonlPath,
      });
    }
    assertZeroRawPiiInRecord({ message: scrubbed.message, details }, { includeCorporateTin: true });
    throw scrubbed;
  }

  async executeSaga<TResult>(ctx: ExtendedToolContext, fn: (tx: TransactionScope<any>) => Promise<TResult>, options?: ExecuteSagaOptions): Promise<TransactionCommitReceipt<TResult>> {
    if (ctx.callerRole === 'auditor') await this.emitAuditorDeny(ctx, TRANSACTION_GROUP_TOOL_ID, options?.jflightJsonlPath);
    try {
      const receipt = await executeWithTransaction(this.runtime, ctx, fn, { ...options, piiVault: this.piiVault });
      const allUndoTokens = receipt.steps.filter((s) => s.mutates && typeof s.undoToken === 'string' && s.undoToken.length > 0).map((s) => s.undoToken!);
      const nowIso = ctx.nowIso();
      await this.saveAndWriteSummary(
        {
          transactionId: receipt.transactionId, groupUndoToken: receipt.groupUndoToken ?? '', tenantId: receipt.tenantId, callerId: receipt.callerId,
          status: 'COMMITTED', totalMutatingSteps: allUndoTokens.length, allUndoTokens, rolledBackUndoTokens: [], uncompensatedUndoTokens: allUndoTokens,
          failedStepIndex: null, failedToolId: null, failureCode: null, failureSummary: null, createdAtIso: nowIso, updatedAtIso: nowIso,
        },
        options?.summaryJsonPath,
      );
      await this.emitTelemetry(
        buildDoor2TelemetryInput({
          sessionId: ctx.sessionId ?? this.sessionId, tenantId: ctx.tenantId, actorRole: ctx.callerRole, airlockProfile: this.airlockProfile,
          toolId: TRANSACTION_GROUP_TOOL_ID, action: 'saga_commit', status: 'COMMITTED', httpStatus: 200, ledgerStatus: 'ACTIVE',
          undoToken: receipt.groupUndoToken ?? null, lifoGroupId: receipt.transactionId, lifoStepIndex: receipt.steps.length,
        }),
        options?.jflightJsonlPath,
      );
      return receipt;
    } catch (err) {
      return this.handleExecuteSagaError(err, ctx, options);
    }
  }

  private async snapshotChildStates(tokens: readonly string[]) {
    const undoneTokens: string[] = [];
    const pendingTokens: string[] = [];
    let failedStepIndex: number | null = null;
    let failedToolId: string | null = null;
    for (let i = tokens.length - 1; i >= 0; i -= 1) {
      const tok = tokens[i]!;
      const rec = await this.undoLedger.getUndoRecord(tok);
      if (rec?.status === 'UNDONE') undoneTokens.push(tok);
      else {
        pendingTokens.push(tok);
        if (rec?.status === 'COMPENSATION_FAILED' && failedStepIndex === null) { failedStepIndex = i; failedToolId = rec.toolId; }
      }
    }
    return { undoneTokens, pendingTokens, failedStepIndex, failedToolId };
  }

  async rewindTransaction(transactionId: string, ctx: ExtendedToolContext, options?: RewindTransactionOptions): Promise<RewindTransactionResult> {
    if (ctx.callerRole === 'auditor') await this.emitAuditorDeny(ctx, 'airlock.rewind', options?.jflightJsonlPath);
    const record = this.recoveryStore.getByTransactionId(transactionId) ?? this.recoveryStore.getByGroupUndoToken(transactionId);
    if (!record) throw new AirlockError(AIRLOCK_ERROR_CODES.EXTERNAL_RUNTIME_FAILED, `Transaction '${transactionId}' not found`, { status: 404, details: { transactionId, wanEgressBytes: 0 } });
    if (ctx.tenantId !== record.tenantId) throw new AirlockForbiddenError('Cross-tenant transaction rewind is forbidden');
    if (record.status === 'UNDONE') {
      if (options?.resume === true) {
        return {
          transactionId: record.transactionId, groupUndoToken: record.groupUndoToken, status: 'UNDONE', resumed: true, alreadyCompleted: true,
          skippedAlreadyUndoneTokens: [...record.rolledBackUndoTokens], newlyUndoneTokens: [], duplicateCompensations: 0,
          recoveryCard: buildPartialUndoRecoveryCard(record), wanEgressBytes: 0,
        };
      }
      throw new UndoResumeConflictError(`Transaction '${record.transactionId}' is UNDONE; pass --resume`, { transactionId: record.transactionId, status: record.status });
    }
    if ((record.status === 'UNDO_FAILED' || record.status === 'UNDO_PENDING') && options?.resume !== true) {
      throw new UndoResumeConflictError(`Transaction '${record.transactionId}' is ${record.status}; pass --resume to recover`, { transactionId: record.transactionId, status: record.status });
    }
    const preState = await this.snapshotChildStates(record.allUndoTokens);
    const preUndoneSet = new Set(preState.undoneTokens);
    try {
      await this.runtime.undo(record.groupUndoToken, { context: ctx, piiVault: this.piiVault, recipient: options?.recipient ?? ctx.recipient ?? 'ai' });
      const lifoAll = [...record.allUndoTokens].reverse();
      const updated = await this.saveAndWriteSummary(
        { ...record, status: 'UNDONE', rolledBackUndoTokens: lifoAll, uncompensatedUndoTokens: [], failedStepIndex: null, failedToolId: null, failureCode: null, failureSummary: null, updatedAtIso: ctx.nowIso() },
        options?.summaryJsonPath,
      );
      await this.emitTelemetry(
        buildDoor2TelemetryInput({
          sessionId: ctx.sessionId ?? this.sessionId, tenantId: record.tenantId, actorRole: ctx.callerRole, airlockProfile: this.airlockProfile,
          toolId: 'airlock.rewind', action: options?.resume ? 'rewind_resumed' : 'rewind_completed', status: 'UNDONE', httpStatus: 200,
          ledgerStatus: 'UNDONE', undoToken: record.groupUndoToken || null, lifoGroupId: record.transactionId, lifoStepIndex: record.totalMutatingSteps,
        }),
        options?.jflightJsonlPath,
      );
      return {
        transactionId: updated.transactionId, groupUndoToken: updated.groupUndoToken, status: 'UNDONE', resumed: Boolean(options?.resume),
        alreadyCompleted: false, skippedAlreadyUndoneTokens: preState.undoneTokens, newlyUndoneTokens: lifoAll.filter((t) => !preUndoneSet.has(t)),
        duplicateCompensations: 0, recoveryCard: buildPartialUndoRecoveryCard(updated), wanEgressBytes: 0,
      };
    } catch (err) {
      const scrubbed = scrubErrorObject(err instanceof Error ? err : new Error(String(err)), this.piiVault, record.tenantId);
      const postState = await this.snapshotChildStates(record.allUndoTokens);
      const d = extractErrorDetailsRecord(scrubbed);
      return this.recordPartialFailureAndThrow({
        baseRecord: record, failedStepIndex: postState.failedStepIndex ?? 0,
        failedToolId: postState.failedToolId ?? (typeof d['failedToolId'] === 'string' ? d['failedToolId'] : null),
        rolledBackUndoTokens: postState.undoneTokens, uncompensatedUndoTokens: postState.pendingTokens,
        failureMessage: scrubbed.message, ctx, summaryJsonPath: options?.summaryJsonPath, jflightJsonlPath: options?.jflightJsonlPath,
      });
    }
  }
}

const RewindToolInputSchema = z.object({
  transactionId: z.string().min(1), resume: z.boolean().optional(),
  summaryJsonPath: z.string().min(1).optional(), jflightJsonlPath: z.string().min(1).optional(),
});
const RewindToolOutputSchema = z.object({
  transactionId: z.string(), groupUndoToken: z.string(), status: z.enum(['UNDONE']), resumed: z.boolean(),
  alreadyCompleted: z.boolean(), skippedAlreadyUndoneTokens: z.array(z.string()), newlyUndoneTokens: z.array(z.string()),
  duplicateCompensations: z.number().int().nonnegative(), recoveryCard: z.unknown().optional(), wanEgressBytes: z.literal(0),
});

export interface AirlockRewindToolPorts {
  readonly rewindHost?: Pick<AirlockTransactionHost, 'rewindTransaction'> | undefined;
}

export function createAirlockRewindTool(host: AirlockTransactionHost): ToolDefinition<z.infer<typeof RewindToolInputSchema>, z.infer<typeof RewindToolOutputSchema>, AirlockRewindToolPorts, 'airlock.rewind'> {
  return defineTool({
    id: 'airlock.rewind', version: '1.0.0', summary: 'Rewind saga transaction', summaryAr: 'التراجع عن المعاملة',
    tags: ['airlock', 'tier_b', 'openapi', 'rewind'], mutates: true,
    policy: { minRole: 'team', plane: 'plane-2', reversibility: 'irreversible', irreversibleReason: 'Compensating rewind operation', riskLevel: 'high' },
    input: RewindToolInputSchema, output: RewindToolOutputSchema,
    async execute(input, ctx: ToolContext<AirlockRewindToolPorts>) {
      checkRbac(ctx.callerRole, { mutates: true, policy: { minRole: 'team' } });
      const res = await (ctx.ports?.rewindHost ?? host).rewindTransaction(input.transactionId, ctx, {
        ...(input.resume !== undefined ? { resume: input.resume } : {}),
        ...(input.summaryJsonPath !== undefined ? { summaryJsonPath: input.summaryJsonPath } : {}),
        ...(input.jflightJsonlPath !== undefined ? { jflightJsonlPath: input.jflightJsonlPath } : {}),
      });
      return { data: { ...res, skippedAlreadyUndoneTokens: [...res.skippedAlreadyUndoneTokens], newlyUndoneTokens: [...res.newlyUndoneTokens] } };
    },
    goldenTests: [{
      name: 'airlock_rewind_contract',
      mockPorts: () => ({
        rewindHost: {
          async rewindTransaction(txId: string) {
            const rec: PartialUndoRecoveryRecord = {
              transactionId: txId, groupUndoToken: 'grp_undo_boot', tenantId: 'boot-tenant', callerId: 'boot-verifier', status: 'UNDONE',
              totalMutatingSteps: 1, allUndoTokens: ['undo_boot_1'], rolledBackUndoTokens: ['undo_boot_1'], uncompensatedUndoTokens: [],
              failedStepIndex: null, failedToolId: null, failureCode: null, failureSummary: null, createdAtIso: '2026-12-17T00:00:00.000Z', updatedAtIso: '2026-12-17T00:00:00.000Z',
            };
            return { transactionId: txId, groupUndoToken: 'grp_undo_boot', status: 'UNDONE' as const, resumed: true, alreadyCompleted: false, skippedAlreadyUndoneTokens: [], newlyUndoneTokens: ['undo_boot_1'], duplicateCompensations: 0, recoveryCard: buildPartialUndoRecoveryCard(rec), wanEgressBytes: 0 as const };
          },
        },
      }),
      input: { transactionId: 'tx_boot_1', resume: true },
      expectOutput: (out) => out.status === 'UNDONE' && out.duplicateCompensations === 0,
    }],
  });
}

export interface AirlockRewindCommandDeps {
  readonly host: AirlockTransactionHost;
  readonly context: ExtendedToolContext;
  readonly writeStdout?: ((text: string) => void) | undefined;
  readonly writeStderr?: ((text: string) => void) | undefined;
  readonly summaryJsonPath?: string | undefined;
  readonly jflightJsonlPath?: string | undefined;
}

export interface AirlockRewindCommandOutcome {
  readonly exitCode: number;
  readonly result?: RewindTransactionResult | undefined;
  readonly error?: Error | undefined;
}

export async function runAirlockRewindCommand(argv: readonly string[], deps: AirlockRewindCommandDeps): Promise<AirlockRewindCommandOutcome> {
  const writeStdout = deps.writeStdout ?? ((s: string) => process.stdout.write(`${s}\n`));
  const writeStderr = deps.writeStderr ?? ((s: string) => process.stderr.write(`${s}\n`));
  const parsed = parseAirlockRewindArgv(argv);
  if (!parsed.transactionId) {
    const err = new AirlockError(AIRLOCK_ERROR_CODES.EXTERNAL_RUNTIME_FAILED, 'Usage: j-airlock rewind [--resume] <transactionId>', { status: 400, details: { wanEgressBytes: 0 } });
    writeStderr(JSON.stringify({ ok: false, error: { code: err.code, message: err.message } }));
    return { exitCode: 2, error: err };
  }
  const summaryJsonPath = parsed.summaryJsonPath ?? deps.summaryJsonPath;
  const jflightJsonlPath = parsed.jflightJsonlPath ?? deps.jflightJsonlPath;
  try {
    const result = await deps.host.rewindTransaction(parsed.transactionId, deps.context, {
      resume: parsed.resume,
      ...(summaryJsonPath !== undefined ? { summaryJsonPath } : {}),
      ...(jflightJsonlPath !== undefined ? { jflightJsonlPath } : {}),
    });
    const outPayload = scrubStringsDeep({ ok: true, ...result }, deps.host.piiVault, deps.context.tenantId);
    assertZeroRawPiiInRecord(outPayload, { includeCorporateTin: true });
    writeStdout(JSON.stringify(outPayload));
    return { exitCode: 0, result };
  } catch (err) {
    const scrubbed = scrubErrorObject(err instanceof Error ? err : new Error(String(err)), deps.host.piiVault, deps.context.tenantId);
    const errPayload = scrubStringsDeep({ ok: false, error: { code: extractErrorCode(scrubbed) ?? AIRLOCK_ERROR_CODES.EXTERNAL_RUNTIME_FAILED, message: scrubbed.message, details: extractErrorDetailsRecord(scrubbed) } }, deps.host.piiVault, deps.context.tenantId);
    assertZeroRawPiiInRecord(errPayload, { includeCorporateTin: true });
    writeStderr(JSON.stringify(errPayload));
    return { exitCode: 1, error: scrubbed };
  }
}
