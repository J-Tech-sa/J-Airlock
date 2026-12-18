// SPDX-License-Identifier: Apache-2.0
import type { AirlockTransactionHost } from '@j-tech-sa/airlock/openapi';
import { createJFlightRecorder, type JFlightRecorder } from '@j-tech-sa/airlock/recorder';
import type { AirlockProfileId } from '@j-tech-sa/airlock/schema';
import {
  PiiSessionVault,
  ROLE_RANKS,
  TaacError,
  createRegistry,
  createRuntime,
  generateCsprngHex,
  type DryRunFieldChange,
  type DryRunReceipt,
  type DryRunRevisionFeedback,
  type ExtendedToolContext,
  type Runtime,
  type ToolRegistry,
} from '@j-tech-sa/taac';
import type { SqliteWalUndoLedger } from '@j-tech-sa/taac/node';
import { computeDryRunFieldChanges, maskDiffPayloadForDisplay } from '@j-tech-sa/taac-ui';
import {
  dispatchDrawerAction,
  type DrawerActionToast,
  type RegisteredActionEntry,
} from './drawer-actions.js';
import {
  computeAllowedOps,
  projectHostStateToConsoleRecords,
  type ConsoleActionRecord,
  type ConsolePendingActionInput,
  type ConsoleRecorderSnapshot,
  type DrawerActionKind,
  type GpuGateState,
} from './drawer-data.js';
import { createDrawerTools, type ConsoleActionToolHost } from './drawer-tools.js';
import type { AirlockRole, UiLocale } from './i18n.js';

export type { DrawerActionToast } from './drawer-actions.js';

export interface AirlockConsoleHostOptions {
  readonly transactionHost?: AirlockTransactionHost | undefined;
  readonly recorder?: JFlightRecorder | undefined;
  readonly profileId?: AirlockProfileId | undefined;
  readonly tenantId?: string | undefined;
  readonly dbPath?: string | undefined;
  readonly flightPath?: string | undefined;
  readonly systemSecret?: string | undefined;
  readonly nowMs?: (() => number) | undefined;
  readonly decisionLlamaAvailable?: boolean | undefined;
  readonly seedDemoHost?: ((host: AirlockConsoleHost) => Promise<void> | void) | undefined;
}

export interface DrawerConsoleState {
  readonly records: readonly ConsoleActionRecord[];
  readonly profileId: AirlockProfileId;
  readonly toolCatalogCount: number;
  readonly ledgerCount: number;
  readonly ledgerJournalMode: string;
  readonly wanEgressBytes: 0;
  readonly fieldChangesByAction: Readonly<Record<string, readonly DryRunFieldChange[]>>;
  readonly lastFeedback: DryRunRevisionFeedback | null;
  readonly gpuGate: GpuGateState;
}

export interface DrawerActionResult {
  readonly ok: true;
  readonly action: ConsoleActionRecord;
  readonly state: DrawerConsoleState;
  readonly fieldChanges?: readonly DryRunFieldChange[] | undefined;
  readonly feedback?: DryRunRevisionFeedback | undefined;
  readonly receiptTimestampLabel?: string | undefined;
  readonly toast: DrawerActionToast;
}

const DEFAULT_TENANT_ID = 'airlock-console';
const CALLER_ID = 'console-operator';

export function normalizeActionId(rawId: string): string {
  const decoded = decodeURIComponent(rawId).trim();
  return decoded.startsWith('#') ? decoded : `#${decoded}`;
}

export function parseAirlockRole(raw: unknown, fallback: AirlockRole = 'team'): AirlockRole {
  return raw === 'admin' || raw === 'team' || raw === 'user' || raw === 'auditor' ? raw : fallback;
}

function makeConsoleHostPort(getHost: () => AirlockConsoleHost): ConsoleActionToolHost {
  return {
    listActions: async () => {
      const st = await getHost().getState();
      return { count: st.records.length, ids: st.records.map((r) => r.id) };
    },
    inspectAction: async (id) => {
      const rec = (await getHost().getState()).records.find((r) => r.id === normalizeActionId(id));
      if (!rec) throw TaacError.toolNotFound(`Action '${id}' not found`);
      return { id: rec.id, status: rec.status, allowedOps: rec.allowedOps };
    },
    approveAction: async (id, role, confirmed, locale) => {
      const r = await getHost().performAction(id, 'approve', { role, confirmed, locale });
      return { id: r.action.id, status: r.action.status };
    },
    rejectAction: async (id, role, reason, locale) => {
      const r = await getHost().performAction(id, 'reject', { role, reason, locale });
      return { id: r.action.id, status: r.action.status };
    },
    revertAction: async (id, role, locale) => {
      const r = await getHost().performAction(id, 'revert', { role, locale });
      return { id: r.action.id, status: r.action.status };
    },
    resumeAction: async (id, role, locale) => {
      const r = await getHost().performAction(id, 'resume', { role, locale });
      return { id: r.action.id, status: r.action.status };
    },
    rerunAction: async (id, role, locale) => {
      const r = await getHost().performAction(id, 'rerun', { role, locale });
      return { id: r.action.id, status: r.action.status };
    },
  };
}

export class AirlockConsoleHost {
  readonly ledger: SqliteWalUndoLedger;
  readonly vault: PiiSessionVault;
  readonly registry: ToolRegistry;
  readonly taacRuntime: Runtime;
  readonly transactionHost: AirlockTransactionHost | undefined;
  readonly recorder: JFlightRecorder | undefined;
  readonly profileId: AirlockProfileId;
  readonly tenantId: string;
  private readonly ownsLedger: boolean;
  private readonly ownsRecorder: boolean;
  private readonly entries = new Map<string, RegisteredActionEntry>();
  private readonly undoTokens = new Map<string, string>();
  private readonly dryRunReceipts = new Map<string, DryRunReceipt>();
  private readonly fieldChangesByAction = new Map<string, readonly DryRunFieldChange[]>();
  private readonly nowMsFn: () => number;
  private lastFeedback: DryRunRevisionFeedback | null = null;
  private gpuGate: GpuGateState;
  private seq = 0;

  private constructor(params: {
    ledger: SqliteWalUndoLedger; vault: PiiSessionVault; registry: ToolRegistry; taacRuntime: Runtime;
    transactionHost: AirlockTransactionHost | undefined; recorder: JFlightRecorder | undefined;
    profileId: AirlockProfileId; tenantId: string; ownsLedger: boolean; ownsRecorder: boolean;
    nowMsFn: () => number; decisionLlamaAvailable: boolean;
  }) {
    this.ledger = params.ledger; this.vault = params.vault; this.registry = params.registry;
    this.taacRuntime = params.taacRuntime; this.transactionHost = params.transactionHost;
    this.recorder = params.recorder; this.profileId = params.profileId; this.tenantId = params.tenantId;
    this.ownsLedger = params.ownsLedger; this.ownsRecorder = params.ownsRecorder; this.nowMsFn = params.nowMsFn;
    this.gpuGate = {
      available: params.decisionLlamaAvailable, enabled: false, status: 'off', vramMib: 0, modelLabel: 'J-Decision-4B Q4_0',
    };
  }

  static async create(options: AirlockConsoleHostOptions = {}): Promise<AirlockConsoleHost> {
    const secret = options.systemSecret ?? generateCsprngHex(32);
    const nowMsFn = options.nowMs ?? (() => Date.now());
    const tenantId = options.tenantId ?? DEFAULT_TENANT_ID;
    const profileId: AirlockProfileId = options.profileId ?? 'saudi-sme';
    let ledger: SqliteWalUndoLedger;
    let vault: PiiSessionVault;
    let ownsLedger = false;
    if (options.transactionHost) {
      ledger = options.transactionHost.undoLedger;
      vault = options.transactionHost.piiVault;
    } else {
      const { SqliteWalUndoLedger: LedgerCtor } = await import('@j-tech-sa/taac/node');
      ledger = new LedgerCtor({ dbPath: options.dbPath ?? ':memory:' });
      vault = new PiiSessionVault({ sessionSecret: secret, nowMs: nowMsFn });
      ownsLedger = true;
    }
    let recorder = options.recorder;
    let ownsRecorder = false;
    if (!recorder && options.flightPath) {
      recorder = await createJFlightRecorder({ filePath: options.flightPath, piiVault: vault });
      ownsRecorder = true;
    }
    const registry = await createRegistry({ tools: createDrawerTools(), requireExplicitReversibility: true });
    let hostRef!: AirlockConsoleHost;
    const taacRuntime = createRuntime({
      registry, undoLedger: ledger, piiVault: vault, systemSecret: secret,
      recipient: 'human', scrubUnannotatedOutputs: true, ports: { consoleHost: makeConsoleHostPort(() => hostRef) },
    });
    hostRef = new AirlockConsoleHost({
      ledger, vault, registry, taacRuntime, transactionHost: options.transactionHost, recorder,
      profileId, tenantId, ownsLedger, ownsRecorder, nowMsFn,
      decisionLlamaAvailable: Boolean(options.decisionLlamaAvailable),
    });
    if (options.seedDemoHost) {
      try {
        await options.seedDemoHost(hostRef);
      } catch (err) {
        await hostRef.close();
        throw err;
      }
    }
    return hostRef;
  }

  private buildCtx(role: AirlockRole, stepUpConfirmed = false): ExtendedToolContext {
    this.seq += 1;
    return {
      tenantId: this.tenantId, callerId: CALLER_ID, callerRole: role, recipient: 'human',
      idempotencyKey: `console-${this.seq}-${generateCsprngHex(6)}`, stepUpConfirmed, ports: {},
      computeStateHash: async (inp) => {
        const aid = String((inp as { actionId?: string })?.actionId ?? 'ok');
        const status = this.entries.get(normalizeActionId(aid))?.record.status ?? 'init';
        return `state:${aid}:${status}`;
      },
      nowIso: () => new Date(this.nowMsFn()).toISOString(), nowMs: this.nowMsFn,
    };
  }

  private buildRecorderSnapshot(): ConsoleRecorderSnapshot | undefined {
    if (!this.recorder) return undefined;
    const anchor = this.recorder.getAnchorManifest();
    return {
      keyId: this.recorder.keyId,
      sigAlg: this.recorder.sigAlg,
      ...(anchor ? { anchorManifest: { tipEntrySha256: anchor.tipEntrySha256 } } : {}),
    };
  }

  private getProjectedRecords(): ConsoleActionRecord[] {
    const pending = [...this.entries.values()].map((e) => e.record);
    const recoveryRecords = this.transactionHost ? this.transactionHost.recoveryStore.listByTenant(this.tenantId) : [];
    return projectHostStateToConsoleRecords({ recoveryRecords, pendingActions: pending }, this.buildRecorderSnapshot());
  }

  private findOrMaterializeEntry(rawId: string): RegisteredActionEntry {
    const norm = normalizeActionId(rawId);
    const existing = this.entries.get(norm);
    if (existing) return existing;
    const projected = this.getProjectedRecords().find((r) => r.id === norm);
    if (!projected) throw TaacError.toolNotFound(`Action '${norm}' not found`);
    const txId = norm.startsWith('#') ? norm.slice(1) : norm;
    const entry: RegisteredActionEntry = {
      record: projected,
      input: {
        ...projected,
        transactionId: txId,
        ...(projected.receipt?.undoToken ? { undoToken: projected.receipt.undoToken } : {}),
      },
    };
    this.entries.set(norm, entry);
    return entry;
  }

  private async runHostDryRun(toolId: string, actionId: string, role: AirlockRole, toolInput: unknown) {
    const hostRt = this.transactionHost?.runtime;
    const tool = hostRt?.registry?.getTool(toolId);
    if (!hostRt || !tool) return null;
    const dry = await hostRt.dryRun(toolId, this.buildCtx(role), toolInput, { recipient: 'human' });
    this.dryRunReceipts.set(actionId, dry);
    const changes = computeDryRunFieldChanges(dry, { tool, vault: this.vault, recipient: 'human', tenantId: this.tenantId });
    this.fieldChangesByAction.set(actionId, changes);
    return { dry, changes };
  }

  async registerPendingAction(input: ConsolePendingActionInput): Promise<ConsoleActionRecord> {
    const id = normalizeActionId(input.id);
    const base: Omit<ConsoleActionRecord, 'allowedOps'> = {
      id, policyGroup: input.policyGroup, navViews: [...input.navViews], status: input.status,
      amountDisplay: input.amountDisplay, amountSar: input.amountSar, timeUtc: input.timeUtc,
      reviewKind: input.reviewKind, risk: input.risk, reversible: input.reversible, minRole: input.minRole,
      title: input.title, policyLabel: input.policyLabel, pdplTag: input.pdplTag,
      ...(input.errorBanner ? { errorBanner: input.errorBanner } : {}),
      ...(input.changes ? { changes: [...input.changes] } : {}),
      ...(input.lifoSteps ? { lifoSteps: input.lifoSteps.map((s) => ({ ...s })) } : {}),
      ...(input.cliHint ? { cliHint: input.cliHint } : {}),
      ...(input.requiresStepUp !== undefined ? { requiresStepUp: input.requiresStepUp } : {}),
      ...(input.stepUpLabel ? { stepUpLabel: input.stepUpLabel } : {}),
      receipt: input.receipt ? { ...input.receipt } : null,
      custody: { ...input.custody, maskedIds: [...input.custody.maskedIds] },
    };
    const record: ConsoleActionRecord = { ...base, allowedOps: computeAllowedOps(base) };
    if (input.undoToken) this.undoTokens.set(id, input.undoToken);
    if (input.receipt?.undoToken) this.undoTokens.set(id, input.receipt.undoToken);
    this.entries.set(id, { record, input: { ...input, id } });
    if (input.toolId) await this.runHostDryRun(input.toolId, id, 'team', input.toolInput);
    return structuredClone(record);
  }

  async getState(): Promise<DrawerConsoleState> {
    const changesObj: Record<string, readonly DryRunFieldChange[]> = {};
    for (const [k, v] of this.fieldChangesByAction.entries()) {
      changesObj[k] = maskDiffPayloadForDisplay(v) as readonly DryRunFieldChange[];
    }
    return {
      records: this.getProjectedRecords(), profileId: this.profileId,
      toolCatalogCount: this.registry.size(), ledgerCount: this.ledger.size(),
      ledgerJournalMode: this.ledger.getJournalMode(), wanEgressBytes: 0,
      fieldChangesByAction: changesObj, lastFeedback: this.lastFeedback, gpuGate: { ...this.gpuGate },
    };
  }

  toggleGpuGate(role: AirlockRole, enabled: boolean): GpuGateState {
    if (!(role in ROLE_RANKS) || role === 'auditor') {
      throw TaacError.forbidden('Active role cannot toggle GPU decision gate');
    }
    if (!enabled) {
      this.gpuGate = { ...this.gpuGate, enabled: false, status: 'off', vramMib: 0 };
      return { ...this.gpuGate };
    }
    if (!this.gpuGate.available) {
      this.gpuGate = { ...this.gpuGate, enabled: false, status: 'unavailable', vramMib: 0 };
      throw new TaacError('ERR_DECISION_WEIGHTS_UNAVAILABLE', 'Optional decision weights are unavailable; remaining CPU-only (0.0 MiB VRAM).', 503);
    }
    this.gpuGate = { ...this.gpuGate, enabled: true, status: 'ready', vramMib: 0 };
    return { ...this.gpuGate };
  }

  async performAction(
    rawId: string, kind: DrawerActionKind,
    opts: { role: AirlockRole; confirmed?: boolean | undefined; reason?: string | undefined; locale?: UiLocale | undefined },
  ): Promise<DrawerActionResult> {
    const entry = this.findOrMaterializeEntry(rawId);
    const outcome = await dispatchDrawerAction(
      {
        tenantId: this.tenantId, vault: this.vault, registry: this.registry,
        taacRuntime: this.taacRuntime, transactionHost: this.transactionHost,
        undoTokens: this.undoTokens, dryRunReceipts: this.dryRunReceipts,
        fieldChangesByAction: this.fieldChangesByAction, nowMsFn: this.nowMsFn,
        buildCtx: (r, stepUp) => this.buildCtx(r, stepUp),
        runHostDryRun: (tid, aid, r, inp) => this.runHostDryRun(tid, aid, r, inp),
        setLastFeedback: (fb) => { this.lastFeedback = fb; },
      },
      entry, kind, opts,
    );
    return { ok: true, ...outcome, state: await this.getState() };
  }

  async close(): Promise<void> {
    if (this.ownsLedger) await this.ledger.close();
    if (this.ownsRecorder && this.recorder) this.recorder.destroy();
    if (!this.transactionHost) this.vault.clear();
  }
}
