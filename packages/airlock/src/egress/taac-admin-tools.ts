// SPDX-License-Identifier: Apache-2.0
import { createHash } from 'node:crypto';
import {
  canonicalizeJson,
  createRegistry,
  createRuntime,
  defineTool,
  z,
  type Runtime,
  type ToolDefinition,
  type ToolRegistry,
} from '@j-tech-sa/taac';
import { SqliteWalUndoLedger } from '@j-tech-sa/taac/node';
import {
  BudgetCapsSchema,
  CANONICAL_EXTERNAL_RUNTIME_IDS,
  type BreakerState,
  type BudgetCaps,
  type ExternalToggleSnapshot,
  type Role,
} from '../schema/index.js';
import { AirlockToggleStore } from './toggle-store.js';

z.config({ jitless: true });

export interface AdminBudgetLedgerPort {
  getSnapshot(): unknown;
  updateCaps(caps: BudgetCaps): unknown;
}

export interface AdminLoopBreakerPort {
  getState(): BreakerState | { readonly state: BreakerState };
  reset(callerRole: Role): unknown;
  restoreState?(state: BreakerState): unknown;
}

export interface AirlockAdminPorts {
  readonly toggleStore: AirlockToggleStore;
  readonly breaker: AdminLoopBreakerPort;
  readonly budgetLedger: AdminBudgetLedgerPort;
}

function hashCanonical(val: unknown): string {
  return createHash('sha256').update(canonicalizeJson(val)).digest('hex');
}

export function computeToggleSnapshotHash(store: AirlockToggleStore): string {
  const snap = store.getSnapshot();
  return hashCanonical({
    masterEnabled: snap.masterEnabled,
    runtimes: snap.runtimes,
    baseUrls: snap.baseUrls ?? {},
  });
}

function extractBudgetCaps(snap: unknown): BudgetCaps {
  if (snap && typeof snap === 'object' && 'caps' in snap) {
    const raw = (snap as { caps?: unknown }).caps;
    if (raw && typeof raw === 'object') return raw as BudgetCaps;
  }
  return (snap && typeof snap === 'object' ? snap : {}) as BudgetCaps;
}

function extractBreakerState(raw: unknown): BreakerState {
  if (raw === 'CLOSED' || raw === 'OPEN' || raw === 'HALF_OPEN') return raw;
  if (raw && typeof raw === 'object' && 'state' in raw) {
    const st = (raw as { state?: unknown }).state;
    if (st === 'CLOSED' || st === 'OPEN' || st === 'HALF_OPEN') return st;
  }
  return 'CLOSED';
}

const SetToggleInputSchema = z.object({
  masterEnabled: z.boolean().optional(),
  enableAll: z.boolean().optional(),
  includeRemoteMcp: z.boolean().optional(),
  runtimes: z.record(z.string(), z.boolean()).optional(),
  baseUrls: z.record(z.string(), z.string()).optional(),
});

const SetToggleOutputSchema = z.object({
  masterEnabled: z.boolean(),
  runtimes: z.record(z.enum(CANONICAL_EXTERNAL_RUNTIME_IDS), z.boolean()),
  baseUrls: z.record(z.string(), z.string()).optional(),
  updatedAt: z.string().optional(),
});

export function createSetToggleTool(): ToolDefinition<any, any, AirlockAdminPorts, 'airlock.egress.setToggle'> {
  return defineTool({
    id: 'airlock.egress.setToggle',
    version: '1.0.0',
    summary: 'Updates Door 1 external runtime activation switches and base URLs atomically',
    summaryAr: 'تحديث مفاتيح التشغيل الخارجية وعناوين الخدمة للبوابة الأولى ذرياً',
    tags: ['airlock', 'egress', 'toggle', 'admin'],
    mutates: true,
    policy: {
      minRole: 'admin',
      requireDryRunBeforeExecute: true,
      reversibility: 'reversible',
      plane: 'plane-2',
      riskLevel: 'high',
      auditClassification: 'egress_toggle',
    },
    input: SetToggleInputSchema,
    output: SetToggleOutputSchema,
    async dryRun(input, ctx) {
      const store = ctx.ports.toggleStore;
      const before = store.getSnapshot();
      const scratch = new AirlockToggleStore({
        profile: store.getProfile(),
      });
      scratch.restoreSnapshot(before, 'admin');
      const after = scratch.setToggleState(input, ctx.callerRole);
      return {
        canExecute: true,
        preconditionStateHash: computeToggleSnapshotHash(store),
        summary: `Door 1 master=${String(after.masterEnabled)}`,
        riskLevel: 'high',
        reversible: true,
        diff: { before, after },
      };
    },
    async execute(input, ctx) {
      const store = ctx.ports.toggleStore;
      const previousSnapshot = store.getSnapshot();
      const updated = store.setToggleState(input, ctx.callerRole);
      return {
        data: updated,
        undoPayload: { previousSnapshot },
      };
    },
    async undo(undoPayload: { previousSnapshot: ExternalToggleSnapshot }, ctx) {
      const store = ctx.ports.toggleStore;
      store.restoreSnapshot(undoPayload.previousSnapshot, ctx.callerRole);
    },
    goldenTests: [
      {
        name: 'set-toggle-reversible-roundtrip',
        verifyUndo: true,
        mockPorts: () => {
          const store = new AirlockToggleStore();
          return {
            toggleStore: store,
            breaker: { getState: () => 'CLOSED', reset: () => 'CLOSED' },
            budgetLedger: { getSnapshot: () => ({ caps: {} }), updateCaps: (c) => c },
            computeStateHash: async () => computeToggleSnapshotHash(store),
          };
        },
        input: { masterEnabled: true, runtimes: { ollama: true } },
        expectOutput: (out) => out.masterEnabled === true && out.runtimes['ollama'] === true,
      },
    ],
  });
}

const ResetBreakerInputSchema = z.object({
  reason: z.string().min(1).max(240).optional(),
});

const ResetBreakerOutputSchema = z.object({
  previousState: z.enum(['CLOSED', 'OPEN', 'HALF_OPEN']),
  currentState: z.enum(['CLOSED', 'OPEN', 'HALF_OPEN']),
  reset: z.boolean(),
});

export function createResetBreakerTool(): ToolDefinition<
  any,
  any,
  AirlockAdminPorts,
  'airlock.egress.resetBreaker'
> {
  return defineTool({
    id: 'airlock.egress.resetBreaker',
    version: '1.0.0',
    summary: 'Resets the Door 1 runaway-loop circuit-breaker back to CLOSED state',
    summaryAr: 'إعادة ضبط قاطع الدائرة لحلقات التكرار الجامحة إلى الحالة المغلقة',
    tags: ['airlock', 'egress', 'breaker', 'team'],
    mutates: true,
    policy: {
      minRole: 'team',
      requireDryRunBeforeExecute: true,
      reversibility: 'reversible',
      plane: 'plane-2',
      riskLevel: 'medium',
      auditClassification: 'egress_circuit_breaker',
    },
    input: ResetBreakerInputSchema,
    output: ResetBreakerOutputSchema,
    async dryRun(_input, ctx) {
      const prev = extractBreakerState(ctx.ports.breaker.getState());
      return {
        canExecute: true,
        preconditionStateHash: hashCanonical({ state: prev }),
        summary: `Reset circuit breaker (${prev} -> CLOSED)`,
        riskLevel: 'medium',
        reversible: true,
        diff: { before: { state: prev }, after: { state: 'CLOSED' } },
      };
    },
    async execute(_input, ctx) {
      const previousState = extractBreakerState(ctx.ports.breaker.getState());
      ctx.ports.breaker.reset(ctx.callerRole);
      const currentState = extractBreakerState(ctx.ports.breaker.getState());
      return {
        data: { previousState, currentState, reset: true },
        undoPayload: { previousState },
      };
    },
    async undo(undoPayload: { previousState: BreakerState }, ctx) {
      if (typeof ctx.ports.breaker.restoreState === 'function') {
        ctx.ports.breaker.restoreState(undoPayload.previousState);
      }
    },
    goldenTests: [
      {
        name: 'reset-breaker-team-role',
        mockPorts: () => {
          let state: BreakerState = 'OPEN';
          return {
            toggleStore: new AirlockToggleStore(),
            breaker: {
              getState: () => state,
              reset: () => {
                state = 'CLOSED';
                return state;
              },
              restoreState: (prev) => {
                state = prev;
              },
            },
            budgetLedger: { getSnapshot: () => ({ caps: {} }), updateCaps: (c) => c },
            computeStateHash: async () => hashCanonical({ state }),
          };
        },
        input: { reason: 'operator verified prompt fix' },
        expectOutput: (out) =>
          out.previousState === 'OPEN' && out.currentState === 'CLOSED' && out.reset === true,
      },
    ],
  });
}

const UpdateBudgetCapsInputSchema = z.object({
  caps: BudgetCapsSchema,
});

const UpdateBudgetCapsOutputSchema = z.object({
  previousCaps: BudgetCapsSchema,
  currentCaps: BudgetCapsSchema,
});

export function createUpdateBudgetCapsTool(): ToolDefinition<
  any,
  any,
  AirlockAdminPorts,
  'airlock.egress.updateBudgetCaps'
> {
  return defineTool({
    id: 'airlock.egress.updateBudgetCaps',
    version: '1.0.0',
    summary: 'Updates Door 1 session token, SAR/USD spend, turn, and egress byte limits',
    summaryAr: 'تحديث حدود الجلسة للرموز والإنفاق بالريال والدولار وعدد الدورات',
    tags: ['airlock', 'egress', 'budget', 'admin'],
    mutates: true,
    policy: {
      minRole: 'admin',
      requireDryRunBeforeExecute: true,
      reversibility: 'reversible',
      plane: 'plane-2',
      riskLevel: 'high',
      auditClassification: 'egress_budget_caps',
    },
    input: UpdateBudgetCapsInputSchema,
    output: UpdateBudgetCapsOutputSchema,
    async dryRun(input, ctx) {
      const prev = extractBudgetCaps(ctx.ports.budgetLedger.getSnapshot());
      return {
        canExecute: true,
        preconditionStateHash: hashCanonical(prev),
        summary: 'Update Door 1 session budget limits',
        riskLevel: 'high',
        reversible: true,
        diff: { before: prev, after: { ...prev, ...input.caps } },
      };
    },
    async execute(input, ctx) {
      const previousCaps = extractBudgetCaps(ctx.ports.budgetLedger.getSnapshot());
      ctx.ports.budgetLedger.updateCaps(input.caps);
      const currentCaps = extractBudgetCaps(ctx.ports.budgetLedger.getSnapshot());
      return {
        data: { previousCaps, currentCaps },
        undoPayload: { previousCaps },
      };
    },
    async undo(undoPayload: { previousCaps: BudgetCaps }, ctx) {
      ctx.ports.budgetLedger.updateCaps(undoPayload.previousCaps);
    },
    goldenTests: [
      {
        name: 'update-budget-caps-reversible-roundtrip',
        verifyUndo: true,
        mockPorts: () => {
          let caps: BudgetCaps = { maxSessionTokens: 4096, maxSessionSpendSar: 10 };
          return {
            toggleStore: new AirlockToggleStore(),
            breaker: { getState: () => 'CLOSED', reset: () => 'CLOSED' },
            budgetLedger: {
              getSnapshot: () => ({ caps }),
              updateCaps: (next) => {
                caps = { ...next };
                return caps;
              },
            },
            computeStateHash: async () => hashCanonical(caps),
          };
        },
        input: { caps: { maxSessionTokens: 8192, maxSessionSpendSar: 25 } },
        expectOutput: (out) =>
          out.previousCaps.maxSessionTokens === 4096 && out.currentCaps.maxSessionTokens === 8192,
      },
    ],
  });
}

export interface CreateAirlockAdminToolsetOptions {
  readonly toggleStore: AirlockToggleStore;
  readonly breaker: AdminLoopBreakerPort;
  readonly budgetLedger: AdminBudgetLedgerPort;
  readonly dbPath?: string | undefined;
}

export interface AirlockAdminToolset<TTools = any> {
  readonly registry: ToolRegistry<TTools>;
  readonly runtime: Runtime<TTools>;
  readonly undoLedger: SqliteWalUndoLedger;
  close(): Promise<void>;
}

export async function createAirlockAdminToolset(
  options: CreateAirlockAdminToolsetOptions,
) {
  const tools = [
    createSetToggleTool(),
    createResetBreakerTool(),
    createUpdateBudgetCapsTool(),
  ] as const;
  const registry = await createRegistry({
    tools,
    requireExplicitReversibility: true,
  });
  const undoLedger = new SqliteWalUndoLedger({ dbPath: options.dbPath ?? ':memory:' });
  const ports: AirlockAdminPorts = {
    toggleStore: options.toggleStore,
    breaker: options.breaker,
    budgetLedger: options.budgetLedger,
  };
  const runtime = createRuntime({
    registry,
    undoLedger,
    ports,
    requireComputeStateHash: true,
    computeStateHash: async (input: unknown) => {
      if (input && typeof input === 'object' && 'caps' in input) {
        return hashCanonical(extractBudgetCaps(options.budgetLedger.getSnapshot()));
      }
      if (input && typeof input === 'object' && ('masterEnabled' in input || 'runtimes' in input || 'enableAll' in input || 'baseUrls' in input)) {
        return computeToggleSnapshotHash(options.toggleStore);
      }
      return hashCanonical({ state: extractBreakerState(options.breaker.getState()) });
    },
  });

  return {
    registry,
    runtime,
    undoLedger,
    async close() {
      await undoLedger.close();
    },
  };
}
