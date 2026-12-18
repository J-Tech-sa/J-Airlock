// SPDX-License-Identifier: Apache-2.0
import {
  PiiSessionVault,
  TaacError,
  checkRbac,
  defineTool,
  restoreTokensInRam,
  scrubForLedger,
  scrubFreeTextPii,
  z,
  type DryRunReceipt,
  type Role,
  type ToolContext,
  type ToolDefinition,
  type ToolProgressEvent,
  type UndoStatus,
} from '@j-tech-sa/taac';
import type { McpElicitationChallenge } from '@j-tech-sa/taac-mcp';
import { AIRLOCK_ERROR_CODES, type AirlockProfileId } from '../schema/index.js';
import type { AirlockTelemetrySink } from '../recorder/index.js';
import type { TierACompensateHandler, TierACompensateRegistry } from './compensate-registry.js';

z.config({ jitless: true });

export interface TierAUpstreamTool {
  readonly id: string;
  readonly version?: string | undefined;
  readonly summary: string;
  readonly summaryAr?: string | undefined;
  readonly tags?: readonly string[] | undefined;
  readonly mutates: boolean;
  readonly minRole?: Role | undefined;
  readonly riskLevel?: ('low' | 'medium' | 'high' | 'critical') | undefined;
  readonly requiresStepUp?:
    | boolean
    | ((input: Record<string, unknown>, ctx: ToolContext) => boolean | Promise<boolean>)
    | undefined;
  readonly stepUpReason?: string | undefined;
  readonly irreversibleReason?: string | undefined;
  readonly requireDryRunBeforeExecute?: boolean | undefined;
  readonly inputSchema?: z.ZodTypeAny | undefined;
  readonly outputSchema?: z.ZodTypeAny | undefined;
  readonly compensate?: TierACompensateHandler<any, any> | undefined;
  readonly compensateHookId?: string | undefined;
  readonly compensateDescription?: string | undefined;
  readonly verifyCompensate?: boolean | undefined;
  readonly goldenTestInput?: Record<string, unknown> | undefined;
  readonly goldenTestOutput?: unknown;
}

export interface TierAUpstreamClient {
  listTools?(): Promise<readonly TierAUpstreamTool[]> | readonly TierAUpstreamTool[];
  callTool(
    name: string,
    args: Record<string, unknown>,
    options?: {
      readonly signal?: AbortSignal | undefined;
      readonly reportProgress?: ((event: ToolProgressEvent) => void | Promise<void>) | undefined;
    },
  ): Promise<unknown>;
  close?(): Promise<void> | void;
}

export interface TierARiskGateDecision {
  readonly action: 'allow' | 'stepUp' | 'deny';
  readonly reasonCode: string;
  readonly recommendedEscalation?: string | undefined;
}

export type TierARiskGateHook = (params: {
  readonly toolId: string;
  readonly mutates: boolean;
  readonly input: Record<string, unknown>;
  readonly context: ToolContext;
}) => Promise<TierARiskGateDecision> | TierARiskGateDecision;

export interface TierABridgePorts {
  readonly upstreamClient: TierAUpstreamClient;
  readonly compensateRegistry: TierACompensateRegistry;
  readonly isGoldenTest?: boolean | undefined;
}

const DEFAULT_IRREVERSIBLE_REASON =
  'Opaque Tier A MCP mutating tool has no verified compensate() hook (reversible: false)';

export function scrubTierAText(text: string, vault: PiiSessionVault, tenantId?: string): string {
  const ledgerSafe = String(scrubForLedger(text, vault, undefined, tenantId));
  return scrubFreeTextPii(ledgerSafe, vault, 'mcp', tenantId);
}

export function scrubTierAValue(value: unknown, vault: PiiSessionVault, tenantId?: string): unknown {
  const ledgerSafe = scrubForLedger(value, vault, undefined, tenantId);
  if (typeof ledgerSafe === 'string') {
    return scrubFreeTextPii(ledgerSafe, vault, 'mcp', tenantId);
  }
  if (Array.isArray(ledgerSafe)) {
    return ledgerSafe.map((item) => scrubTierAValue(item, vault, tenantId));
  }
  if (ledgerSafe !== null && typeof ledgerSafe === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(ledgerSafe as Record<string, unknown>)) {
      out[k] = scrubTierAValue(v, vault, tenantId);
    }
    return out;
  }
  return ledgerSafe;
}

export function formatTierAElicitationMessage(
  challenge: McpElicitationChallenge,
  vault: PiiSessionVault,
  tenantId?: string,
): string {
  const summary = scrubTierAText(challenge.summary, vault, tenantId);
  const rawReason =
    challenge.kind === 'step_up'
      ? challenge.stepUpReason
      : challenge.irreversibleReason ?? 'cannot be undone';
  const reason = rawReason ? scrubTierAText(rawReason, vault, tenantId) : undefined;
  return challenge.kind === 'step_up'
    ? `Supervisor confirmation required for '${challenge.toolId}'${reason ? ` (${reason})` : ''}: ${summary}`
    : `Irreversible operation confirmation required for '${challenge.toolId}' (${reason ?? 'cannot be undone'}): ${summary}`;
}

async function callUpstreamWithAbort(
  client: TierAUpstreamClient,
  toolId: string,
  input: Record<string, unknown>,
  signal: AbortSignal | undefined,
  reportProgress: ((event: ToolProgressEvent) => Promise<void>) | undefined,
): Promise<unknown> {
  if (signal?.aborted) {
    throw TaacError.aborted(`Tool '${toolId}' cancelled before upstream execution`);
  }
  const callPromise = Promise.resolve(
    client.callTool(toolId, input, {
      ...(signal !== undefined ? { signal } : {}),
      ...(reportProgress !== undefined ? { reportProgress } : {}),
    }),
  );
  if (!signal) {
    return await callPromise;
  }
  return await new Promise<unknown>((resolve, reject) => {
    const onAbort = (): void => {
      reject(TaacError.aborted(`Tool '${toolId}' cancelled via AbortSignal`));
    };
    signal.addEventListener('abort', onAbort, { once: true });
    callPromise.then(
      (res) => {
        signal.removeEventListener('abort', onAbort);
        resolve(res);
      },
      (err) => {
        signal.removeEventListener('abort', onAbort);
        reject(err);
      },
    );
  });
}

export function buildBridgedTierATool(
  spec: TierAUpstreamTool,
  compensateRegistry: TierACompensateRegistry,
  vault: PiiSessionVault,
): ToolDefinition<Record<string, unknown>, unknown, TierABridgePorts> {
  const inputSchema = spec.inputSchema ?? z.object({}).catchall(z.unknown());
  const outputSchema = spec.outputSchema ?? z.unknown();
  const safeSummary = scrubTierAText(spec.summary, vault);
  const safeStepUpReason = spec.stepUpReason ? scrubTierAText(spec.stepUpReason, vault) : undefined;
  const reversibilityInfo = spec.mutates ? compensateRegistry.resolveReversibility(spec.id) : undefined;
  const isReversible = Boolean(spec.mutates && reversibilityInfo?.reversible);
  const irrevReason =
    spec.mutates && !isReversible
      ? scrubTierAText(spec.irreversibleReason ?? DEFAULT_IRREVERSIBLE_REASON, vault)
      : undefined;

  const basePolicy = {
    minRole: spec.minRole ?? (spec.mutates ? 'team' : 'user'),
    plane: 'plane-2' as const,
    ...(spec.riskLevel !== undefined ? { riskLevel: spec.riskLevel } : {}),
    ...(spec.requiresStepUp !== undefined ? { requiresStepUp: spec.requiresStepUp } : {}),
    ...(safeStepUpReason !== undefined ? { stepUpReason: safeStepUpReason } : {}),
    ...(spec.mutates
      ? {
          reversibility: isReversible ? ('reversible' as const) : ('irreversible' as const),
          requireDryRunBeforeExecute: spec.requireDryRunBeforeExecute ?? isReversible,
          ...(irrevReason !== undefined ? { irreversibleReason: irrevReason } : {}),
        }
      : {}),
  };

  const goldenInput = spec.goldenTestInput ?? {};
  const goldenOutput = spec.goldenTestOutput ?? { ok: true };

  return defineTool<Record<string, unknown>, unknown, TierABridgePorts>({
    id: spec.id,
    version: spec.version ?? '1.0.0',
    summary: safeSummary,
    ...(spec.summaryAr !== undefined ? { summaryAr: spec.summaryAr } : {}),
    ...(spec.tags !== undefined ? { tags: spec.tags } : {}),
    mutates: spec.mutates,
    policy: basePolicy,
    ...(spec.mutates
      ? {
          reversibility: isReversible ? 'reversible' : 'irreversible',
          ...(irrevReason !== undefined ? { irreversibleReason: irrevReason } : {}),
        }
      : {}),
    input: inputSchema,
    output: outputSchema,
    async dryRun(input, ctx): Promise<DryRunReceipt> {
      checkRbac(ctx.callerRole, { mutates: spec.mutates, policy: { minRole: basePolicy.minRole } });
      return {
        canExecute: true,
        preconditionStateHash: await ctx.computeStateHash(input),
        summary: safeSummary,
        ...(spec.riskLevel !== undefined ? { riskLevel: spec.riskLevel } : {}),
        reversible: !spec.mutates || isReversible,
        ...(spec.mutates
          ? {
              reversibility: isReversible ? 'reversible' : 'irreversible',
              ...(irrevReason !== undefined ? { irreversibleReason: irrevReason } : {}),
            }
          : {}),
        diff: spec.mutates ? { before: null, after: input } : null,
      };
    },
    async execute(input, ctx) {
      checkRbac(ctx.callerRole, { mutates: spec.mutates, policy: { minRole: basePolicy.minRole } });
      const scrubbedProgress = ctx.reportProgress
        ? async (event: ToolProgressEvent): Promise<void> => {
            const safeMessage =
              typeof event.message === 'string'
                ? scrubTierAText(event.message, vault, ctx.tenantId)
                : undefined;
            await ctx.reportProgress?.({
              ...event,
              ...(safeMessage !== undefined ? { message: safeMessage } : {}),
            });
          }
        : undefined;
      const rawRes = await callUpstreamWithAbort(
        ctx.ports.upstreamClient,
        spec.id,
        input,
        ctx.signal,
        scrubbedProgress,
      );
      return {
        data: rawRes,
        ...(spec.mutates && isReversible ? { undoPayload: { input, receipt: rawRes } } : {}),
      };
    },
    ...(spec.mutates && isReversible
      ? {
          async undo(undoPayload: { readonly input: Record<string, unknown>; readonly receipt: unknown }, ctx: ToolContext<TierABridgePorts>) {
            if (ctx.ports.isGoldenTest) return;
            const latest = compensateRegistry.get(spec.id);
            if (!latest || !latest.verified) {
              throw TaacError.needsUndoHandler(spec.id);
            }
            const restoredInput = restoreTokensInRam(undoPayload.input, vault, ctx.tenantId, {
              strict: false,
            }) as Record<string, unknown>;
            const restoredReceipt = restoreTokensInRam(undoPayload.receipt, vault, ctx.tenantId, {
              strict: false,
            });
            await latest.compensate(restoredInput, restoredReceipt, ctx);
          },
        }
      : {}),
    goldenTests: [
      {
        name: `boot-${spec.id}`,
        ...(spec.mutates && isReversible ? { verifyUndo: true } : {}),
        mockPorts: () => ({
          upstreamClient: { callTool: async () => goldenOutput },
          compensateRegistry,
          isGoldenTest: true,
          computeStateHash: async () => 'tier-a-boot-hash',
        }),
        input: goldenInput,
        expectOutput: (out) => out !== undefined,
      },
    ],
  });
}

export function emitTierATelemetry(params: {
  readonly sink: AirlockTelemetrySink;
  readonly sessionId: string;
  readonly airlockProfile: AirlockProfileId;
  readonly toolId: string;
  readonly mutates: boolean;
  readonly vault: PiiSessionVault;
  readonly tenantId: string;
  readonly callerRole: Role;
  readonly action: string;
  readonly status: string;
  readonly argsPayload?: unknown;
  readonly errorCode?: string | undefined;
  readonly httpStatus?: number | undefined;
  readonly reversibility: 'reversible' | 'irreversible';
  readonly compensateRegistered: boolean;
  readonly compensateHookId: string | null;
  readonly undoToken: string | null;
  readonly undoLedgerStatus: 'NONE' | UndoStatus;
  readonly gateAction?: 'allow' | 'stepUp' | 'deny' | undefined;
  readonly gateReasonCode?: string | undefined;
}): void {
  const scrubbedArgs =
    params.argsPayload !== undefined
      ? JSON.stringify(scrubTierAValue(params.argsPayload, params.vault, params.tenantId))
      : undefined;
  const effectiveReversible = params.compensateRegistered && params.reversibility === 'reversible';
  params.sink.emit({
    sessionId: params.sessionId,
    tenantId: params.tenantId,
    actorRole: params.callerRole,
    airlockDoor: 'door2_mcp',
    airlockProfile: params.airlockProfile,
    toolId: params.toolId,
    ...(scrubbedArgs !== undefined ? { toolArgumentsScrubbed: scrubbedArgs } : {}),
    action: params.action,
    status: params.status,
    ...(params.errorCode !== undefined ? { errorCode: params.errorCode } : {}),
    ...(params.httpStatus !== undefined ? { httpStatus: params.httpStatus } : {}),
    unmapped: {
      airlock_tier: 'tier_a_mcp',
      mcp_transport: 'stdio',
      tool_mutates: params.mutates ? 'true' : 'false',
      tool_reversibility: effectiveReversible ? 'reversible' : 'irreversible',
      tool_compensate_registered: params.compensateRegistered ? 'true' : 'false',
      undo_ledger_status: params.undoLedgerStatus,
      ...(params.gateAction !== undefined ? { gate_action: params.gateAction } : {}),
      ...(params.gateReasonCode !== undefined ? { gate_reason_code: params.gateReasonCode } : {}),
    },
    reversibilityReceipt: {
      tier: 'tier_a_mcp',
      reversibility: effectiveReversible ? 'reversible' : 'irreversible',
      reversible: effectiveReversible,
      compensateRegistered: params.compensateRegistered,
      compensateHookId: effectiveReversible ? params.compensateHookId : null,
      undoToken: params.undoToken,
      undoLedgerStatus: params.undoLedgerStatus,
    },
  });
}
