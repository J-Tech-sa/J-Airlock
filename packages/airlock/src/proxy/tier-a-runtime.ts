// SPDX-License-Identifier: Apache-2.0
import {
  PiiSessionVault,
  TaacError,
  ToolRegistry,
  type DryRunOptions,
  type ExecutionOptions,
  type ExecutionReceipt,
  type ExtendedToolContext,
  type Runtime,
  type ToolDefinition,
  type UndoLedger,
  type UndoOptions,
} from '@j-tech-sa/taac';
import { AIRLOCK_ERROR_CODES, type AirlockProfileId } from '../schema/index.js';
import type { AirlockTelemetrySink } from '../recorder/index.js';
import type { TierACompensateRegistry } from './compensate-registry.js';
import type { AirlockTierAElicitationGuard } from './elicitation-guard.js';
import { emitTierATelemetry, scrubTierAValue, type TierARiskGateHook } from './tier-a-bridge.js';

export interface GovernedRuntimeFacadeParams {
  readonly baseRuntime: Runtime<any>;
  readonly registry: ToolRegistry;
  readonly undoLedger: UndoLedger;
  readonly vault: PiiSessionVault;
  readonly compensateRegistry: TierACompensateRegistry;
  readonly telemetrySink: AirlockTelemetrySink;
  readonly sessionId: string;
  readonly airlockProfile: AirlockProfileId;
  readonly riskGate: TierARiskGateHook | undefined;
  readonly getElicitationGuard: () => AirlockTierAElicitationGuard;
}

async function evaluateRiskGateForCall(params: {
  readonly riskGate: TierARiskGateHook | undefined;
  readonly tool: ToolDefinition | undefined;
  readonly toolId: string;
  readonly mutates: boolean;
  readonly input: unknown;
  readonly context: ExtendedToolContext;
  readonly vault: PiiSessionVault;
  readonly baseRuntime: Runtime<any>;
  readonly guard: AirlockTierAElicitationGuard;
  readonly reversibility: 'reversible' | 'irreversible';
  readonly compensateRegistered: boolean;
  readonly compensateHookId: string | null;
}): Promise<{ readonly action?: 'allow' | 'stepUp' | 'deny' | undefined; readonly reasonCode?: string | undefined }> {
  if (!params.riskGate || !params.tool) return {};
  const safeGateInput = (scrubTierAValue(params.input ?? {}, params.vault, params.context.tenantId) ??
    {}) as Record<string, unknown>;
  const gateRes = await params.riskGate({
    toolId: params.toolId,
    mutates: params.mutates,
    input: safeGateInput,
    context: params.context,
  });
  if (gateRes.action === 'deny') {
    throw TaacError.rbacDenied(`RiskGate denied '${params.toolId}' (${gateRes.reasonCode})`, {
      reasonCode: gateRes.reasonCode,
    });
  }
  if (gateRes.action === 'stepUp' && params.context.stepUpConfirmed !== true) {
    await params.guard.confirm({
      tool: {
        ...params.tool,
        policy: {
          ...params.tool.policy,
          requiresStepUp: true,
          stepUpReason: `RiskGate escalated '${params.toolId}' (${gateRes.reasonCode})`,
        },
      },
      context: { ...params.context, recipient: params.context.recipient ?? 'mcp' },
      sanitizedInput: safeGateInput,
      signal: params.context.signal,
      piiVault: params.vault,
      runtime: params.baseRuntime,
      reversibility: params.reversibility,
      compensateRegistered: params.compensateRegistered,
      compensateHookId: params.compensateHookId,
    });
    params.context.stepUpConfirmed = true;
  }
  return { action: gateRes.action, reasonCode: gateRes.reasonCode };
}

async function runGovernedExecute(
  facadeParams: GovernedRuntimeFacadeParams,
  toolOrId: string | ToolDefinition,
  context: ExtendedToolContext,
  input: unknown,
  overrideOptions?: ExecutionOptions,
): Promise<ExecutionReceipt<any>> {
  const {
    baseRuntime,
    registry,
    vault,
    compensateRegistry,
    telemetrySink,
    sessionId,
    airlockProfile,
    riskGate,
    getElicitationGuard,
  } = facadeParams;
  const tool = typeof toolOrId === 'string' ? registry.getTool(toolOrId) : toolOrId;
  const toolId = tool?.id ?? (typeof toolOrId === 'string' ? toolOrId : 'unknown');
  const mutates = Boolean(tool?.mutates);
  const rev = mutates ? compensateRegistry.resolveReversibility(toolId) : undefined;
  const reversibility = rev?.reversibility ?? 'irreversible';
  const compensateRegistered = Boolean(rev?.compensateRegistered);
  const compensateHookId = rev?.compensateHookId ?? null;
  const activeSessionId = context.sessionId ?? sessionId;
  let gateMeta: { readonly action?: 'allow' | 'stepUp' | 'deny' | undefined; readonly reasonCode?: string | undefined } =
    {};

  try {
    if (context.signal?.aborted) {
      throw TaacError.aborted(`Tool '${toolId}' cancelled before execution`);
    }
    gateMeta = await evaluateRiskGateForCall({
      riskGate,
      tool,
      toolId,
      mutates,
      input,
      context,
      vault,
      baseRuntime,
      guard: getElicitationGuard(),
      reversibility,
      compensateRegistered,
      compensateHookId,
    });
    const receipt = await baseRuntime.execute(
      toolOrId as string,
      context,
      input as Record<string, unknown>,
      overrideOptions,
    );
    emitTierATelemetry({
      sink: telemetrySink,
      sessionId: activeSessionId,
      airlockProfile,
      toolId,
      mutates,
      vault,
      tenantId: context.tenantId,
      callerRole: context.callerRole,
      action: 'execute',
      status: 'ALLOWED',
      argsPayload: input,
      httpStatus: 200,
      reversibility,
      compensateRegistered,
      compensateHookId,
      undoToken: receipt.undoToken ?? null,
      undoLedgerStatus: receipt.undoToken ? 'ACTIVE' : 'NONE',
      gateAction: gateMeta.action,
      gateReasonCode: gateMeta.reasonCode,
    });
    return receipt;
  } catch (err) {
    const code = err instanceof TaacError ? err.code : AIRLOCK_ERROR_CODES.EXTERNAL_RUNTIME_FAILED;
    const status = err instanceof TaacError ? err.statusCode : 500;
    emitTierATelemetry({
      sink: telemetrySink,
      sessionId: activeSessionId,
      airlockProfile,
      toolId,
      mutates,
      vault,
      tenantId: context.tenantId,
      callerRole: context.callerRole,
      action: status === 499 ? 'aborted' : 'denied',
      status: status === 499 ? 'ABORTED' : 'ERROR',
      argsPayload: input,
      errorCode: code,
      httpStatus: status,
      reversibility,
      compensateRegistered,
      compensateHookId,
      undoToken: null,
      undoLedgerStatus: 'NONE',
      gateAction: gateMeta.action,
      gateReasonCode: gateMeta.reasonCode,
    });
    throw err;
  }
}

async function runGovernedUndo(
  facadeParams: GovernedRuntimeFacadeParams,
  undoToken: string,
  overrideOptions?: Partial<UndoOptions> | Partial<ExtendedToolContext>,
): Promise<void> {
  const { baseRuntime, undoLedger, vault, compensateRegistry, telemetrySink, sessionId, airlockProfile } =
    facadeParams;
  const rec = await undoLedger.getUndoRecord(undoToken);
  const toolId = rec?.toolId ?? 'unknown';
  const rev = compensateRegistry.resolveReversibility(toolId);
  const tenantId =
    (overrideOptions && 'context' in overrideOptions ? overrideOptions.context?.tenantId : undefined) ??
    rec?.tenantId ??
    'default';
  const callerRole =
    (overrideOptions && 'context' in overrideOptions ? overrideOptions.context?.callerRole : undefined) ??
    'team';
  try {
    await baseRuntime.undo(undoToken, overrideOptions);
    emitTierATelemetry({
      sink: telemetrySink,
      sessionId,
      airlockProfile,
      toolId,
      mutates: true,
      vault,
      tenantId,
      callerRole,
      action: 'undo',
      status: 'UNDONE',
      httpStatus: 200,
      reversibility: rev.reversibility,
      compensateRegistered: rev.compensateRegistered,
      compensateHookId: rev.compensateHookId,
      undoToken,
      undoLedgerStatus: 'UNDONE',
    });
  } catch (err) {
    const code = err instanceof TaacError ? err.code : AIRLOCK_ERROR_CODES.COMPENSATION_FAILED;
    const status = err instanceof TaacError ? err.statusCode : 500;
    emitTierATelemetry({
      sink: telemetrySink,
      sessionId,
      airlockProfile,
      toolId,
      mutates: true,
      vault,
      tenantId,
      callerRole,
      action: 'undo',
      status: 'COMPENSATION_FAILED',
      errorCode: code,
      httpStatus: status,
      reversibility: rev.reversibility,
      compensateRegistered: rev.compensateRegistered,
      compensateHookId: rev.compensateHookId,
      undoToken,
      undoLedgerStatus: 'COMPENSATION_FAILED',
    });
    throw err;
  }
}

export function createGovernedRuntimeFacade(params: GovernedRuntimeFacadeParams): Runtime<any> {
  return Object.create(params.baseRuntime, {
    execute: {
      value: (toolOrId: string | ToolDefinition, context: ExtendedToolContext, input: unknown, opts?: ExecutionOptions) =>
        runGovernedExecute(params, toolOrId, context, input, opts),
      enumerable: true,
    },
    dryRun: {
      value: (toolOrId: string | ToolDefinition, context: ExtendedToolContext, input: unknown, opts?: DryRunOptions) =>
        params.baseRuntime.dryRun(toolOrId as string, context, input as Record<string, unknown>, opts),
      enumerable: true,
    },
    undo: {
      value: (undoToken: string, opts?: Partial<UndoOptions> | Partial<ExtendedToolContext>) =>
        runGovernedUndo(params, undoToken, opts),
      enumerable: true,
    },
  }) as Runtime<any>;
}
