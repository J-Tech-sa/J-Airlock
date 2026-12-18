// SPDX-License-Identifier: Apache-2.0
import {
  PiiSessionVault,
  TaacError,
  checkRbac,
  scrubForLedger,
  scrubFreeTextPii,
  type DryRunReceipt,
  type Runtime,
  type ToolDefinition,
} from '@j-tech-sa/taac';
import {
  maybeElicitLaw4Confirmation,
  type McpAdapterOptions,
  type McpElicitationChallenge,
  type McpResolvedContext,
} from '@j-tech-sa/taac-mcp';
import type { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { AIRLOCK_ERROR_CODES, type AirlockProfileId } from '../schema/index.js';
import type { AirlockTelemetrySink } from '../recorder/index.js';

export interface AirlockTierAElicitationGuardOptions {
  readonly server: Server;
  readonly mcpOptions?: McpAdapterOptions | undefined;
  readonly telemetrySink?: AirlockTelemetrySink | undefined;
  readonly piiVault?: PiiSessionVault | undefined;
  readonly sessionId?: string | undefined;
  readonly airlockProfile?: AirlockProfileId | undefined;
  readonly runtime?: Runtime<any> | undefined;
}

export interface TierAElicitationConfirmParams {
  readonly tool: ToolDefinition;
  readonly context: McpResolvedContext;
  readonly sanitizedInput?: unknown;
  readonly signal?: AbortSignal | undefined;
  readonly piiVault?: PiiSessionVault | undefined;
  readonly runtime?: Runtime<any> | undefined;
  readonly relatedRequestId?: string | number | undefined;
  readonly dryRunReceipt?: DryRunReceipt | undefined;
  readonly onElicitConfirmation?: McpAdapterOptions['onElicitConfirmation'] | undefined;
  readonly reversibility?: 'reversible' | 'irreversible' | undefined;
  readonly compensateRegistered?: boolean | undefined;
  readonly compensateHookId?: string | null | undefined;
}

function scrubPromptText(text: string, vault: PiiSessionVault, tenantId: string | undefined): string {
  const ledgerSafe = String(scrubForLedger(text, vault, undefined, tenantId));
  return scrubFreeTextPii(ledgerSafe, vault, 'mcp', tenantId);
}

function scrubToolPromptMetadata(
  tool: ToolDefinition,
  vault: PiiSessionVault,
  tenantId: string | undefined,
): ToolDefinition {
  const rawStepUpReason = tool.policy?.stepUpReason;
  const rawPolicyIrrev = tool.policy?.irreversibleReason;
  const rawTopIrrev = tool.irreversibleReason;
  return {
    ...tool,
    summary: scrubPromptText(tool.summary, vault, tenantId),
    ...(typeof rawTopIrrev === 'string'
      ? { irreversibleReason: scrubPromptText(rawTopIrrev, vault, tenantId) }
      : {}),
    policy: {
      ...tool.policy,
      ...(typeof rawStepUpReason === 'string'
        ? { stepUpReason: scrubPromptText(rawStepUpReason, vault, tenantId) }
        : {}),
      ...(typeof rawPolicyIrrev === 'string'
        ? { irreversibleReason: scrubPromptText(rawPolicyIrrev, vault, tenantId) }
        : {}),
    },
  };
}

function scrubDryRunPromptMetadata(
  receipt: DryRunReceipt | undefined,
  vault: PiiSessionVault,
  tenantId: string | undefined,
): DryRunReceipt | undefined {
  if (!receipt) return undefined;
  return {
    ...receipt,
    ...(typeof receipt.summary === 'string'
      ? { summary: scrubPromptText(receipt.summary, vault, tenantId) }
      : {}),
    ...(typeof receipt.stepUpReason === 'string'
      ? { stepUpReason: scrubPromptText(receipt.stepUpReason, vault, tenantId) }
      : {}),
    ...(typeof receipt.irreversibleReason === 'string'
      ? { irreversibleReason: scrubPromptText(receipt.irreversibleReason, vault, tenantId) }
      : {}),
    ...(receipt.blastRadius !== undefined
      ? {
          blastRadius: {
            ...receipt.blastRadius,
            ...(typeof receipt.blastRadius.summary === 'string'
              ? { summary: scrubPromptText(receipt.blastRadius.summary, vault, tenantId) }
              : {}),
          },
        }
      : {}),
  };
}

async function raceWithAbortSignal<T>(promise: Promise<T>, signal: AbortSignal | undefined): Promise<T> {
  if (!signal) return await promise;
  if (signal.aborted) {
    throw TaacError.aborted('Tool confirmation cancelled before elicitation');
  }
  return await new Promise<T>((resolve, reject) => {
    const onAbort = (): void => {
      reject(TaacError.aborted('Tool confirmation cancelled during elicitation'));
    };
    signal.addEventListener('abort', onAbort, { once: true });
    promise.then(
      (val) => {
        signal.removeEventListener('abort', onAbort);
        resolve(val);
      },
      (err) => {
        signal.removeEventListener('abort', onAbort);
        reject(err);
      },
    );
  });
}

export class AirlockTierAElicitationGuard {
  private readonly server: Server;
  private readonly mcpOptions: McpAdapterOptions | undefined;
  private readonly telemetrySink: AirlockTelemetrySink | undefined;
  private readonly piiVault: PiiSessionVault;
  private readonly sessionId: string;
  private readonly airlockProfile: AirlockProfileId;
  private readonly runtime: Runtime<any> | undefined;

  constructor(options: AirlockTierAElicitationGuardOptions) {
    this.server = options.server;
    this.mcpOptions = options.mcpOptions;
    this.telemetrySink = options.telemetrySink;
    this.piiVault = options.piiVault ?? options.runtime?.piiVault ?? new PiiSessionVault();
    this.sessionId = options.sessionId ?? options.mcpOptions?.sessionId ?? 'tier-a-mcp-session';
    this.airlockProfile = options.airlockProfile ?? 'saudi-sme';
    this.runtime = options.runtime;
  }

  scrubChallenge(
    challenge: McpElicitationChallenge,
    vault: PiiSessionVault = this.piiVault,
    tenantId?: string,
  ): McpElicitationChallenge {
    return {
      ...challenge,
      summary: scrubPromptText(challenge.summary, vault, tenantId),
      ...(typeof challenge.stepUpReason === 'string'
        ? { stepUpReason: scrubPromptText(challenge.stepUpReason, vault, tenantId) }
        : {}),
      ...(typeof challenge.irreversibleReason === 'string'
        ? { irreversibleReason: scrubPromptText(challenge.irreversibleReason, vault, tenantId) }
        : {}),
      ...(challenge.blastRadius !== undefined
        ? {
            blastRadius: {
              ...challenge.blastRadius,
              ...(typeof challenge.blastRadius.summary === 'string'
                ? { summary: scrubPromptText(challenge.blastRadius.summary, vault, tenantId) }
                : {}),
            },
          }
        : {}),
    };
  }

  emitElicitationTelemetry(params: {
    readonly toolId: string;
    readonly mutates: boolean;
    readonly callerRole?: McpResolvedContext['callerRole'] | undefined;
    readonly tenantId?: string | undefined;
    readonly sessionId?: string | undefined;
    readonly action: string;
    readonly status: string;
    readonly errorCode?: string | undefined;
    readonly httpStatus?: number | undefined;
    readonly reversibility?: 'reversible' | 'irreversible' | undefined;
    readonly compensateRegistered?: boolean | undefined;
    readonly compensateHookId?: string | null | undefined;
  }): void {
    if (!this.telemetrySink) return;
    const reversibility = params.reversibility ?? 'irreversible';
    const compensateRegistered = Boolean(params.compensateRegistered);
    const effectiveReversible = compensateRegistered && reversibility === 'reversible';
    this.telemetrySink.emit({
      sessionId: params.sessionId ?? this.sessionId,
      tenantId: params.tenantId ?? 'default',
      ...(params.callerRole !== undefined ? { actorRole: params.callerRole } : {}),
      airlockDoor: 'door2_mcp',
      airlockProfile: this.airlockProfile,
      toolId: params.toolId,
      action: params.action,
      status: params.status,
      ...(params.errorCode !== undefined ? { errorCode: params.errorCode } : {}),
      ...(params.httpStatus !== undefined ? { httpStatus: params.httpStatus } : {}),
      unmapped: {
        airlock_tier: 'tier_a_mcp',
        mcp_transport: 'stdio',
        tool_mutates: params.mutates ? 'true' : 'false',
        tool_reversibility: effectiveReversible ? 'reversible' : 'irreversible',
        tool_compensate_registered: compensateRegistered ? 'true' : 'false',
        undo_ledger_status: 'NONE',
      },
      reversibilityReceipt: {
        tier: 'tier_a_mcp',
        reversibility: effectiveReversible ? 'reversible' : 'irreversible',
        reversible: effectiveReversible,
        compensateRegistered,
        compensateHookId: effectiveReversible ? (params.compensateHookId ?? null) : null,
        undoToken: null,
        undoLedgerStatus: 'NONE',
      },
    });
  }

  async confirm(params: TierAElicitationConfirmParams): Promise<void> {
    const activeVault = params.piiVault ?? this.piiVault;
    const activeSignal = params.signal ?? params.context.signal;
    const activeRuntime = params.runtime ?? this.runtime;
    const tenantId = params.context.tenantId;
    const reversibility = params.reversibility ?? (typeof params.tool.undo === 'function' ? 'reversible' : 'irreversible');
    const compensateRegistered = params.compensateRegistered ?? typeof params.tool.undo === 'function';

    if (activeSignal?.aborted) {
      this.emitElicitationTelemetry({
        toolId: params.tool.id,
        mutates: params.tool.mutates,
        callerRole: params.context.callerRole,
        tenantId,
        sessionId: params.context.sessionId,
        action: 'aborted',
        status: 'ABORTED',
        errorCode: AIRLOCK_ERROR_CODES.ABORTED,
        httpStatus: 499,
        reversibility,
        compensateRegistered,
        compensateHookId: params.compensateHookId ?? null,
      });
      throw TaacError.aborted('Tool confirmation cancelled before elicitation');
    }

    const scrubbedTool = scrubToolPromptMetadata(params.tool, activeVault, tenantId);
    const scrubbedDryRun = scrubDryRunPromptMetadata(params.dryRunReceipt, activeVault, tenantId);
    const userOnElicit = params.onElicitConfirmation ?? this.mcpOptions?.onElicitConfirmation;
    const clientFormSupported = Boolean(this.server.getClientCapabilities()?.elicitation?.form);

    const rawStepUp = (scrubbedTool.policy?.requiresStepUp ??
      (scrubbedTool as { requiresStepUp?: unknown }).requiresStepUp) as unknown;
    if (!scrubbedTool.mutates && rawStepUp === undefined) {
      return;
    }

    checkRbac(params.context.callerRole, scrubbedTool);

    const failClosedUnsupported = async (): Promise<boolean> => {
      throw TaacError.rbacDenied(
        `Client lacks elicitation.form capability and no onElicitConfirmation approved '${scrubbedTool.id}'`,
        { toolId: scrubbedTool.id, requiresElicitation: true },
      );
    };

    const effectiveOnElicit =
      typeof userOnElicit === 'function'
        ? async (challenge: McpElicitationChallenge): Promise<boolean> => {
            if (activeSignal?.aborted) {
              throw TaacError.aborted('Tool confirmation cancelled before elicitation');
            }
            const cleanChallenge = this.scrubChallenge(challenge, activeVault, tenantId);
            return await raceWithAbortSignal(Promise.resolve(userOnElicit(cleanChallenge)), activeSignal);
          }
        : !clientFormSupported
          ? failClosedUnsupported
          : undefined;

    const effectiveMcpOptions: McpAdapterOptions = {
      ...(this.mcpOptions ?? {}),
      enableElicitation: true,
      ...(effectiveOnElicit !== undefined ? { onElicitConfirmation: effectiveOnElicit } : {}),
    };
    if (effectiveOnElicit === undefined) {
      delete effectiveMcpOptions.onElicitConfirmation;
    }

    try {
      await raceWithAbortSignal(
        maybeElicitLaw4Confirmation(
          this.server,
          effectiveMcpOptions,
          scrubbedTool,
          params.context,
          params.sanitizedInput,
          activeSignal,
          activeVault,
          activeRuntime,
          params.relatedRequestId,
          scrubbedDryRun,
        ),
        activeSignal,
      );
      this.emitElicitationTelemetry({
        toolId: scrubbedTool.id,
        mutates: scrubbedTool.mutates,
        callerRole: params.context.callerRole,
        tenantId,
        sessionId: params.context.sessionId,
        action: 'elicitation_confirmed',
        status: 'ALLOWED',
        httpStatus: 200,
        reversibility,
        compensateRegistered,
        compensateHookId: params.compensateHookId ?? null,
      });
    } catch (err) {
      const isAbort = err instanceof TaacError && err.code === AIRLOCK_ERROR_CODES.ABORTED;
      this.emitElicitationTelemetry({
        toolId: scrubbedTool.id,
        mutates: scrubbedTool.mutates,
        callerRole: params.context.callerRole,
        tenantId,
        sessionId: params.context.sessionId,
        action: isAbort ? 'aborted' : 'elicitation_denied',
        status: isAbort ? 'ABORTED' : 'DENIED',
        errorCode: err instanceof TaacError ? err.code : AIRLOCK_ERROR_CODES.RBAC_DENIED,
        httpStatus: err instanceof TaacError ? err.statusCode : 403,
        reversibility,
        compensateRegistered,
        compensateHookId: params.compensateHookId ?? null,
      });
      throw err;
    }
  }
}
