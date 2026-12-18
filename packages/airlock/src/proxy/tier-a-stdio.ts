// SPDX-License-Identifier: Apache-2.0
import {
  InMemoryUndoLedger,
  PiiSessionVault,
  TaacError,
  ToolRegistry,
  createRegistry,
  createRuntime,
  type Role,
  type Runtime,
  type UndoLedger,
} from '@j-tech-sa/taac';
import {
  PROGRESSIVE_TOOLS,
  createMcpAdapter,
  registerMcpResources,
  toMcpTool,
  toToolAnnotations,
  type McpAdapter,
  type McpAdapterOptions,
  type McpElicitationChallenge,
} from '@j-tech-sa/taac-mcp';
import type { Server } from '@modelcontextprotocol/sdk/server/index.js';
import type { Transport } from '@modelcontextprotocol/sdk/shared/transport.js';
import type { Tool, ToolAnnotations } from '@modelcontextprotocol/sdk/types.js';
import { AIRLOCK_ERROR_CODES, type AirlockProfileId } from '../schema/index.js';
import { InMemoryAirlockTelemetrySink, type AirlockTelemetrySink } from '../recorder/index.js';
import {
  TierACompensateRegistry,
  type RegisterTierACompensationInput,
} from './compensate-registry.js';
import {
  createTierAListCompensationsTool,
  createTierARegisterCompensationTool,
  type TierACompensatePorts,
} from './compensate-tools.js';
import { AirlockTierAElicitationGuard } from './elicitation-guard.js';
import {
  buildBridgedTierATool,
  formatTierAElicitationMessage,
  type TierARiskGateHook,
  type TierAUpstreamClient,
  type TierAUpstreamTool,
} from './tier-a-bridge.js';
import { createGovernedRuntimeFacade } from './tier-a-runtime.js';

export interface TierAStdioMcpProxyOptions {
  readonly upstreamClient: TierAUpstreamClient;
  readonly tools?: readonly TierAUpstreamTool[] | undefined;
  readonly compensateRegistry?: TierACompensateRegistry | undefined;
  readonly telemetrySink?: AirlockTelemetrySink | undefined;
  readonly riskGate?: TierARiskGateHook | undefined;
  readonly undoLedger?: UndoLedger | undefined;
  readonly piiVault?: PiiSessionVault | undefined;
  readonly systemSecret?: string | Uint8Array | undefined;
  readonly mode?: 'progressive' | 'direct' | 'both' | undefined;
  readonly serverName?: string | undefined;
  readonly serverVersion?: string | undefined;
  readonly sessionId?: string | undefined;
  readonly airlockProfile?: AirlockProfileId | undefined;
  readonly defaultTenantId?: string | undefined;
  readonly defaultCallerRole?: Role | undefined;
  readonly defaultCallerId?: string | undefined;
  readonly allowUnverifiedClaimsForDev?: false | undefined;
  readonly contextFactory?: McpAdapterOptions['contextFactory'] | undefined;
  readonly enableResources?: boolean | undefined;
  readonly enableElicitation?: boolean | undefined;
  readonly onElicitConfirmation?: McpAdapterOptions['onElicitConfirmation'] | undefined;
  readonly includeOperationalTools?: boolean | undefined;
  readonly resolveCompensateHook?: TierACompensatePorts['resolveCompensateHook'] | undefined;
}

export interface TierAStdioMcpProxy {
  readonly adapter: McpAdapter;
  readonly server: Server;
  readonly runtime: Runtime<any>;
  readonly registry: ToolRegistry;
  readonly undoLedger: UndoLedger;
  readonly piiVault: PiiSessionVault;
  readonly compensateRegistry: TierACompensateRegistry;
  readonly elicitationGuard: AirlockTierAElicitationGuard;
  readonly telemetrySink: AirlockTelemetrySink;
  listMcpTools(): Tool[];
  getToolAnnotations(toolId: string): ToolAnnotations | undefined;
  registerResources(server: Server): void;
  registerCompensation(input: RegisterTierACompensationInput, verifyNow?: boolean): Promise<void>;
  syncToolReversibility(toolId: string): Promise<void>;
  connect(transport: Transport): Promise<void>;
  startStdio(): Promise<void>;
  close(): Promise<void>;
}

function resolveUpstreamToolSpecs(
  options: TierAStdioMcpProxyOptions,
): Promise<readonly TierAUpstreamTool[]> {
  if (options.tools !== undefined) {
    return Promise.resolve(options.tools);
  }
  if (typeof options.upstreamClient.listTools === 'function') {
    return Promise.resolve(options.upstreamClient.listTools());
  }
  return Promise.resolve([]);
}

async function registerInitialUpstreamTools(
  specs: readonly TierAUpstreamTool[],
  compensateRegistry: TierACompensateRegistry,
): Promise<Map<string, TierAUpstreamTool>> {
  const specsById = new Map<string, TierAUpstreamTool>();
  for (const spec of specs) {
    specsById.set(spec.id, spec);
    if (spec.compensate) {
      compensateRegistry.register({
        toolId: spec.id,
        ...(spec.compensateHookId !== undefined ? { hookId: spec.compensateHookId } : {}),
        ...(spec.compensateDescription !== undefined ? { description: spec.compensateDescription } : {}),
        verified: false,
        compensate: spec.compensate,
      });
      if (spec.verifyCompensate !== false) {
        await compensateRegistry.verify(spec.id);
      }
    }
  }
  return specsById;
}

function createElicitationHandler(params: {
  readonly getAdapter: () => McpAdapter;
  readonly getGuard: () => AirlockTierAElicitationGuard;
  readonly piiVault: PiiSessionVault;
  readonly compensateRegistry: TierACompensateRegistry;
  readonly defaultTenantId: string | undefined;
  readonly userOnElicit: McpAdapterOptions['onElicitConfirmation'];
}): (challenge: McpElicitationChallenge) => Promise<boolean> {
  const { getAdapter, getGuard, piiVault, compensateRegistry, defaultTenantId, userOnElicit } = params;
  return async (challenge: McpElicitationChallenge): Promise<boolean> => {
    const guard = getGuard();
    const adapter = getAdapter();
    const cleanChallenge = guard.scrubChallenge(challenge, piiVault, defaultTenantId);
    const rev = compensateRegistry.resolveReversibility(challenge.toolId);
    if (typeof userOnElicit === 'function') {
      const accepted = Boolean(await userOnElicit(cleanChallenge));
      guard.emitElicitationTelemetry({
        toolId: challenge.toolId,
        mutates: true,
        action: accepted ? 'elicitation_confirmed' : 'elicitation_denied',
        status: accepted ? 'ALLOWED' : 'DENIED',
        httpStatus: accepted ? 200 : 403,
        ...(accepted ? {} : { errorCode: AIRLOCK_ERROR_CODES.RBAC_DENIED }),
        reversibility: rev.reversibility,
        compensateRegistered: rev.compensateRegistered,
        compensateHookId: rev.compensateHookId,
      });
      return accepted;
    }
    const clientCaps = adapter.server.getClientCapabilities();
    if (!clientCaps?.elicitation?.form) {
      guard.emitElicitationTelemetry({
        toolId: challenge.toolId,
        mutates: true,
        action: 'elicitation_denied',
        status: 'ELICITATION_UNSUPPORTED',
        errorCode: AIRLOCK_ERROR_CODES.RBAC_DENIED,
        httpStatus: 403,
        reversibility: rev.reversibility,
        compensateRegistered: rev.compensateRegistered,
        compensateHookId: rev.compensateHookId,
      });
      throw TaacError.rbacDenied(
        `Client lacks elicitation.form capability and no onElicitConfirmation approved '${challenge.toolId}'`,
        { toolId: challenge.toolId, requiresElicitation: true },
      );
    }
    const message = formatTierAElicitationMessage(cleanChallenge, piiVault, defaultTenantId);
    const elicitRes = await adapter.server.elicitInput({
      mode: 'form',
      message,
      requestedSchema: {
        type: 'object',
        properties: {
          confirmed: {
            type: 'boolean',
            title: 'Confirm privileged action',
            description: message,
            default: false,
          },
        },
        required: ['confirmed'],
      },
    });
    const accepted = elicitRes.action === 'accept' && elicitRes.content?.confirmed === true;
    guard.emitElicitationTelemetry({
      toolId: challenge.toolId,
      mutates: true,
      action: accepted ? 'elicitation_confirmed' : 'elicitation_denied',
      status: accepted ? 'ALLOWED' : 'DENIED',
      httpStatus: accepted ? 200 : 403,
      ...(accepted ? {} : { errorCode: AIRLOCK_ERROR_CODES.RBAC_DENIED }),
      reversibility: rev.reversibility,
      compensateRegistered: rev.compensateRegistered,
      compensateHookId: rev.compensateHookId,
    });
    return accepted;
  };
}

export async function createTierAStdioMcpProxy(
  options: TierAStdioMcpProxyOptions,
): Promise<TierAStdioMcpProxy> {
  if ((options as { allowUnverifiedClaimsForDev?: boolean }).allowUnverifiedClaimsForDev === true) {
    throw TaacError.rbacDenied('allowUnverifiedClaimsForDev is strictly forbidden on Tier A Airlock proxy');
  }
  const mode = options.mode ?? 'progressive';
  const sessionId = options.sessionId ?? 'tier-a-mcp-session';
  const airlockProfile = options.airlockProfile ?? 'saudi-sme';
  const compensateRegistry = options.compensateRegistry ?? new TierACompensateRegistry();
  const telemetrySink = options.telemetrySink ?? new InMemoryAirlockTelemetrySink();
  const undoLedger = options.undoLedger ?? new InMemoryUndoLedger();
  const piiVault = options.piiVault ?? new PiiSessionVault(options.systemSecret);

  const specs = await resolveUpstreamToolSpecs(options);
  const specsById = await registerInitialUpstreamTools(specs, compensateRegistry);
  const registry = await createRegistry([]);
  if (options.includeOperationalTools !== false) {
    await registry.registerTool(createTierAListCompensationsTool());
    await registry.registerTool(createTierARegisterCompensationTool());
  }
  for (const spec of specs) {
    await registry.registerTool(buildBridgedTierATool(spec, compensateRegistry, piiVault));
  }

  const syncToolReversibility = async (toolId: string): Promise<void> => {
    const spec = specsById.get(toolId);
    if (!spec) return;
    registry.unregisterTool(toolId);
    await registry.registerTool(buildBridgedTierATool(spec, compensateRegistry, piiVault));
  };

  const baseRuntime = createRuntime({
    registry,
    undoLedger,
    piiVault,
    ...(options.systemSecret !== undefined ? { systemSecret: options.systemSecret } : {}),
    recipient: 'mcp',
    scrubUnannotatedOutputs: true,
    ports: {
      upstreamClient: options.upstreamClient,
      compensateRegistry,
      onRegistryChanged: syncToolReversibility,
      ...(options.resolveCompensateHook !== undefined
        ? { resolveCompensateHook: options.resolveCompensateHook }
        : {}),
    },
  });

  let elicitationGuard!: AirlockTierAElicitationGuard;
  const governedRuntime = createGovernedRuntimeFacade({
    baseRuntime,
    registry,
    undoLedger,
    vault: piiVault,
    compensateRegistry,
    telemetrySink,
    sessionId,
    airlockProfile,
    riskGate: options.riskGate,
    getElicitationGuard: () => elicitationGuard,
  });

  let adapter!: McpAdapter;
  const adapterOptions: McpAdapterOptions = {
    serverName: options.serverName ?? 'j-airlock-tier-a-mcp',
    serverVersion: options.serverVersion ?? '1.0.0',
    mode,
    allowUnverifiedClaimsForDev: false,
    sessionId,
    piiVault,
    enableResources: options.enableResources !== false,
    enableElicitation: options.enableElicitation !== false,
    ...(options.defaultTenantId !== undefined ? { defaultTenantId: options.defaultTenantId } : {}),
    ...(options.defaultCallerRole !== undefined ? { defaultCallerRole: options.defaultCallerRole } : {}),
    ...(options.defaultCallerId !== undefined ? { defaultCallerId: options.defaultCallerId } : {}),
    ...(options.contextFactory !== undefined ? { contextFactory: options.contextFactory } : {}),
    onElicitConfirmation: createElicitationHandler({
      getAdapter: () => adapter,
      getGuard: () => elicitationGuard,
      piiVault,
      compensateRegistry,
      defaultTenantId: options.defaultTenantId,
      userOnElicit: options.onElicitConfirmation,
    }),
  };

  adapter = createMcpAdapter(governedRuntime, adapterOptions);
  elicitationGuard = new AirlockTierAElicitationGuard({
    server: adapter.server,
    mcpOptions: adapterOptions,
    telemetrySink,
    piiVault,
    sessionId,
    airlockProfile,
    runtime: governedRuntime,
  });

  return {
    adapter,
    server: adapter.server,
    runtime: governedRuntime,
    registry,
    undoLedger,
    piiVault,
    compensateRegistry,
    elicitationGuard,
    telemetrySink,
    listMcpTools(): Tool[] {
      const domainTools = registry.listTools();
      if (mode === 'direct') return domainTools.map(toMcpTool);
      if (mode === 'both') return [...PROGRESSIVE_TOOLS, ...domainTools.map(toMcpTool)];
      return [...PROGRESSIVE_TOOLS];
    },
    getToolAnnotations(toolId: string): ToolAnnotations | undefined {
      const tool = registry.getTool(toolId);
      return tool ? toToolAnnotations(tool) : undefined;
    },
    registerResources(targetServer: Server): void {
      registerMcpResources(targetServer, governedRuntime, adapterOptions, piiVault);
    },
    async registerCompensation(input: RegisterTierACompensationInput, verifyNow = true): Promise<void> {
      compensateRegistry.register(input);
      if (verifyNow) await compensateRegistry.verify(input.toolId);
      await syncToolReversibility(input.toolId);
    },
    syncToolReversibility,
    connect: (transport: Transport) => adapter.connect(transport),
    startStdio: () => adapter.startStdio(),
    async close(): Promise<void> {
      await adapter.close();
      await options.upstreamClient.close?.();
    },
  };
}
