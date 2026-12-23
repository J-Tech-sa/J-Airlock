// SPDX-License-Identifier: Apache-2.0
import {
  AirlockEgressDisabledError,
  CANONICAL_EXTERNAL_RUNTIME_IDS,
  type AirlockConfig,
  type AirlockProfileId,
  type BoundaryContext,
  type CanonicalExternalRuntimeId,
  type ExternalStreamChunk,
  type ExternalToggleSnapshot,
  type ExternalToggleStateUpdate,
  type NdmoClassificationPolicy,
  type OutboundPrivacyPort,
  type PrivacyScrubMode,
  type PrivacyScrubOptions,
  type PrivacyScrubResult,
  type Role,
  type WireAliasFormat,
} from '../schema/index.js';
import {
  RunawayLoopCircuitBreaker,
  SessionBudgetLedger,
  assertNdmoEgressPolicy,
  assertNonPrcAirlockTarget,
  assertZatcaVatEgressPolicy,
} from '../policy/index.js';
import { AirlockSigmaEvaluator } from '../recorder/index.js';
import { createStackedOutboundPrivacyPort } from './privacy-stack.js';
import { routeLocalFirstWithFailover } from './router.js';
import { streamActiveExternalModel } from './router-stream.js';
import { EXTERNAL_RUNTIME_ADAPTERS, invokeMcpHttpSseRpc } from './runtime-adapters.js';
import { AirlockToggleStore } from './toggle-store.js';
import type {
  ExternalAddonPortLike,
  ExternalAddonStatusLike,
  InvokeExternalModelResult,
  McpRelayInvocationRequest,
  McpRelayInvocationResult,
  OutboundModelInvocationRequest,
  StackedPrivacyHandle,
  StreamExternalModelInput,
} from './types.js';

export interface Door1EgressAirlockOptions {
  readonly config?: Partial<AirlockConfig> | undefined;
  readonly toggleFilePath?: string | undefined;
  readonly env?: Readonly<Record<string, string | undefined>> | undefined;
  readonly extraAirgapEnvKeys?: readonly string[] | undefined;
  readonly reservedControlPorts?: ReadonlyArray<number | readonly [number, number]> | undefined;
  readonly wireAliasFormat?: WireAliasFormat | undefined;
  readonly externalPrivacyPort?: OutboundPrivacyPort | undefined;
  readonly secondaryRedactor?:
    | ((
        text: string,
        mode?: PrivacyScrubMode,
        options?: PrivacyScrubOptions,
      ) => Promise<PrivacyScrubResult> | PrivacyScrubResult)
    | undefined;
  readonly stackingMode?: 'mode1' | 'mode2' | undefined;
  readonly ndmoPolicy?: Partial<NdmoClassificationPolicy> | undefined;
  readonly budgetLedger?: SessionBudgetLedger | undefined;
  readonly loopBreaker?: RunawayLoopCircuitBreaker | undefined;
  readonly sigmaEvaluator?: AirlockSigmaEvaluator | undefined;
}

export interface Door1EgressAirlock {
  readonly profile: AirlockProfileId;
  readonly toggleStore: AirlockToggleStore;
  readonly privacyStack: StackedPrivacyHandle;
  readonly budgetLedger: SessionBudgetLedger;
  readonly loopBreaker: RunawayLoopCircuitBreaker;
  readonly sigmaEvaluator: AirlockSigmaEvaluator;
  invoke(request: OutboundModelInvocationRequest): Promise<InvokeExternalModelResult>;
  stream(input: StreamExternalModelInput): AsyncIterable<ExternalStreamChunk>;
  invokeMcpRelay(request: McpRelayInvocationRequest): Promise<McpRelayInvocationResult>;
  getStatus(): ExternalAddonStatusLike;
  close(): Promise<void>;
}

function enforceMcpRelayNdmo(
  request: McpRelayInvocationRequest,
  profile: AirlockProfileId,
  sigmaEvaluator: AirlockSigmaEvaluator,
  ndmoPolicy: Partial<NdmoClassificationPolicy> | undefined,
  defaultClassification: McpRelayInvocationRequest['ndmoClassification'],
  defaultRetentionDays: number | undefined,
) {
  try {
    return assertNdmoEgressPolicy({
      classification: request.ndmoClassification ?? defaultClassification,
      retentionDays: request.retentionDays ?? defaultRetentionDays,
      boundaryContext: request.boundaryContext ?? 'external_egress',
      profileId: profile,
      policy: ndmoPolicy,
    });
  } catch (err) {
    const errObj = err as { code?: string; status?: number } | null;
    sigmaEvaluator.emit({
      sessionId: request.sessionId ?? 'airlock-mcp-relay',
      tenantId: request.tenantId,
      actorRole: request.callerRole ?? 'user',
      airlockDoor: 'door1_egress',
      airlockProfile: profile,
      externalRuntime: 'mcp_http_sse',
      toolId: request.toolName,
      action: 'deny',
      status: 'failure',
      errorCode: errObj?.code,
      httpStatus: errObj?.status,
      wanEgressBytes: 0,
    });
    throw err;
  }
}

function buildMcpRelayNdmoUnmapped(ndmoStamp: ReturnType<typeof assertNdmoEgressPolicy>): Record<string, string> {
  const unmapped: Record<string, string> = {};
  if (ndmoStamp.classification !== undefined) unmapped['ndmo_classification'] = ndmoStamp.classification;
  if (ndmoStamp.retentionDays !== undefined) unmapped['ndmo_retention_days'] = String(ndmoStamp.retentionDays);
  return unmapped;
}

function buildDefaultRequestFields(
  options: Door1EgressAirlockOptions | undefined,
): Partial<OutboundModelInvocationRequest> {
  const cfg = options?.config;
  return {
    allowCloudEscalation: cfg?.allowCloudEscalation ?? false,
    allowPrivateNetwork: cfg?.allowPrivateNetworkGateway ?? false,
    allowPublicWan: cfg?.allowPublicWanForLocal ?? false,
    reservedControlPorts: options?.reservedControlPorts,
    ...(cfg?.ndmoClassification !== undefined ? { ndmoClassification: cfg.ndmoClassification } : {}),
    ...(cfg?.retentionDays !== undefined ? { retentionDays: cfg.retentionDays } : {}),
  };
}

export function createDoor1EgressAirlock(options?: Door1EgressAirlockOptions): Door1EgressAirlock {
  const profile: AirlockProfileId = options?.config?.profile ?? 'saudi-sme';
  const toggleStore = new AirlockToggleStore({
    filePath: options?.toggleFilePath,
    profile,
    env: options?.env,
    extraAirgapEnvKeys: options?.extraAirgapEnvKeys,
    reservedControlPorts: options?.reservedControlPorts,
    allowPrivateNetwork: options?.config?.allowPrivateNetworkGateway ?? false,
    allowPublicWan: options?.config?.allowPublicWanForLocal ?? false,
  });

  const privacyStack = createStackedOutboundPrivacyPort({
    wireAliasFormat: options?.wireAliasFormat ?? options?.config?.wireAliasFormat ?? 'short_checksummed',
    externalPort: options?.externalPrivacyPort,
    secondaryRedactor: options?.secondaryRedactor,
    stackingMode: options?.stackingMode ?? 'mode1',
    env: options?.env,
  });

  const budgetLedger = options?.budgetLedger ?? new SessionBudgetLedger(options?.config?.budgetCaps);
  const loopBreaker = options?.loopBreaker ?? new RunawayLoopCircuitBreaker();
  const sigmaEvaluator = options?.sigmaEvaluator ?? new AirlockSigmaEvaluator();
  const effectiveNdmoPolicy = options?.ndmoPolicy ?? options?.config?.ndmoPolicy;
  const defaultNdmoClassification = options?.config?.ndmoClassification;
  const defaultRetentionDays = options?.config?.retentionDays;
  const defaultRequestFields = buildDefaultRequestFields(options);

  let cumulativeWanEgressBytes = 0;

  return {
    profile,
    toggleStore,
    privacyStack,
    budgetLedger,
    loopBreaker,
    sigmaEvaluator,

    async invoke(request: OutboundModelInvocationRequest): Promise<InvokeExternalModelResult> {
      const result = await routeLocalFirstWithFailover({
        toggleStore,
        request: { ...defaultRequestFields, ...request },
        ndmoPolicy: effectiveNdmoPolicy,
        privacyStack,
        budgetLedger,
        loopBreaker,
        sigmaEvaluator,
      });
      cumulativeWanEgressBytes += result.wanEgressBytes;
      return result;
    },

    stream(input: StreamExternalModelInput): AsyncIterable<ExternalStreamChunk> {
      return streamActiveExternalModel({
        ...input,
        request: { ...defaultRequestFields, ...input.request },
        ndmoPolicy: effectiveNdmoPolicy,
        toggleStore,
        privacyStack,
        budgetLedger,
        loopBreaker,
        sigmaEvaluator,
      });
    },

    async invokeMcpRelay(request: McpRelayInvocationRequest): Promise<McpRelayInvocationResult> {
      // Precedence: 403 Non-PRC, ZATCA, and NDMO evaluate BEFORE ERR_AIRLOCK_EGRESS_DISABLED
      assertNonPrcAirlockTarget({ url: request.endpoint, provider: 'mcp_http_sse' });
      assertZatcaVatEgressPolicy({
        preserveCorporateZatcaVat: request.preserveCorporateZatcaVat,
        boundaryContext: request.boundaryContext ?? 'external_egress',
      });
      const ndmoStamp = enforceMcpRelayNdmo(
        request,
        profile,
        sigmaEvaluator,
        effectiveNdmoPolicy,
        defaultNdmoClassification,
        defaultRetentionDays,
      );
      toggleStore.assertReadyForRuntime('mcp_http_sse');

      const scrubbedArgs = request.toolArgs
        ? (
            await privacyStack.scrubOutboundPayload(request.toolArgs, {
              tenantId: request.tenantId,
              target: { url: request.endpoint, provider: 'mcp_http_sse' },
              preserveCorporateZatcaVat: request.preserveCorporateZatcaVat,
              boundaryContext: request.boundaryContext ?? 'external_egress',
            })
          ).scrubbedPayload
        : undefined;

      const res = await invokeMcpHttpSseRpc({
        reservedControlPorts: options?.reservedControlPorts,
        ...request,
        toolArgs: scrubbedArgs,
      });
      cumulativeWanEgressBytes += res.wanEgressBytes;
      const relayUnmapped = buildMcpRelayNdmoUnmapped(ndmoStamp);
      sigmaEvaluator.emit({
        sessionId: request.sessionId ?? 'airlock-mcp-relay',
        tenantId: request.tenantId,
        actorRole: request.callerRole ?? 'user',
        airlockDoor: 'door1_egress',
        airlockProfile: profile,
        externalRuntime: 'mcp_http_sse',
        toolId: request.toolName,
        action: 'allow',
        status: res.ok ? 'success' : 'failure',
        wanEgressBytes: res.wanEgressBytes,
        ...(Object.keys(relayUnmapped).length > 0 ? { unmapped: relayUnmapped } : {}),
      });
      return res;
    },

    getStatus(): ExternalAddonStatusLike {
      const snap = toggleStore.getSnapshot();
      const firstActive = CANONICAL_EXTERNAL_RUNTIME_IDS.find((id) => snap.runtimes[id] === true);
      return {
        externalPresent: true,
        enabled: toggleStore.hasActiveExternalModel(),
        provider: firstActive,
        wanEgressBytes: cumulativeWanEgressBytes,
        mcpRelayAvailable: toggleStore.isRuntimeEnabled('mcp_http_sse'),
        outboundPrivacyBound: Boolean(privacyStack.getExternalPort()),
        runtimes: snap.runtimes,
        profile,
        airgapLocked: toggleStore.isAirgapLocked(),
      };
    },

    async close(): Promise<void> {
      await privacyStack.wipeAirlockSessionRam();
      sigmaEvaluator.close();
    },
  };
}

export function createAirlockOutboundPrivacyAdapter(
  privacyStack: StackedPrivacyHandle,
): OutboundPrivacyPort {
  return {
    async scrubForOutbound(text, options) {
      const startMs = performance.now();
      const res = await privacyStack.scrubOutboundText(text, {
        tenantId: options?.tenantId,
        preserveCorporateZatcaVat: options?.preserveCorporateZatcaVat,
        boundaryContext: options?.boundaryContext,
        mode: options?.mode,
        includeCyberIndicators: options?.includeCyberIndicators,
      });
      return {
        scrubbedText: res.scrubbedText,
        totalRedactions: res.telemetry.rawBlockedCount,
        mode: options?.mode ?? 'IDE_WORKSPACE_MODE',
        latencyMs: Math.max(0, performance.now() - startMs),
        boundaryContext: options?.boundaryContext ?? 'external_egress',
      };
    },

    assertNonPrcTarget(endpointOrModel, kind) {
      if (kind === 'model') {
        assertNonPrcAirlockTarget({ model: endpointOrModel });
      } else {
        assertNonPrcAirlockTarget({ url: endpointOrModel, provider: endpointOrModel });
      }
    },

    assertZatcaVatEgressPolicy(input: {
      readonly preserveCorporateZatcaVat?: boolean | undefined;
      readonly boundaryContext: BoundaryContext;
    }) {
      assertZatcaVatEgressPolicy(input);
    },

    ...(privacyStack.getExternalPort()?.detectSpans
      ? {
          detectSpans(text, options) {
            return privacyStack.getExternalPort()!.detectSpans!(text, options);
          },
        }
      : {}),
  };
}

export function createAirlockExternalAddonAdapter(
  airlock: Door1EgressAirlock,
): ExternalAddonPortLike {
  return {
    isPresent(): boolean {
      return true;
    },

    isEnabled(): boolean {
      return airlock.toggleStore.isMasterEnabled() && airlock.toggleStore.hasActiveExternalModel();
    },

    bindOutboundPrivacy(port: OutboundPrivacyPort): void {
      airlock.privacyStack.setExternalPort(port);
    },

    getBoundOutboundPrivacy(): OutboundPrivacyPort | undefined {
      return airlock.privacyStack.getExternalPort();
    },

    getStatus(): ExternalAddonStatusLike {
      return airlock.getStatus();
    },

    listExternalProviders(): readonly CanonicalExternalRuntimeId[] {
      return Object.keys(EXTERNAL_RUNTIME_ADAPTERS) as CanonicalExternalRuntimeId[];
    },

    getToggleSnapshot(): ExternalToggleSnapshot {
      return airlock.toggleStore.getSnapshot();
    },

    setToggleState(updates: ExternalToggleStateUpdate, callerRole: Role = 'admin'): ExternalToggleSnapshot {
      return airlock.toggleStore.setToggleState(updates, callerRole);
    },

    async invokeExternalModel(request: OutboundModelInvocationRequest): Promise<InvokeExternalModelResult> {
      try {
        return await airlock.invoke(request);
      } catch (err) {
        if (err instanceof AirlockEgressDisabledError) throw err;
        throw err;
      }
    },

    async invokeMcpRelay(request: McpRelayInvocationRequest): Promise<McpRelayInvocationResult> {
      return airlock.invokeMcpRelay(request);
    },

    streamActiveExternalModel(input: StreamExternalModelInput): AsyncIterable<ExternalStreamChunk> {
      return airlock.stream(input);
    },
  };
}
