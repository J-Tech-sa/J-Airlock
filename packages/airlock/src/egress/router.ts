// SPDX-License-Identifier: Apache-2.0
import {
  AIRLOCK_ERROR_CODES,
  AirlockBudgetExceededError,
  AirlockEgressDisabledError,
  AirlockError,
  AirlockLoopTrippedError,
  normalizeExternalRuntimeId,
  type CanonicalExternalRuntimeId,
  type NdmoClassificationPolicy,
} from '../schema/index.js';
import {
  assertNdmoEgressPolicy,
  assertNonPrcAirlockTarget,
  assertZatcaVatEgressPolicy,
  type ResolvedNdmoStamp,
  type RunawayLoopCircuitBreaker,
  type SessionBudgetLedger,
} from '../policy/index.js';
import type { AirlockSigmaEvaluator } from '../recorder/index.js';
import { EXTERNAL_RUNTIME_ADAPTERS } from './runtime-adapters.js';
import {
  type CandidateSlot,
  chunksToInvokeResult,
  collectOrderedExternalCandidates,
  emitEgressTelemetry,
  isPreEgressHealthFailure,
  scrubRequestBeforeRouting,
} from './router-helpers.js';
import type { AirlockToggleStore } from './toggle-store.js';
import type {
  InvokeExternalModelResult,
  OutboundModelInvocationRequest,
  StackedPrivacyHandle,
} from './types.js';

function runPreFlightGates(
  req: OutboundModelInvocationRequest,
  runtime: CanonicalExternalRuntimeId,
  model: string,
  budgetLedger: SessionBudgetLedger | undefined,
  loopBreaker: RunawayLoopCircuitBreaker | undefined,
): boolean {
  const estInputTokens = req.estimatedPromptTokens ?? 256;
  const maxOutputTokens = req.maxTokens ?? 1024;
  const estTotal = Math.max(1, estInputTokens + maxOutputTokens);
  const usdPer1kTokens =
    req.estimatedCostUsd !== undefined ? (req.estimatedCostUsd * 1000) / estTotal : 0;

  if (loopBreaker && loopBreaker.getState() === 'OPEN') {
    loopBreaker.recordTurn({
      runtime,
      model,
      lastUserOrToolTurn: req.prompt ?? req.messages?.slice(-1) ?? '',
      pendingToolCalls: req.tools?.map((t) => ({ name: t.name })) ?? [],
    });
  }

  let reserved = false;
  if (budgetLedger) {
    budgetLedger.reservePreFlight({ estInputTokens, maxOutputTokens, usdPer1kTokens });
    reserved = true;
  }

  try {
    loopBreaker?.recordTurn({
      runtime,
      model,
      lastUserOrToolTurn: req.prompt ?? req.messages?.slice(-1) ?? '',
      pendingToolCalls: req.tools?.map((t) => ({ name: t.name })) ?? [],
    });
  } catch (err) {
    if (reserved && budgetLedger) {
      budgetLedger.reconcileFinish({ promptTokens: 0, completionTokens: 0, egressBytes: 0 });
    }
    throw err;
  }
  return reserved;
}

async function invokeSingleCandidate(
  candidate: CandidateSlot,
  req: OutboundModelInvocationRequest,
  escalationKind: 'none' | 'local_only' | 'local_to_cloud',
  deps: {
    readonly toggleStore: AirlockToggleStore;
    readonly budgetLedger?: SessionBudgetLedger | undefined;
    readonly loopBreaker?: RunawayLoopCircuitBreaker | undefined;
    readonly sigmaEvaluator?: AirlockSigmaEvaluator | undefined;
  },
): Promise<InvokeExternalModelResult> {
  const adapter = EXTERNAL_RUNTIME_ADAPTERS[candidate.runtime];
  const model = req.model ?? adapter.defaultModel;
  assertNonPrcAirlockTarget({ url: candidate.baseUrl, model, provider: candidate.runtime });

  let reserved = false;
  try {
    reserved = runPreFlightGates(req, candidate.runtime, model, deps.budgetLedger, deps.loopBreaker);
    const invoked = await adapter.invoke(
      { ...req, allowPrivateNetwork: candidate.allowPrivateNetwork },
      candidate.baseUrl,
    );
    const result = chunksToInvokeResult(
      candidate.runtime,
      model,
      invoked.chunks,
      invoked.wanEgressBytes,
      escalationKind,
      invoked.status,
    );
    if (reserved && deps.budgetLedger) {
      deps.budgetLedger.reconcileFinish({
        promptTokens: result.usage.promptTokens,
        completionTokens: result.usage.completionTokens,
        egressBytes: invoked.wanEgressBytes,
      });
    }
    deps.loopBreaker?.recordSuccess();
    emitEgressTelemetry(deps.sigmaEvaluator, {
      req,
      toggleStore: deps.toggleStore,
      runtime: candidate.runtime,
      model,
      action: 'allow',
      status: 'success',
      httpStatus: invoked.status,
      wanEgressBytes: invoked.wanEgressBytes,
      escalationKind,
    });
    return result;
  } catch (err) {
    if (reserved && deps.budgetLedger) {
      deps.budgetLedger.reconcileFinish({ promptTokens: 0, completionTokens: 0, egressBytes: 0 });
    }
    if (!(err instanceof AirlockBudgetExceededError) && !(err instanceof AirlockLoopTrippedError)) {
      deps.loopBreaker?.recordError({ statusCode: (err as { status?: number })?.status });
    }
    emitEgressTelemetry(deps.sigmaEvaluator, {
      req,
      toggleStore: deps.toggleStore,
      runtime: candidate.runtime,
      model,
      action: 'deny',
      status: 'failure',
      err,
      wanEgressBytes: 0,
      escalationKind,
    });
    throw err;
  }
}

export interface RouteLocalFirstOptions {
  readonly toggleStore: AirlockToggleStore;
  readonly request: OutboundModelInvocationRequest;
  readonly localTrunkFn?:
    | ((req: OutboundModelInvocationRequest) => Promise<InvokeExternalModelResult>)
    | undefined;
  readonly allowCloudEscalation?: boolean | undefined;
  readonly ndmoPolicy?: Partial<NdmoClassificationPolicy> | undefined;
  readonly privacyStack?: StackedPrivacyHandle | undefined;
  readonly budgetLedger?: SessionBudgetLedger | undefined;
  readonly loopBreaker?: RunawayLoopCircuitBreaker | undefined;
  readonly sigmaEvaluator?: AirlockSigmaEvaluator | undefined;
}

function assertPreRoutePolicy(
  rawReq: OutboundModelInvocationRequest,
  requestedRuntime: CanonicalExternalRuntimeId | null,
  toggleStore: AirlockToggleStore,
  sigmaEvaluator: AirlockSigmaEvaluator | undefined,
  ndmoPolicy: Partial<NdmoClassificationPolicy> | undefined,
): ResolvedNdmoStamp {
  try {
    assertNonPrcAirlockTarget({
      url: rawReq.baseUrl,
      model: rawReq.model,
      provider: requestedRuntime ?? rawReq.runtime,
    });
    assertZatcaVatEgressPolicy({
      preserveCorporateZatcaVat: rawReq.preserveCorporateZatcaVat,
      boundaryContext: rawReq.boundaryContext ?? 'external_egress',
    });
    return assertNdmoEgressPolicy({
      classification: rawReq.ndmoClassification,
      retentionDays: rawReq.retentionDays,
      boundaryContext: rawReq.boundaryContext ?? 'external_egress',
      profileId: toggleStore.getProfile(),
      policy: ndmoPolicy,
    });
  } catch (err) {
    emitEgressTelemetry(sigmaEvaluator, {
      req: rawReq,
      toggleStore,
      runtime: requestedRuntime ?? 'openai',
      model: rawReq.model ?? 'unknown',
      action: 'deny',
      status: 'failure',
      err,
      wanEgressBytes: 0,
      escalationKind: 'none',
    });
    throw err;
  }
}

export async function routeLocalFirstWithFailover(
  options: RouteLocalFirstOptions,
): Promise<InvokeExternalModelResult> {
  const { toggleStore, localTrunkFn, privacyStack, budgetLedger, loopBreaker, sigmaEvaluator } = options;
  const rawReq = options.request;
  const requestedRuntime = rawReq.runtime ? normalizeExternalRuntimeId(rawReq.runtime) : null;
  if (rawReq.runtime && !requestedRuntime) {
    throw new AirlockError(
      AIRLOCK_ERROR_CODES.EXTERNAL_URL_INVALID,
      `Unknown external runtime '${rawReq.runtime}'`,
      { status: 400, details: { runtime: rawReq.runtime, wanEgressBytes: 0 } },
    );
  }

  // Precedence invariant: 403 Non-PRC, ZATCA, and NDMO evaluate BEFORE ERR_AIRLOCK_EGRESS_DISABLED
  const ndmoStamp = assertPreRoutePolicy(rawReq, requestedRuntime, toggleStore, sigmaEvaluator, options.ndmoPolicy);
  const stampedRawReq: OutboundModelInvocationRequest =
    ndmoStamp.retentionDays !== undefined && rawReq.retentionDays === undefined
      ? { ...rawReq, retentionDays: ndmoStamp.retentionDays }
      : rawReq;

  const req = await scrubRequestBeforeRouting(stampedRawReq, privacyStack);
  const allowCloud = options.allowCloudEscalation ?? req.allowCloudEscalation ?? false;

  if (requestedRuntime && req.allowFailover === false) {
    const adapter = EXTERNAL_RUNTIME_ADAPTERS[requestedRuntime];
    const baseUrl = req.baseUrl ?? toggleStore.getBaseUrl(requestedRuntime) ?? adapter.defaultBaseUrl;
    try {
      assertNonPrcAirlockTarget({ url: baseUrl, model: req.model, provider: requestedRuntime });
      toggleStore.assertReadyForRuntime(requestedRuntime);
    } catch (err) {
      emitEgressTelemetry(sigmaEvaluator, {
        req,
        toggleStore,
        runtime: requestedRuntime,
        model: req.model ?? adapter.defaultModel,
        action: 'deny',
        status: 'failure',
        err,
        wanEgressBytes: 0,
        escalationKind: 'none',
      });
      throw err;
    }
    return invokeSingleCandidate(
      {
        runtime: requestedRuntime,
        tier: adapter.isLocalDefault ? 'local' : 'cloud',
        baseUrl,
        allowPrivateNetwork: req.allowPrivateNetwork ?? adapter.isLocalDefault,
      },
      req,
      'none',
      { toggleStore, budgetLedger, loopBreaker, sigmaEvaluator },
    );
  }

  let attemptedLocalFailure = false;
  let lastHealthError: unknown;
  if (localTrunkFn) {
    try {
      const localRes = await localTrunkFn(req);
      emitEgressTelemetry(sigmaEvaluator, {
        req,
        toggleStore,
        runtime: 'local',
        model: localRes.model,
        action: 'allow',
        status: 'success',
        httpStatus: 200,
        wanEgressBytes: 0,
        escalationKind: 'none',
      });
      return localRes;
    } catch (err) {
      if (!isPreEgressHealthFailure(err)) throw err;
      attemptedLocalFailure = true;
      lastHealthError = err;
    }
  }

  let candidates = collectOrderedExternalCandidates(toggleStore, req, allowCloud);
  if (requestedRuntime && candidates.some((c) => c.runtime === requestedRuntime)) {
    const preferred = candidates.find((c) => c.runtime === requestedRuntime)!;
    candidates = [preferred, ...candidates.filter((c) => c.runtime !== requestedRuntime)];
  } else if (requestedRuntime && !localTrunkFn) {
    toggleStore.assertReadyForRuntime(requestedRuntime);
  }

  if (candidates.length === 0) {
    if (lastHealthError && toggleStore.isMasterEnabled()) throw lastHealthError;
    const disabledErr = new AirlockEgressDisabledError(
      'Door 1 external egress has no active local or allowed cloud runtimes',
      toggleStore.isAirgapLocked()
        ? AIRLOCK_ERROR_CODES.SOVEREIGN_AIRGAP_LOCKED
        : AIRLOCK_ERROR_CODES.EXTERNAL_ABSENT,
    );
    emitEgressTelemetry(sigmaEvaluator, {
      req,
      toggleStore,
      runtime: requestedRuntime ?? 'openai',
      model: req.model ?? 'unknown',
      action: 'deny',
      status: 'failure',
      err: disabledErr,
      wanEgressBytes: 0,
      escalationKind: 'none',
    });
    throw disabledErr;
  }

  for (let i = 0; i < candidates.length; i++) {
    const candidate = candidates[i]!;
    const escalationKind: 'none' | 'local_only' | 'local_to_cloud' =
      candidate.tier === 'cloud' && (attemptedLocalFailure || i > 0)
        ? 'local_to_cloud'
        : attemptedLocalFailure || i > 0
          ? 'local_only'
          : 'none';
    try {
      return await invokeSingleCandidate(candidate, req, escalationKind, {
        toggleStore,
        budgetLedger,
        loopBreaker,
        sigmaEvaluator,
      });
    } catch (err) {
      if (!isPreEgressHealthFailure(err)) throw err;
      if (candidate.tier === 'local') attemptedLocalFailure = true;
      lastHealthError = err;
    }
  }

  throw lastHealthError instanceof Error
    ? lastHealthError
    : new AirlockError(
        AIRLOCK_ERROR_CODES.EXTERNAL_RUNTIME_FAILED,
        'All enabled local-first egress candidates failed pre-egress health checks',
        { status: 503, details: { wanEgressBytes: 0 } },
      );
}
