// SPDX-License-Identifier: Apache-2.0
import {
  AIRLOCK_ERROR_CODES,
  AirlockBudgetExceededError,
  AirlockError,
  AirlockForbiddenError,
  AirlockLoopTrippedError,
  ExternalSsrfDeniedError,
  NDMO_DATA_CLASSIFICATIONS,
  NdmoClassificationDeniedError,
  PRCExternalDeniedError,
  PiiHandleCorruptedError,
  ZatcaExternalDeniedError,
  type CanonicalExternalRuntimeId,
  type ExternalStreamChunk,
} from '../schema/index.js';
import type { AirlockSigmaEvaluator } from '../recorder/index.js';
import { EXTERNAL_RUNTIME_ADAPTERS } from './runtime-adapters.js';
import type { AirlockToggleStore } from './toggle-store.js';
import type {
  InvokeExternalModelResult,
  OutboundModelInvocationRequest,
  ParsedExternalToolCall,
  StackedPrivacyHandle,
} from './types.js';

const CLOUD_FAILOVER_ORDER: readonly CanonicalExternalRuntimeId[] = [
  'openai',
  'gemini',
  'anthropic',
  'grok',
  'openai_compatible',
];

export interface CandidateSlot {
  readonly runtime: CanonicalExternalRuntimeId;
  readonly tier: 'local' | 'cloud';
  readonly baseUrl: string;
  readonly allowPrivateNetwork: boolean;
}

function isPrivateOrLoopbackHostUrl(rawUrl: string): boolean {
  try {
    const u = new URL(rawUrl);
    const h = u.hostname.replace(/^\[|\]$/g, '').toLowerCase();
    return (
      h === 'localhost' ||
      h === '127.0.0.1' ||
      h === '::1' ||
      h.startsWith('10.') ||
      h.startsWith('192.168.') ||
      /^172\.(?:1[6-9]|2\d|3[01])\./.test(h)
    );
  } catch {
    return false;
  }
}

export function isNonBypassFailoverError(err: unknown): boolean {
  if (
    err instanceof PRCExternalDeniedError ||
    err instanceof ZatcaExternalDeniedError ||
    err instanceof NdmoClassificationDeniedError ||
    err instanceof ExternalSsrfDeniedError ||
    err instanceof AirlockForbiddenError ||
    err instanceof AirlockBudgetExceededError ||
    err instanceof AirlockLoopTrippedError ||
    err instanceof PiiHandleCorruptedError
  ) {
    return true;
  }
  const status = (err as { status?: number; statusCode?: number } | null)?.status ??
    (err as { statusCode?: number } | null)?.statusCode;
  if (status === 400 || status === 403 || status === 429) return true;
  const code = (err as { code?: string } | null)?.code;
  return (
    code === AIRLOCK_ERROR_CODES.PRC_EXTERNAL_DENIED ||
    code === AIRLOCK_ERROR_CODES.ZATCA_VAT_PRESERVE_EXTERNAL_DENIED ||
    code === AIRLOCK_ERROR_CODES.NDMO_CLASSIFICATION_DENIED ||
    code === AIRLOCK_ERROR_CODES.EXTERNAL_SSRF_DENIED ||
    code === AIRLOCK_ERROR_CODES.EXTERNAL_USERINFO_BLOCKED ||
    code === AIRLOCK_ERROR_CODES.EXTERNAL_REDIRECT_BLOCKED ||
    code === AIRLOCK_ERROR_CODES.BUDGET_EXCEEDED ||
    code === AIRLOCK_ERROR_CODES.LOOP_TRIPPED ||
    code === AIRLOCK_ERROR_CODES.PII_HANDLE_CORRUPTED ||
    code === AIRLOCK_ERROR_CODES.FORBIDDEN
  );
}

export function isPreEgressHealthFailure(err: unknown): boolean {
  if (isNonBypassFailoverError(err)) return false;
  const code = (err as { code?: string } | null)?.code ?? '';
  if (
    code === 'ECONNREFUSED' ||
    code === 'ECONNRESET' ||
    code === 'ETIMEDOUT' ||
    code === 'ENOTFOUND' ||
    code === 'EHOSTUNREACH' ||
    code === 'ENETUNREACH' ||
    code === 'UND_ERR_CONNECT_TIMEOUT' ||
    code === 'ERR_LOCAL_TRUNK_UNAVAILABLE'
  ) {
    return true;
  }
  const status = (err as { status?: number } | null)?.status;
  if (status === 502 || status === 503 || status === 504) return true;
  if (err instanceof TypeError) return true;
  return err instanceof AirlockError && err.code === AIRLOCK_ERROR_CODES.EXTERNAL_RUNTIME_FAILED;
}

export function chunksToInvokeResult(
  runtime: CanonicalExternalRuntimeId,
  model: string,
  chunks: readonly ExternalStreamChunk[],
  wanEgressBytes: number,
  escalationKind: 'none' | 'local_only' | 'local_to_cloud',
  rawStatus: number,
): InvokeExternalModelResult {
  const textParts: string[] = [];
  const thinkingParts: string[] = [];
  const toolBuffers = new Map<string, { id: string; name: string; chunks: string[] }>();
  let usage = { promptTokens: 0, completionTokens: 0, totalTokens: 0 };

  for (const chunk of chunks) {
    if (chunk.type === 'text_delta' && chunk.text) textParts.push(chunk.text);
    else if (chunk.type === 'thinking_delta' && chunk.text) thinkingParts.push(chunk.text);
    else if (chunk.type === 'toolcall_delta') {
      const id = chunk.toolCallId ?? `call_${toolBuffers.size}`;
      const name = chunk.toolName ?? 'unknown_tool';
      let entry = toolBuffers.get(id);
      if (!entry) {
        entry = { id, name, chunks: [] };
        toolBuffers.set(id, entry);
      }
      if (chunk.argsDelta) entry.chunks.push(chunk.argsDelta);
    } else if (chunk.type === 'finish' && chunk.usage) {
      usage = {
        promptTokens: chunk.usage.promptTokens ?? 0,
        completionTokens: chunk.usage.completionTokens ?? 0,
        totalTokens: chunk.usage.totalTokens ?? 0,
      };
    }
  }

  const toolCalls: ParsedExternalToolCall[] = Array.from(toolBuffers.values()).map((b) => ({
    id: b.id,
    name: b.name,
    argumentsJson: b.chunks.join(''),
  }));

  return {
    runtime,
    model,
    text: textParts.join(''),
    ...(thinkingParts.length > 0 ? { thinking: thinkingParts.join('') } : {}),
    toolCalls,
    usage,
    tokensUsed: usage.totalTokens,
    wanEgressBytes,
    escalationKind,
    chunks,
    rawStatus,
  };
}

export function collectOrderedExternalCandidates(
  toggleStore: AirlockToggleStore,
  request: OutboundModelInvocationRequest,
  allowCloudEscalation: boolean,
): CandidateSlot[] {
  const candidates: CandidateSlot[] = [];
  if (!toggleStore.isMasterEnabled()) return candidates;

  const pushIfEnabled = (
    runtime: CanonicalExternalRuntimeId,
    tier: 'local' | 'cloud',
    allowPrivate: boolean,
    explicitUrl?: string,
  ): void => {
    if (!toggleStore.isRuntimeEnabled(runtime)) return;
    const baseUrl =
      explicitUrl ?? toggleStore.getBaseUrl(runtime) ?? EXTERNAL_RUNTIME_ADAPTERS[runtime].defaultBaseUrl;
    if (!baseUrl) return;
    candidates.push({ runtime, tier, baseUrl, allowPrivateNetwork: allowPrivate });
  };

  pushIfEnabled('ollama', 'local', request.allowPrivateNetwork ?? true);
  pushIfEnabled('lmstudio', 'local', request.allowPrivateNetwork ?? true);

  const compatUrl =
    toggleStore.getBaseUrl('openai_compatible') ?? EXTERNAL_RUNTIME_ADAPTERS.openai_compatible.defaultBaseUrl;
  const compatIsPrivate = request.allowPrivateNetwork === true || isPrivateOrLoopbackHostUrl(compatUrl);
  if (compatIsPrivate) pushIfEnabled('openai_compatible', 'local', true, compatUrl);

  if (allowCloudEscalation && toggleStore.getProfile() !== 'strict-airgap') {
    for (const cloudId of CLOUD_FAILOVER_ORDER) {
      if (cloudId === 'openai_compatible' && compatIsPrivate) continue;
      pushIfEnabled(cloudId, 'cloud', request.allowPrivateNetwork ?? false);
    }
  }
  return candidates;
}

export function emitEgressTelemetry(
  sigmaEvaluator: AirlockSigmaEvaluator | undefined,
  opts: {
    readonly req: OutboundModelInvocationRequest;
    readonly toggleStore: AirlockToggleStore;
    readonly runtime: CanonicalExternalRuntimeId | 'local';
    readonly model: string;
    readonly action: string;
    readonly status: string;
    readonly err?: unknown;
    readonly httpStatus?: number | undefined;
    readonly wanEgressBytes: number;
    readonly escalationKind: 'none' | 'local_only' | 'local_to_cloud';
  },
): void {
  if (!sigmaEvaluator) return;
  const errObj = opts.err as
    | {
        code?: string;
        status?: number;
        prcBlockReason?: string;
        ssrfBlockReason?: string;
        tripKind?: string;
        limitKind?: string;
      }
    | undefined;
  const code = errObj?.code;
  const isPolicyGate =
    code === AIRLOCK_ERROR_CODES.BUDGET_EXCEEDED ||
    code === AIRLOCK_ERROR_CODES.LOOP_TRIPPED ||
    code === AIRLOCK_ERROR_CODES.FORBIDDEN;
  const unmapped: Record<string, string> = {
    egress_master_enabled: String(opts.toggleStore.isMasterEnabled()),
    egress_escalation_kind: opts.escalationKind,
  };
  if (errObj?.prcBlockReason) unmapped['prc_block_reason'] = errObj.prcBlockReason;
  if (errObj?.ssrfBlockReason) unmapped['ssrf_block_reason'] = errObj.ssrfBlockReason;
  if (opts.req.preserveCorporateZatcaVat === true) unmapped['zatca_vat_preserve_requested'] = 'true';
  if (
    opts.req.ndmoClassification !== undefined &&
    (NDMO_DATA_CLASSIFICATIONS as readonly string[]).includes(opts.req.ndmoClassification)
  ) {
    unmapped['ndmo_classification'] = opts.req.ndmoClassification;
  }
  if (
    typeof opts.req.retentionDays === 'number' &&
    Number.isInteger(opts.req.retentionDays) &&
    opts.req.retentionDays >= 0 &&
    opts.req.retentionDays <= 36500
  ) {
    unmapped['ndmo_retention_days'] = String(opts.req.retentionDays);
  }
  if (errObj?.tripKind) {
    unmapped['breaker_state'] = 'OPEN';
    unmapped['breaker_trip_kind'] = errObj.tripKind;
  } else if (errObj?.limitKind) {
    unmapped['breaker_trip_kind'] = errObj.limitKind;
  }

  sigmaEvaluator.emit({
    sessionId: opts.req.sessionId ?? 'airlock-session',
    tenantId: opts.req.tenantId,
    actorRole: opts.req.callerRole ?? 'user',
    airlockDoor: isPolicyGate ? 'policy_gate' : 'door1_egress',
    airlockProfile: opts.toggleStore.getProfile(),
    externalRuntime: opts.runtime,
    modelId: opts.model,
    action: opts.action,
    status: opts.status,
    errorCode: code,
    httpStatus: opts.httpStatus ?? errObj?.status,
    wanEgressBytes: opts.wanEgressBytes,
    unmapped,
  });
}

export async function scrubRequestBeforeRouting(
  request: OutboundModelInvocationRequest,
  privacyStack: StackedPrivacyHandle | undefined,
): Promise<OutboundModelInvocationRequest> {
  if (!privacyStack) return request;
  const target = { url: request.baseUrl, model: request.model, provider: request.runtime };
  const scrubOpts = {
    tenantId: request.tenantId,
    target,
    preserveCorporateZatcaVat: request.preserveCorporateZatcaVat,
    boundaryContext: request.boundaryContext ?? 'external_egress',
    mode: request.privacyMode,
  };
  const scrubbedPrompt =
    request.prompt !== undefined
      ? (await privacyStack.scrubOutboundText(request.prompt, scrubOpts)).scrubbedText
      : undefined;
  const scrubbedSystem =
    request.systemPrompt !== undefined
      ? (await privacyStack.scrubOutboundText(request.systemPrompt, scrubOpts)).scrubbedText
      : undefined;
  const scrubbedMessages = request.messages
    ? (await privacyStack.scrubOutboundPayload(request.messages, scrubOpts)).scrubbedPayload
    : undefined;
  return { ...request, prompt: scrubbedPrompt, systemPrompt: scrubbedSystem, messages: scrubbedMessages };
}
