// SPDX-License-Identifier: Apache-2.0
import {
  normalizeExternalRuntimeId,
  type ExternalStreamChunk,
  type NdmoClassificationPolicy,
} from '../schema/index.js';
import {
  assertNdmoEgressPolicy,
  type RunawayLoopCircuitBreaker,
  type SessionBudgetLedger,
} from '../policy/index.js';
import type { AirlockSigmaEvaluator } from '../recorder/index.js';
import { routeLocalFirstWithFailover } from './router.js';
import { emitEgressTelemetry } from './router-helpers.js';
import type { AirlockToggleStore } from './toggle-store.js';
import type {
  OutboundChatMessage,
  OutboundModelInvocationRequest,
  StackedPrivacyHandle,
  StreamExternalModelInput,
} from './types.js';

export interface StreamActiveExternalModelOptions extends StreamExternalModelInput {
  readonly toggleStore: AirlockToggleStore;
  readonly privacyStack: StackedPrivacyHandle;
  readonly ndmoPolicy?: Partial<NdmoClassificationPolicy> | undefined;
  readonly budgetLedger?: SessionBudgetLedger | undefined;
  readonly loopBreaker?: RunawayLoopCircuitBreaker | undefined;
  readonly sigmaEvaluator?: AirlockSigmaEvaluator | undefined;
}

interface BufferedToolCall {
  readonly id: string;
  readonly name: string;
  readonly chunks: string[];
}

function parseBufferedToolArguments(rawJson: string): unknown {
  if (!rawJson.trim()) return {};
  try {
    return JSON.parse(rawJson);
  } catch {
    return rawJson;
  }
}

async function executeBufferedToolCallsInRam(
  pendingCalls: readonly { readonly id: string; readonly name: string; readonly argumentsJson: string }[],
  localToolExecutor: NonNullable<StreamExternalModelInput['localToolExecutor']>,
  privacyStack: StackedPrivacyHandle,
  tenantId: string | undefined,
): Promise<OutboundChatMessage[]> {
  const toolMessages: OutboundChatMessage[] = [];
  for (const call of pendingCalls) {
    const parsedArgs = parseBufferedToolArguments(call.argumentsJson);
    const ramArgs = privacyStack.detokenizeInboundInRam(parsedArgs, { tenantId, strict: true });

    let toolResultPayload: unknown;
    try {
      toolResultPayload = await localToolExecutor({ id: call.id, name: call.name, args: ramArgs });
    } catch (toolErr) {
      const rawErrMsg = toolErr instanceof Error ? toolErr.message : String(toolErr);
      const scrubbedErr = await privacyStack.scrubOutboundText(rawErrMsg, { tenantId });
      toolResultPayload = { error: scrubbedErr.scrubbedText };
    }

    const scrubbedOut = await privacyStack.scrubOutboundPayload(toolResultPayload, { tenantId });
    toolMessages.push({
      role: 'tool',
      toolCallId: call.id,
      toolName: call.name,
      content:
        typeof scrubbedOut.scrubbedPayload === 'string'
          ? scrubbedOut.scrubbedPayload
          : JSON.stringify(scrubbedOut.scrubbedPayload),
    });
  }
  return toolMessages;
}

function assertStreamNdmoPolicy(
  baseReq: OutboundModelInvocationRequest,
  toggleStore: AirlockToggleStore,
  sigmaEvaluator: AirlockSigmaEvaluator | undefined,
  ndmoPolicy: Partial<NdmoClassificationPolicy> | undefined,
): OutboundModelInvocationRequest {
  const requestedRuntime = baseReq.runtime ? normalizeExternalRuntimeId(baseReq.runtime) : null;
  try {
    // Precedence invariant: 403 NDMO fires BEFORE vault minting/scrubbing and BEFORE 503
    const ndmoStamp = assertNdmoEgressPolicy({
      classification: baseReq.ndmoClassification,
      retentionDays: baseReq.retentionDays,
      boundaryContext: baseReq.boundaryContext ?? 'external_egress',
      profileId: toggleStore.getProfile(),
      policy: ndmoPolicy,
    });
    return ndmoStamp.retentionDays !== undefined && baseReq.retentionDays === undefined
      ? { ...baseReq, retentionDays: ndmoStamp.retentionDays }
      : baseReq;
  } catch (err) {
    emitEgressTelemetry(sigmaEvaluator, {
      req: baseReq,
      toggleStore,
      runtime: requestedRuntime ?? 'openai',
      model: baseReq.model ?? 'unknown',
      action: 'deny',
      status: 'failure',
      err,
      wanEgressBytes: 0,
      escalationKind: 'none',
    });
    throw err;
  }
}

export async function* streamActiveExternalModel(
  options: StreamActiveExternalModelOptions,
): AsyncGenerator<ExternalStreamChunk, void, void> {
  const { toggleStore, privacyStack, budgetLedger, loopBreaker, sigmaEvaluator } = options;
  const maxTurns = options.maxToolTurns ?? 4;
  const baseReq = options.request;
  const stampedReq = assertStreamNdmoPolicy(baseReq, toggleStore, sigmaEvaluator, options.ndmoPolicy);

  const toolArgsBuffer = new Map<string, BufferedToolCall>();
  const initialMessages: OutboundChatMessage[] = baseReq.messages
    ? [...baseReq.messages]
    : baseReq.prompt !== undefined
      ? [{ role: 'user', content: baseReq.prompt }]
      : [];

  const scrubbedInit = await privacyStack.scrubOutboundPayload(initialMessages, {
    tenantId: baseReq.tenantId,
    target: { url: baseReq.baseUrl, model: baseReq.model, provider: baseReq.runtime },
    preserveCorporateZatcaVat: baseReq.preserveCorporateZatcaVat,
    boundaryContext: baseReq.boundaryContext ?? 'external_egress',
    mode: baseReq.privacyMode,
  });
  const scrubbedSystem =
    baseReq.systemPrompt !== undefined
      ? (
          await privacyStack.scrubOutboundText(baseReq.systemPrompt, {
            tenantId: baseReq.tenantId,
            preserveCorporateZatcaVat: baseReq.preserveCorporateZatcaVat,
            boundaryContext: baseReq.boundaryContext ?? 'external_egress',
            mode: baseReq.privacyMode,
          })
        ).scrubbedText
      : undefined;

  const cloudTurns: OutboundChatMessage[] = [...scrubbedInit.scrubbedPayload];
  let totalWanEgressBytes = 0;

  try {
    for (let turn = 0; turn < maxTurns; turn++) {
      toolArgsBuffer.clear();
      const turnReq: OutboundModelInvocationRequest = {
        ...stampedReq,
        stream: true,
        prompt: undefined,
        systemPrompt: scrubbedSystem,
        messages: cloudTurns,
      };
      const result = await routeLocalFirstWithFailover({
        toggleStore,
        request: turnReq,
        localTrunkFn: options.localTrunkFn,
        allowCloudEscalation: stampedReq.allowCloudEscalation,
        ndmoPolicy: options.ndmoPolicy,
        privacyStack: undefined,
        budgetLedger,
        loopBreaker,
        sigmaEvaluator,
      });
      totalWanEgressBytes += result.wanEgressBytes;

      const assistantTextParts: string[] = [];
      for (const chunk of result.chunks) {
        if (chunk.type === 'toolcall_delta') {
          const id = chunk.toolCallId ?? `call_${toolArgsBuffer.size}`;
          const name = chunk.toolName ?? 'unknown_tool';
          let entry = toolArgsBuffer.get(id);
          if (!entry) {
            entry = { id, name, chunks: [] };
            toolArgsBuffer.set(id, entry);
          }
          if (chunk.argsDelta) entry.chunks.push(chunk.argsDelta);
        } else if (chunk.type === 'text_delta' && chunk.text) {
          assistantTextParts.push(chunk.text);
          if (options.onHumanTextDelta) {
            const uiText = options.detokenizeForLocalUi
              ? privacyStack.detokenizeInboundInRam(chunk.text, {
                  tenantId: baseReq.tenantId,
                  strict: false,
                })
              : privacyStack.projectForHuman(chunk.text, { tenantId: baseReq.tenantId });
            await options.onHumanTextDelta(uiText);
          }
        }
        yield chunk;
      }

      if (toolArgsBuffer.size === 0 || !options.localToolExecutor) break;

      const pendingCalls = Array.from(toolArgsBuffer.values()).map((entry) => ({
        id: entry.id,
        name: entry.name,
        argumentsJson: entry.chunks.join(''),
      }));
      for (const entry of toolArgsBuffer.values()) entry.chunks.length = 0;
      toolArgsBuffer.clear();

      cloudTurns.push({ role: 'assistant', content: assistantTextParts.join(''), toolCalls: pendingCalls });
      const toolMsgs = await executeBufferedToolCallsInRam(
        pendingCalls,
        options.localToolExecutor,
        privacyStack,
        baseReq.tenantId,
      );
      cloudTurns.push(...toolMsgs);
    }
  } finally {
    for (const entry of toolArgsBuffer.values()) entry.chunks.length = 0;
    toolArgsBuffer.clear();
    cloudTurns.length = 0;

    if (options.wipeOnFinally !== false) {
      await privacyStack.wipeAirlockSessionRam();
      sigmaEvaluator?.emit({
        sessionId: baseReq.sessionId ?? 'airlock-session',
        tenantId: baseReq.tenantId,
        actorRole: baseReq.callerRole ?? 'user',
        airlockDoor: 'door1_egress',
        airlockProfile: toggleStore.getProfile(),
        action: 'wipe_session_ram',
        status: 'success',
        wanEgressBytes: totalWanEgressBytes,
        unmapped: { pii_session_wiped: 'true' },
      });
    }
  }
}
