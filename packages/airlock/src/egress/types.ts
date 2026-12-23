// SPDX-License-Identifier: Apache-2.0
import type { PiiSessionVault } from '@j-tech-sa/taac';
import type {
  AirlockProfileId,
  BoundaryContext,
  CanonicalExternalRuntimeId,
  ExternalStreamChunk,
  ExternalToggleSnapshot,
  ExternalToggleStateUpdate,
  NdmoDataClassification,
  OutboundPrivacyPort,
  PrivacyScrubMode,
  Role,
  WireAliasFormat,
} from '../schema/index.js';
import type { DnsLookupFn, ExternalFetchTransport } from '../policy/index.js';

export type WireProtocolKind =
  | 'ollama_ndjson'
  | 'openai_sse'
  | 'gemini_sse'
  | 'anthropic_sse'
  | 'mcp_jsonrpc';

export interface OutboundToolCall {
  readonly id: string;
  readonly name: string;
  readonly argumentsJson: string;
}

export interface OutboundChatMessage {
  readonly role: 'system' | 'user' | 'assistant' | 'tool';
  readonly content: string;
  readonly toolCallId?: string | undefined;
  readonly toolName?: string | undefined;
  readonly toolCalls?: readonly OutboundToolCall[] | undefined;
}

export interface OutboundToolDefinition {
  readonly name: string;
  readonly description?: string | undefined;
  readonly parameters?: Readonly<Record<string, unknown>> | undefined;
  readonly inputSchema?: Readonly<Record<string, unknown>> | undefined;
  readonly $schema?: string | undefined;
  readonly $id?: string | undefined;
  readonly strict?: boolean | undefined;
}

export interface OutboundModelInvocationRequest {
  readonly runtime?: CanonicalExternalRuntimeId | string | undefined;
  readonly model?: string | undefined;
  readonly baseUrl?: string | undefined;
  readonly apiKey?: string | undefined;
  readonly customHeaders?: Readonly<Record<string, string>> | undefined;
  readonly messages?: readonly OutboundChatMessage[] | undefined;
  readonly prompt?: string | undefined;
  readonly systemPrompt?: string | undefined;
  readonly tools?: readonly OutboundToolDefinition[] | undefined;
  readonly maxTokens?: number | undefined;
  readonly temperature?: number | undefined;
  readonly stream?: boolean | undefined;
  readonly sessionId?: string | undefined;
  readonly tenantId?: string | undefined;
  readonly callerId?: string | undefined;
  readonly callerRole?: Role | undefined;
  readonly preserveCorporateZatcaVat?: boolean | undefined;
  readonly boundaryContext?: BoundaryContext | undefined;
  readonly ndmoClassification?: NdmoDataClassification | undefined;
  readonly retentionDays?: number | undefined;
  readonly privacyMode?: PrivacyScrubMode | undefined;
  readonly allowPrivateNetwork?: boolean | undefined;
  readonly allowPublicWan?: boolean | undefined;
  readonly requireLocalPrivate?: boolean | undefined;
  readonly reservedControlPorts?: ReadonlyArray<number | readonly [number, number]> | undefined;
  readonly allowCloudEscalation?: boolean | undefined;
  readonly allowFailover?: boolean | undefined;
  readonly estimatedPromptTokens?: number | undefined;
  readonly estimatedCostUsd?: number | undefined;
  readonly signal?: AbortSignal | undefined;
  readonly dnsLookup?: DnsLookupFn | undefined;
  readonly transport?: ExternalFetchTransport | undefined;
}

export interface ParsedExternalToolCall {
  readonly id: string;
  readonly name: string;
  readonly argumentsJson: string;
}

export interface InvokeExternalModelResult {
  readonly runtime: CanonicalExternalRuntimeId;
  readonly model: string;
  readonly text: string;
  readonly thinking?: string | undefined;
  readonly toolCalls: readonly ParsedExternalToolCall[];
  readonly usage: {
    readonly promptTokens: number;
    readonly completionTokens: number;
    readonly totalTokens: number;
  };
  readonly tokensUsed: number;
  readonly wanEgressBytes: number;
  readonly escalationKind: 'none' | 'local_only' | 'local_to_cloud';
  readonly chunks: readonly ExternalStreamChunk[];
  readonly rawStatus: number;
}

export interface McpRelayInvocationRequest {
  readonly action: 'status' | 'connect' | 'list_tools' | 'call_tool';
  readonly endpoint: string;
  readonly headers?: Readonly<Record<string, string>> | undefined;
  readonly timeoutMs?: number | undefined;
  readonly toolName?: string | undefined;
  readonly toolArgs?: Readonly<Record<string, unknown>> | undefined;
  readonly sessionId?: string | undefined;
  readonly mcpSessionId?: string | undefined;
  readonly tenantId?: string | undefined;
  readonly callerRole?: Role | undefined;
  readonly allowPrivateNetwork?: boolean | undefined;
  readonly reservedControlPorts?: ReadonlyArray<number | readonly [number, number]> | undefined;
  readonly preserveCorporateZatcaVat?: boolean | undefined;
  readonly boundaryContext?: BoundaryContext | undefined;
  readonly ndmoClassification?: NdmoDataClassification | undefined;
  readonly retentionDays?: number | undefined;
  readonly signal?: AbortSignal | undefined;
  readonly dnsLookup?: DnsLookupFn | undefined;
  readonly transport?: ExternalFetchTransport | undefined;
}

export interface McpRelayInvocationResult {
  readonly ok: boolean;
  readonly action: McpRelayInvocationRequest['action'];
  readonly endpoint: string;
  readonly connected?: boolean | undefined;
  readonly latencyMs?: number | undefined;
  readonly mcpSessionId?: string | undefined;
  readonly tools?: ReadonlyArray<Readonly<Record<string, unknown>>> | undefined;
  readonly toolResult?: Readonly<Record<string, unknown>> | undefined;
  readonly wanEgressBytes: number;
}

export interface BuiltAdapterHttpRequest {
  readonly url: string;
  readonly method: 'POST' | 'GET';
  readonly headers: Readonly<Record<string, string>>;
  readonly body: string;
  readonly allowPrivateNetwork: boolean;
  readonly requireLocalPrivate: boolean;
}

export interface ExternalRuntimeAdapter {
  readonly id: CanonicalExternalRuntimeId;
  readonly defaultBaseUrl: string;
  readonly defaultModel: string;
  readonly isLocalDefault: boolean;
  readonly wireProtocol: WireProtocolKind;
  buildRequest(request: OutboundModelInvocationRequest, overrideBaseUrl?: string): BuiltAdapterHttpRequest;
  parseResponse(
    payloadText: string,
    contentType: string,
    model: string,
  ): readonly ExternalStreamChunk[];
  invoke(
    request: OutboundModelInvocationRequest,
    overrideBaseUrl?: string,
  ): Promise<{
    readonly status: number;
    readonly contentType: string;
    readonly wanEgressBytes: number;
    readonly chunks: readonly ExternalStreamChunk[];
  }>;
}

export interface SessionRamWipeReceipt {
  readonly wiped: true;
  readonly secretAllZeroBytes: boolean;
  readonly unpinnedSessionId: string;
}

export interface StackedScrubTelemetry {
  readonly vaultMode: 'mode1' | 'mode2';
  readonly wireAliasFormat: WireAliasFormat;
  readonly tokensMinted: number;
  readonly rawBlockedCount: number;
  readonly categoriesDetected: readonly string[];
  readonly placeholderIntegrity: 'verified' | 'corrupted' | 'bypassed';
  readonly handles: readonly string[];
  readonly wireAliases: readonly string[];
}

export interface StackedPrivacyHandle {
  readonly vault: PiiSessionVault;
  readonly sessionPinId: string;
  readonly wireAliasFormat: WireAliasFormat;
  readonly stackingMode: 'mode1' | 'mode2';
  getExternalPort(): OutboundPrivacyPort | undefined;
  setExternalPort(port: OutboundPrivacyPort | undefined): void;
  scrubOutboundPayload<T>(
    payload: T,
    options?: {
      readonly schema?: unknown;
      readonly tenantId?: string | undefined;
      readonly target?: {
        readonly url?: string | undefined;
        readonly model?: string | undefined;
        readonly provider?: string | undefined;
        readonly resolvedIps?: readonly string[] | undefined;
      } | undefined;
      readonly preserveCorporateZatcaVat?: boolean | undefined;
      readonly boundaryContext?: BoundaryContext | undefined;
      readonly mode?: PrivacyScrubMode | undefined;
      readonly includeCyberIndicators?: boolean | undefined;
    },
  ): Promise<{ readonly scrubbedPayload: T; readonly telemetry: StackedScrubTelemetry }>;
  scrubOutboundText(
    text: string,
    options?: {
      readonly tenantId?: string | undefined;
      readonly preserveCorporateZatcaVat?: boolean | undefined;
      readonly boundaryContext?: BoundaryContext | undefined;
      readonly mode?: PrivacyScrubMode | undefined;
      readonly includeCyberIndicators?: boolean | undefined;
    },
  ): Promise<{ readonly scrubbedText: string; readonly telemetry: StackedScrubTelemetry }>;
  toWireValue<T>(value: T): T;
  toCanonicalValue<T>(value: T, options?: { readonly strict?: boolean | undefined }): T;
  detokenizeInboundInRam<T>(
    value: T,
    options?: { readonly tenantId?: string | undefined; readonly strict?: boolean | undefined },
  ): T;
  projectForHuman<T>(
    value: T,
    options?: { readonly schema?: unknown; readonly tenantId?: string | undefined },
  ): T;
  wipeAirlockSessionRam(): Promise<SessionRamWipeReceipt>;
}

export interface ExternalAddonStatusLike {
  readonly externalPresent: boolean;
  readonly enabled: boolean;
  readonly provider?: string | undefined;
  readonly wanEgressBytes: number;
  readonly mcpRelayAvailable?: boolean | undefined;
  readonly outboundPrivacyBound?: boolean | undefined;
  readonly runtimes?: Readonly<Record<string, boolean>> | undefined;
  readonly profile?: AirlockProfileId | undefined;
  readonly airgapLocked?: boolean | undefined;
}

export interface ExternalAddonPortLike {
  isPresent(): boolean;
  isEnabled(): boolean;
  bindOutboundPrivacy(port: OutboundPrivacyPort): void;
  getBoundOutboundPrivacy(): OutboundPrivacyPort | undefined;
  getStatus(): ExternalAddonStatusLike;
  listExternalProviders(): readonly string[];
  getToggleSnapshot(): ExternalToggleSnapshot;
  setToggleState(updates: ExternalToggleStateUpdate, callerRole?: Role): ExternalToggleSnapshot;
  invokeExternalModel(request: OutboundModelInvocationRequest): Promise<InvokeExternalModelResult>;
  invokeMcpRelay(request: McpRelayInvocationRequest): Promise<McpRelayInvocationResult>;
  streamActiveExternalModel(
    request: StreamExternalModelInput,
  ): AsyncIterable<ExternalStreamChunk>;
}

export interface StreamExternalModelInput {
  readonly request: OutboundModelInvocationRequest;
  readonly localToolExecutor?:
    | ((call: { readonly id: string; readonly name: string; readonly args: unknown }) => Promise<unknown>)
    | undefined;
  readonly localTrunkFn?:
    | ((req: OutboundModelInvocationRequest) => Promise<InvokeExternalModelResult>)
    | undefined;
  readonly maxToolTurns?: number | undefined;
  readonly onHumanTextDelta?: ((maskedOrRestoredText: string) => void | Promise<void>) | undefined;
  readonly detokenizeForLocalUi?: boolean | undefined;
  readonly wipeOnFinally?: boolean | undefined;
}
