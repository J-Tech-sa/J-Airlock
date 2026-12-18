// SPDX-License-Identifier: Apache-2.0
import {
  AIRLOCK_ERROR_CODES,
  AirlockError,
  type CanonicalExternalRuntimeId,
  type ExternalStreamChunk,
} from '../schema/index.js';
import { assertNonPrcAirlockTarget, safeExternalFetch } from '../policy/index.js';
import { ADAPTER_SPECS, type RuntimeAdapterSpec } from './adapter-payloads.js';
import {
  parseAnthropicPayloadToChunks,
  parseGeminiPayloadToChunks,
  parseMcpJsonRpcPayload,
  parseOllamaPayloadToChunks,
  parseOpenAiPayloadToChunks,
} from './stream-parsers.js';
import type {
  ExternalRuntimeAdapter,
  McpRelayInvocationRequest,
  McpRelayInvocationResult,
} from './types.js';

function parseByProtocol(
  spec: RuntimeAdapterSpec,
  payloadText: string,
  contentType: string,
  model: string,
): readonly ExternalStreamChunk[] {
  switch (spec.wireProtocol) {
    case 'ollama_ndjson':
      return parseOllamaPayloadToChunks(payloadText, model);
    case 'openai_sse':
      return parseOpenAiPayloadToChunks(spec.id, payloadText, contentType, model);
    case 'gemini_sse':
      return parseGeminiPayloadToChunks(payloadText, contentType, model);
    case 'anthropic_sse':
      return parseAnthropicPayloadToChunks(payloadText, contentType, model);
    case 'mcp_jsonrpc': {
      const rpc = parseMcpJsonRpcPayload(payloadText, contentType);
      return [
        { type: 'start', runtime: 'mcp_http_sse', model },
        { type: 'text_delta', runtime: 'mcp_http_sse', model, text: JSON.stringify(rpc['result'] ?? rpc) },
        { type: 'finish', runtime: 'mcp_http_sse', model },
      ];
    }
  }
}

function createRuntimeAdapter(spec: RuntimeAdapterSpec): ExternalRuntimeAdapter {
  return {
    id: spec.id,
    defaultBaseUrl: spec.defaultBaseUrl,
    defaultModel: spec.defaultModel,
    isLocalDefault: spec.isLocalDefault,
    wireProtocol: spec.wireProtocol,
    buildRequest: (req, overrideBaseUrl) => spec.buildRequest(req, overrideBaseUrl),
    parseResponse: (payloadText, contentType, model) =>
      parseByProtocol(spec, payloadText, contentType, model),
    async invoke(req, overrideBaseUrl) {
      const built = spec.buildRequest(req, overrideBaseUrl);
      const model = req.model ?? spec.defaultModel;
      assertNonPrcAirlockTarget({ url: built.url, model, provider: spec.id });

      const response = await safeExternalFetch(built.url, {
        method: built.method,
        headers: built.headers,
        body: built.body,
        ...(req.signal !== undefined ? { signal: req.signal } : {}),
        allowPrivateNetwork: built.allowPrivateNetwork,
        requireLocalPrivate: built.requireLocalPrivate,
        reservedControlPorts: req.reservedControlPorts,
        dnsLookup: req.dnsLookup,
        transport: req.transport,
      });

      const payloadText = await response.text();
      const wanEgressBytes = Buffer.byteLength(built.body, 'utf8');
      if (!response.ok) {
        throw new AirlockError(
          AIRLOCK_ERROR_CODES.EXTERNAL_RUNTIME_FAILED,
          `External runtime '${spec.id}' returned HTTP ${response.status}`,
          {
            status: response.status,
            details: {
              runtime: spec.id,
              httpStatus: response.status,
              wanEgressBytes,
              responseSnippet: payloadText.slice(0, 256),
            },
          },
        );
      }
      const contentType = response.headers.get('content-type') ?? 'application/json';
      const chunks = parseByProtocol(spec, payloadText, contentType, model);
      return { status: response.status, contentType, wanEgressBytes, chunks };
    },
  };
}

export const EXTERNAL_RUNTIME_ADAPTERS: Readonly<
  Record<CanonicalExternalRuntimeId, ExternalRuntimeAdapter>
> = Object.freeze(
  Object.fromEntries(ADAPTER_SPECS.map((s) => [s.id, createRuntimeAdapter(s)])) as Record<
    CanonicalExternalRuntimeId,
    ExternalRuntimeAdapter
  >,
);

export async function invokeMcpHttpSseRpc(
  request: McpRelayInvocationRequest,
): Promise<McpRelayInvocationResult> {
  const startedAt = Date.now();
  assertNonPrcAirlockTarget({ url: request.endpoint, provider: 'mcp_http_sse' });

  if (request.action === 'status') {
    return {
      ok: true,
      action: 'status',
      endpoint: request.endpoint,
      connected: false,
      latencyMs: Date.now() - startedAt,
      wanEgressBytes: 0,
    };
  }

  const method =
    request.action === 'connect'
      ? 'initialize'
      : request.action === 'list_tools'
        ? 'tools/list'
        : 'tools/call';
  const params =
    request.action === 'connect'
      ? {
          protocolVersion: '2025-03-26',
          capabilities: {},
          clientInfo: { name: 'j-airlock', version: '1.0.0' },
        }
      : request.action === 'list_tools'
        ? {}
        : { name: request.toolName ?? '', arguments: request.toolArgs ?? {} };

  const body = JSON.stringify({ jsonrpc: '2.0', id: 1, method, params });
  const headers: Record<string, string> = {
    'content-type': 'application/json',
    accept: 'application/json, text/event-stream',
    ...(request.mcpSessionId ? { 'mcp-session-id': request.mcpSessionId } : {}),
    ...(request.headers ?? {}),
  };

  const response = await safeExternalFetch(request.endpoint, {
    method: 'POST',
    headers,
    body,
    ...(request.signal !== undefined ? { signal: request.signal } : {}),
    allowPrivateNetwork: request.allowPrivateNetwork ?? false,
    requireLocalPrivate: false,
    reservedControlPorts: request.reservedControlPorts,
    dnsLookup: request.dnsLookup,
    transport: request.transport,
  });

  const payloadText = await response.text();
  const wanEgressBytes = Buffer.byteLength(body, 'utf8');
  if (!response.ok) {
    throw new AirlockError(
      AIRLOCK_ERROR_CODES.EXTERNAL_RUNTIME_FAILED,
      `MCP HTTP/SSE relay failed with HTTP ${response.status}`,
      { status: response.status, details: { endpoint: request.endpoint, wanEgressBytes } },
    );
  }
  const rpc = parseMcpJsonRpcPayload(payloadText, response.headers.get('content-type') ?? 'application/json');
  const rpcResult = (typeof rpc['result'] === 'object' && rpc['result'] !== null
    ? rpc['result']
    : {}) as Record<string, unknown>;
  const tools = Array.isArray(rpcResult['tools'])
    ? (rpcResult['tools'] as ReadonlyArray<Readonly<Record<string, unknown>>>)
    : undefined;

  return {
    ok: !('error' in rpc),
    action: request.action,
    endpoint: request.endpoint,
    connected: request.action === 'connect' ? true : undefined,
    latencyMs: Date.now() - startedAt,
    mcpSessionId: response.headers.get('mcp-session-id') ?? request.mcpSessionId,
    ...(tools ? { tools } : {}),
    ...(request.action === 'call_tool' ? { toolResult: rpcResult } : {}),
    wanEgressBytes,
  };
}
