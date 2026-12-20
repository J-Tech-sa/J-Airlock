// SPDX-License-Identifier: Apache-2.0
import {
  AIRLOCK_ERROR_CODES,
  AirlockError,
  type CanonicalExternalRuntimeId,
} from '../schema/index.js';
import { sanitizeOutboundToolDefinitions } from './stream-parsers.js';
import type {
  BuiltAdapterHttpRequest,
  OutboundChatMessage,
  OutboundModelInvocationRequest,
  WireProtocolKind,
} from './types.js';

export interface RuntimeAdapterSpec {
  readonly id: CanonicalExternalRuntimeId;
  readonly defaultBaseUrl: string;
  readonly defaultModel: string;
  readonly isLocalDefault: boolean;
  readonly wireProtocol: WireProtocolKind;
  buildRequest(req: OutboundModelInvocationRequest, overrideBaseUrl?: string): BuiltAdapterHttpRequest;
}

export function joinApiPath(baseUrl: string, suffix: string): string {
  let end = baseUrl.length;
  while (end > 0 && baseUrl.charCodeAt(end - 1) === 47) end -= 1;
  const cleanBase = baseUrl.slice(0, end);
  const cleanSuffix = suffix.startsWith('/') ? suffix : `/${suffix}`;
  if (cleanBase.endsWith('/v1') && cleanSuffix.startsWith('/v1/')) {
    return `${cleanBase}${cleanSuffix.slice(3)}`;
  }
  return `${cleanBase}${cleanSuffix}`;
}

export function buildEffectiveMessages(req: OutboundModelInvocationRequest): OutboundChatMessage[] {
  const out: OutboundChatMessage[] = [];
  if (req.systemPrompt) {
    out.push({ role: 'system', content: req.systemPrompt });
  }
  if (req.messages && req.messages.length > 0) {
    for (const m of req.messages) out.push(m);
  } else if (req.prompt !== undefined) {
    out.push({ role: 'user', content: req.prompt });
  }
  return out;
}

function safeJsonParseObject(raw: string): Record<string, unknown> {
  try {
    const parsed = JSON.parse(raw);
    return typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : {};
  } catch {
    return {};
  }
}

export function buildOpenAiMessages(msgs: readonly OutboundChatMessage[]): Record<string, unknown>[] {
  return msgs.map((m) => {
    if (m.role === 'assistant' && m.toolCalls && m.toolCalls.length > 0) {
      return {
        role: 'assistant',
        content: m.content || null,
        tool_calls: m.toolCalls.map((tc) => ({
          id: tc.id,
          type: 'function',
          function: { name: tc.name, arguments: tc.argumentsJson },
        })),
      };
    }
    if (m.role === 'tool') {
      return {
        role: 'tool',
        content: m.content,
        ...(m.toolCallId ? { tool_call_id: m.toolCallId } : {}),
        ...(m.toolName ? { name: m.toolName } : {}),
      };
    }
    return { role: m.role, content: m.content };
  });
}

export function buildAnthropicPayload(
  req: OutboundModelInvocationRequest,
  model: string,
): Record<string, unknown> {
  const msgs = buildEffectiveMessages(req);
  const systemParts: string[] = [];
  const anthropicMessages: Record<string, unknown>[] = [];

  for (const m of msgs) {
    if (m.role === 'system') {
      systemParts.push(m.content);
    } else if (m.role === 'assistant' && m.toolCalls && m.toolCalls.length > 0) {
      const blocks: Record<string, unknown>[] = [];
      if (m.content) blocks.push({ type: 'text', text: m.content });
      for (const tc of m.toolCalls) {
        blocks.push({
          type: 'tool_use',
          id: tc.id,
          name: tc.name,
          input: safeJsonParseObject(tc.argumentsJson),
        });
      }
      anthropicMessages.push({ role: 'assistant', content: blocks });
    } else if (m.role === 'tool') {
      anthropicMessages.push({
        role: 'user',
        content: [{ type: 'tool_result', tool_use_id: m.toolCallId ?? 'tool_call_0', content: m.content }],
      });
    } else {
      anthropicMessages.push({ role: m.role === 'assistant' ? 'assistant' : 'user', content: m.content });
    }
  }

  const tools = sanitizeOutboundToolDefinitions(req.tools).map((t) => ({
    name: t['name'],
    ...(t['description'] !== undefined ? { description: t['description'] } : {}),
    input_schema: t['parameters'],
  }));

  return {
    model,
    max_tokens: req.maxTokens ?? 1024,
    ...(systemParts.length > 0 ? { system: systemParts.join('\n') } : {}),
    messages: anthropicMessages,
    ...(tools.length > 0 ? { tools } : {}),
    ...(req.temperature !== undefined ? { temperature: req.temperature } : {}),
    ...(req.stream !== undefined ? { stream: req.stream } : {}),
  };
}

export function buildGeminiPayload(req: OutboundModelInvocationRequest): Record<string, unknown> {
  const msgs = buildEffectiveMessages(req);
  const systemParts: string[] = [];
  const contents: Record<string, unknown>[] = [];

  for (const m of msgs) {
    if (m.role === 'system') {
      systemParts.push(m.content);
    } else if (m.role === 'assistant' && m.toolCalls && m.toolCalls.length > 0) {
      const parts: Record<string, unknown>[] = [];
      if (m.content) parts.push({ text: m.content });
      for (const tc of m.toolCalls) {
        parts.push({ functionCall: { name: tc.name, args: safeJsonParseObject(tc.argumentsJson) } });
      }
      contents.push({ role: 'model', parts });
    } else if (m.role === 'tool') {
      contents.push({
        role: 'function',
        parts: [{ functionResponse: { name: m.toolName ?? 'tool', response: { result: m.content } } }],
      });
    } else {
      contents.push({ role: m.role === 'assistant' ? 'model' : 'user', parts: [{ text: m.content }] });
    }
  }

  const decls = sanitizeOutboundToolDefinitions(req.tools);
  return {
    contents,
    ...(systemParts.length > 0 ? { systemInstruction: { parts: [{ text: systemParts.join('\n') }] } } : {}),
    ...(decls.length > 0 ? { tools: [{ functionDeclarations: decls }] } : {}),
    ...(req.maxTokens !== undefined || req.temperature !== undefined
      ? {
          generationConfig: {
            ...(req.maxTokens !== undefined ? { maxOutputTokens: req.maxTokens } : {}),
            ...(req.temperature !== undefined ? { temperature: req.temperature } : {}),
          },
        }
      : {}),
  };
}

function createOpenAiLikeSpec(cfg: {
  readonly id: CanonicalExternalRuntimeId;
  readonly defaultBaseUrl: string;
  readonly defaultModel: string;
  readonly isLocalDefault: boolean;
  readonly pathSuffix: string;
}): RuntimeAdapterSpec {
  return {
    id: cfg.id,
    defaultBaseUrl: cfg.defaultBaseUrl,
    defaultModel: cfg.defaultModel,
    isLocalDefault: cfg.isLocalDefault,
    wireProtocol: 'openai_sse',
    buildRequest(req, overrideBaseUrl) {
      const base = req.baseUrl ?? overrideBaseUrl ?? cfg.defaultBaseUrl;
      const model = req.model ?? cfg.defaultModel;
      const tools = sanitizeOutboundToolDefinitions(req.tools).map((fn) => ({ type: 'function', function: fn }));
      const headers: Record<string, string> = {
        'content-type': 'application/json',
        ...(req.customHeaders ?? {}),
      };
      if (req.apiKey) headers['authorization'] = `Bearer ${req.apiKey}`;
      const body = JSON.stringify({
        model,
        messages: buildOpenAiMessages(buildEffectiveMessages(req)),
        ...(tools.length > 0 ? { tools } : {}),
        ...(req.maxTokens !== undefined ? { max_tokens: req.maxTokens } : {}),
        ...(req.temperature !== undefined ? { temperature: req.temperature } : {}),
        ...(req.stream !== undefined ? { stream: req.stream } : {}),
      });
      return {
        url: joinApiPath(base, cfg.pathSuffix),
        method: 'POST',
        headers,
        body,
        allowPrivateNetwork: cfg.isLocalDefault ? req.allowPrivateNetwork ?? true : req.allowPrivateNetwork ?? false,
        requireLocalPrivate: cfg.isLocalDefault ? req.requireLocalPrivate ?? !(req.allowPublicWan ?? false) : false,
      };
    },
  };
}

export const ADAPTER_SPECS: readonly RuntimeAdapterSpec[] = [
  {
    id: 'ollama',
    defaultBaseUrl: 'http://127.0.0.1:11434',
    defaultModel: 'gemma3:12b',
    isLocalDefault: true,
    wireProtocol: 'ollama_ndjson',
    buildRequest(req, overrideBaseUrl) {
      const base = req.baseUrl ?? overrideBaseUrl ?? 'http://127.0.0.1:11434';
      const model = req.model ?? 'gemma3:12b';
      const tools = sanitizeOutboundToolDefinitions(req.tools).map((fn) => ({ type: 'function', function: fn }));
      return {
        url: joinApiPath(base, '/api/chat'),
        method: 'POST',
        headers: { 'content-type': 'application/json', ...(req.customHeaders ?? {}) },
        body: JSON.stringify({
          model,
          messages: buildOpenAiMessages(buildEffectiveMessages(req)),
          ...(tools.length > 0 ? { tools } : {}),
          stream: req.stream ?? false,
        }),
        allowPrivateNetwork: req.allowPrivateNetwork ?? true,
        requireLocalPrivate: req.requireLocalPrivate ?? !(req.allowPublicWan ?? false),
      };
    },
  },
  createOpenAiLikeSpec({
    id: 'lmstudio',
    defaultBaseUrl: 'http://127.0.0.1:1234',
    defaultModel: 'local-model',
    isLocalDefault: true,
    pathSuffix: '/v1/chat/completions',
  }),
  createOpenAiLikeSpec({
    id: 'openai',
    defaultBaseUrl: 'https://api.openai.com/v1',
    defaultModel: 'gpt-4o-mini',
    isLocalDefault: false,
    pathSuffix: '/chat/completions',
  }),
  {
    id: 'gemini',
    defaultBaseUrl: 'https://generativelanguage.googleapis.com/v1beta',
    defaultModel: 'gemini-2.5-flash',
    isLocalDefault: false,
    wireProtocol: 'gemini_sse',
    buildRequest(req, overrideBaseUrl) {
      const base = req.baseUrl ?? overrideBaseUrl ?? 'https://generativelanguage.googleapis.com/v1beta';
      const model = req.model ?? 'gemini-2.5-flash';
      const suffix = req.stream
        ? `/models/${encodeURIComponent(model)}:streamGenerateContent?alt=sse`
        : `/models/${encodeURIComponent(model)}:generateContent`;
      return {
        url: joinApiPath(base, suffix),
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          ...(req.apiKey ? { 'x-goog-api-key': req.apiKey } : {}),
          ...(req.customHeaders ?? {}),
        },
        body: JSON.stringify(buildGeminiPayload(req)),
        allowPrivateNetwork: req.allowPrivateNetwork ?? false,
        requireLocalPrivate: false,
      };
    },
  },
  {
    id: 'anthropic',
    defaultBaseUrl: 'https://api.anthropic.com/v1',
    defaultModel: 'claude-sonnet-4-5',
    isLocalDefault: false,
    wireProtocol: 'anthropic_sse',
    buildRequest(req, overrideBaseUrl) {
      const base = req.baseUrl ?? overrideBaseUrl ?? 'https://api.anthropic.com/v1';
      const model = req.model ?? 'claude-sonnet-4-5';
      return {
        url: joinApiPath(base, '/messages'),
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'anthropic-version': '2023-06-01',
          ...(req.apiKey ? { 'x-api-key': req.apiKey } : {}),
          ...(req.customHeaders ?? {}),
        },
        body: JSON.stringify(buildAnthropicPayload(req, model)),
        allowPrivateNetwork: req.allowPrivateNetwork ?? false,
        requireLocalPrivate: false,
      };
    },
  },
  createOpenAiLikeSpec({
    id: 'grok',
    defaultBaseUrl: 'https://api.x.ai/v1',
    defaultModel: 'grok-3-mini',
    isLocalDefault: false,
    pathSuffix: '/chat/completions',
  }),
  createOpenAiLikeSpec({
    id: 'openai_compatible',
    defaultBaseUrl: 'http://127.0.0.1:8000/v1',
    defaultModel: 'compatible-model',
    isLocalDefault: false,
    pathSuffix: '/chat/completions',
  }),
  {
    id: 'mcp_http_sse',
    defaultBaseUrl: '',
    defaultModel: 'mcp-remote',
    isLocalDefault: false,
    wireProtocol: 'mcp_jsonrpc',
    buildRequest(req, overrideBaseUrl) {
      const endpoint = req.baseUrl ?? overrideBaseUrl ?? '';
      if (!endpoint) {
        throw new AirlockError(
          AIRLOCK_ERROR_CODES.EXTERNAL_URL_INVALID,
          'mcp_http_sse runtime requires an explicit endpoint URL',
          { status: 400, details: { runtime: 'mcp_http_sse', wanEgressBytes: 0 } },
        );
      }
      return {
        url: endpoint,
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
          ...(req.customHeaders ?? {}),
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
        allowPrivateNetwork: req.allowPrivateNetwork ?? false,
        requireLocalPrivate: false,
      };
    },
  },
];
