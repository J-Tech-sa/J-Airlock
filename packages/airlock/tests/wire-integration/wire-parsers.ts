// SPDX-License-Identifier: Apache-2.0
import type { CanonicalExternalRuntimeId, ExternalStreamChunk } from '../../src/schema/index.js';

export type LoopbackWireProtocolKind = 'ollama_ndjson' | 'openai_sse' | 'gemini_sse' | 'anthropic_sse' | 'mcp_jsonrpc';

export interface WireRequestBuildOptions {
  readonly baseUrl: string;
  readonly model?: string | undefined;
  readonly prompt: string;
  readonly mcpMethod?: 'tools/list' | 'tools/call' | undefined;
  readonly mcpSessionId?: string | undefined;
  readonly mcpToolName?: string | undefined;
  readonly mcpToolArgs?: Readonly<Record<string, unknown>> | undefined;
}

export interface BuiltWireHttpRequest {
  readonly runtime: CanonicalExternalRuntimeId;
  readonly protocol: LoopbackWireProtocolKind;
  readonly model: string;
  readonly url: string;
  readonly method: 'POST';
  readonly headers: Readonly<Record<string, string>>;
  readonly body: string;
}

interface RuntimeWireDescriptor {
  readonly protocol: LoopbackWireProtocolKind;
  readonly defaultModel: string;
  readonly pathSuffix: string;
}

const WIRE_DESCRIPTORS: Readonly<Record<CanonicalExternalRuntimeId, RuntimeWireDescriptor>> = {
  ollama: { protocol: 'ollama_ndjson', defaultModel: 'gemma3:12b', pathSuffix: '/api/chat' },
  lmstudio: { protocol: 'openai_sse', defaultModel: 'local-model', pathSuffix: '/v1/chat/completions' },
  openai: { protocol: 'openai_sse', defaultModel: 'gpt-4o-mini', pathSuffix: '/chat/completions' },
  grok: { protocol: 'openai_sse', defaultModel: 'grok-3-mini', pathSuffix: '/chat/completions' },
  openai_compatible: { protocol: 'openai_sse', defaultModel: 'compat-model', pathSuffix: '/chat/completions' },
  gemini: { protocol: 'gemini_sse', defaultModel: 'gemini-2.5-flash', pathSuffix: '' },
  anthropic: { protocol: 'anthropic_sse', defaultModel: 'claude-sonnet-4-5', pathSuffix: '/messages' },
  mcp_http_sse: { protocol: 'mcp_jsonrpc', defaultModel: 'mcp-remote', pathSuffix: '/mcp' },
};

function asRecord(val: unknown): Record<string, unknown> | undefined {
  return typeof val === 'object' && val !== null && !Array.isArray(val) ? (val as Record<string, unknown>) : undefined;
}

function tryJsonParse(raw: string): unknown {
  try {
    return JSON.parse(raw);
  } catch {
    return undefined;
  }
}

function joinEndpoint(baseUrl: string, suffix: string): string {
  const clean = baseUrl.replace(/\/+$/, '');
  if (!suffix) return clean;
  if (clean.endsWith(suffix)) return clean;
  return `${clean}${suffix}`;
}

export function getWireProtocol(runtime: CanonicalExternalRuntimeId): LoopbackWireProtocolKind {
  return WIRE_DESCRIPTORS[runtime].protocol;
}

export function buildWireRequest(runtime: CanonicalExternalRuntimeId, opts: WireRequestBuildOptions): BuiltWireHttpRequest {
  const desc = WIRE_DESCRIPTORS[runtime];
  const model = opts.model ?? desc.defaultModel;
  const headers: Record<string, string> = { 'content-type': 'application/json' };

  if (runtime === 'gemini') {
    const suffix = `/models/${encodeURIComponent(model)}:streamGenerateContent?alt=sse`;
    return {
      runtime,
      protocol: desc.protocol,
      model,
      url: joinEndpoint(opts.baseUrl, suffix),
      method: 'POST',
      headers,
      body: JSON.stringify({ contents: [{ role: 'user', parts: [{ text: opts.prompt }] }] }),
    };
  }
  if (runtime === 'anthropic') {
    headers['anthropic-version'] = '2023-06-01';
    return {
      runtime,
      protocol: desc.protocol,
      model,
      url: joinEndpoint(opts.baseUrl, desc.pathSuffix),
      method: 'POST',
      headers,
      body: JSON.stringify({ model, max_tokens: 512, stream: true, messages: [{ role: 'user', content: opts.prompt }] }),
    };
  }
  if (runtime === 'mcp_http_sse') {
    headers['accept'] = 'application/json, text/event-stream';
    if (opts.mcpSessionId) headers['mcp-session-id'] = opts.mcpSessionId;
    const rpcMethod = opts.mcpMethod ?? 'tools/list';
    const params =
      rpcMethod === 'tools/call'
        ? { name: opts.mcpToolName ?? 'lookup_weather', arguments: opts.mcpToolArgs ?? { city: 'Riyadh' } }
        : {};
    return {
      runtime,
      protocol: desc.protocol,
      model,
      url: joinEndpoint(opts.baseUrl, desc.pathSuffix),
      method: 'POST',
      headers,
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: rpcMethod, params }),
    };
  }
  return {
    runtime,
    protocol: desc.protocol,
    model,
    url: joinEndpoint(opts.baseUrl, desc.pathSuffix),
    method: 'POST',
    headers,
    body: JSON.stringify({ model, stream: true, messages: [{ role: 'user', content: opts.prompt }] }),
  };
}

function extractSsePayloads(raw: string): string[] {
  const out: string[] = [];
  let lines: string[] = [];
  for (const rawLine of raw.split(/\r?\n/)) {
    const line = rawLine.trimEnd();
    if (line === '') {
      if (lines.length > 0) {
        out.push(lines.join('\n'));
        lines = [];
      }
      continue;
    }
    if (line.startsWith('data:')) lines.push(line.slice(5).trimStart());
  }
  if (lines.length > 0) out.push(lines.join('\n'));
  return out;
}

function parseOpenAiItems(runtime: CanonicalExternalRuntimeId, items: readonly string[], model: string): ExternalStreamChunk[] {
  const chunks: ExternalStreamChunk[] = [{ type: 'start', runtime, model }];
  const slots = new Map<number, { id: string; name: string }>();
  let usage: ExternalStreamChunk['usage'] | undefined;

  for (const item of items) {
    if (!item || item === '[DONE]') continue;
    const obj = asRecord(tryJsonParse(item));
    if (!obj) continue;
    const u = asRecord(obj['usage']);
    if (u) {
      const p = typeof u['prompt_tokens'] === 'number' ? u['prompt_tokens'] : 0;
      const c = typeof u['completion_tokens'] === 'number' ? u['completion_tokens'] : 0;
      usage = { promptTokens: p, completionTokens: c, totalTokens: typeof u['total_tokens'] === 'number' ? u['total_tokens'] : p + c };
    }
    const choices = Array.isArray(obj['choices']) ? obj['choices'] : [];
    const first = asRecord(choices[0]);
    const src = asRecord(first?.['delta']) ?? asRecord(first?.['message']);
    if (!src) continue;
    if (typeof src['reasoning_content'] === 'string' && src['reasoning_content']) {
      chunks.push({ type: 'thinking_delta', runtime, model, text: src['reasoning_content'] });
    }
    if (typeof src['content'] === 'string' && src['content']) {
      chunks.push({ type: 'text_delta', runtime, model, text: src['content'] });
    }
    const toolCalls = Array.isArray(src['tool_calls']) ? src['tool_calls'] : [];
    for (let i = 0; i < toolCalls.length; i += 1) {
      const tc = asRecord(toolCalls[i]);
      if (!tc) continue;
      const idx = typeof tc['index'] === 'number' ? tc['index'] : i;
      const fn = asRecord(tc['function']);
      const prev = slots.get(idx);
      const id = typeof tc['id'] === 'string' && tc['id'] ? tc['id'] : prev?.id ?? `call_${idx}`;
      const name = typeof fn?.['name'] === 'string' && fn['name'] ? fn['name'] : prev?.name ?? 'tool';
      slots.set(idx, { id, name });
      const argsDelta = typeof fn?.['arguments'] === 'string' ? fn['arguments'] : '';
      chunks.push({ type: 'toolcall_delta', runtime, model, toolCallId: id, toolName: name, argsDelta });
    }
  }
  chunks.push({ type: 'finish', runtime, model, usage });
  return chunks;
}

function parseOllamaLines(lines: readonly string[], model: string): ExternalStreamChunk[] {
  const chunks: ExternalStreamChunk[] = [{ type: 'start', runtime: 'ollama', model }];
  let usage: ExternalStreamChunk['usage'] | undefined;
  for (const line of lines) {
    const obj = asRecord(tryJsonParse(line));
    if (!obj) continue;
    const msg = asRecord(obj['message']);
    if (msg) {
      if (typeof msg['thinking'] === 'string' && msg['thinking']) {
        chunks.push({ type: 'thinking_delta', runtime: 'ollama', model, text: msg['thinking'] });
      }
      if (typeof msg['content'] === 'string' && msg['content']) {
        chunks.push({ type: 'text_delta', runtime: 'ollama', model, text: msg['content'] });
      }
      const calls = Array.isArray(msg['tool_calls']) ? msg['tool_calls'] : [];
      for (let i = 0; i < calls.length; i += 1) {
        const tc = asRecord(calls[i]);
        const fn = asRecord(tc?.['function']);
        if (!fn || typeof fn['name'] !== 'string') continue;
        const argsDelta = typeof fn['arguments'] === 'string' ? fn['arguments'] : JSON.stringify(fn['arguments'] ?? {});
        chunks.push({
          type: 'toolcall_delta',
          runtime: 'ollama',
          model,
          toolCallId: typeof tc?.['id'] === 'string' ? tc['id'] : `ollama_${i}`,
          toolName: fn['name'],
          argsDelta,
        });
      }
    }
    if (obj['done'] === true || typeof obj['eval_count'] === 'number') {
      const p = typeof obj['prompt_eval_count'] === 'number' ? obj['prompt_eval_count'] : 0;
      const c = typeof obj['eval_count'] === 'number' ? obj['eval_count'] : 0;
      usage = { promptTokens: p, completionTokens: c, totalTokens: p + c };
    }
  }
  chunks.push({ type: 'finish', runtime: 'ollama', model, usage });
  return chunks;
}

function parseGeminiItems(items: readonly string[], model: string): ExternalStreamChunk[] {
  const chunks: ExternalStreamChunk[] = [{ type: 'start', runtime: 'gemini', model }];
  let usage: ExternalStreamChunk['usage'] | undefined;
  let seq = 0;
  for (const item of items) {
    if (!item || item === '[DONE]') continue;
    const obj = asRecord(tryJsonParse(item));
    if (!obj) continue;
    const u = asRecord(obj['usageMetadata']);
    if (u) {
      const p = typeof u['promptTokenCount'] === 'number' ? u['promptTokenCount'] : 0;
      const c = typeof u['candidatesTokenCount'] === 'number' ? u['candidatesTokenCount'] : 0;
      usage = { promptTokens: p, completionTokens: c, totalTokens: typeof u['totalTokenCount'] === 'number' ? u['totalTokenCount'] : p + c };
    }
    const candidates = Array.isArray(obj['candidates']) ? obj['candidates'] : [];
    const parts = Array.isArray(asRecord(asRecord(candidates[0])?.['content'])?.['parts'])
      ? (asRecord(asRecord(candidates[0])?.['content'])?.['parts'] as unknown[])
      : [];
    for (const rawPart of parts) {
      const part = asRecord(rawPart);
      if (!part) continue;
      if (typeof part['text'] === 'string' && part['text']) {
        chunks.push({ type: part['thought'] === true ? 'thinking_delta' : 'text_delta', runtime: 'gemini', model, text: part['text'] });
      }
      const fc = asRecord(part['functionCall']);
      if (fc && typeof fc['name'] === 'string') {
        chunks.push({
          type: 'toolcall_delta',
          runtime: 'gemini',
          model,
          toolCallId: `gemini_${seq++}`,
          toolName: fc['name'],
          argsDelta: JSON.stringify(fc['args'] ?? {}),
        });
      }
    }
  }
  chunks.push({ type: 'finish', runtime: 'gemini', model, usage });
  return chunks;
}

function parseAnthropicItems(items: readonly string[], model: string): ExternalStreamChunk[] {
  const chunks: ExternalStreamChunk[] = [{ type: 'start', runtime: 'anthropic', model }];
  const blocks = new Map<number, { id: string; name: string }>();
  let promptTokens = 0;
  let completionTokens = 0;

  for (const item of items) {
    if (!item || item === '[DONE]') continue;
    const obj = asRecord(tryJsonParse(item));
    if (!obj) continue;
    const evType = typeof obj['type'] === 'string' ? obj['type'] : '';
    if (evType === 'message_start') {
      const u = asRecord(asRecord(obj['message'])?.['usage']);
      if (typeof u?.['input_tokens'] === 'number') promptTokens = u['input_tokens'];
    } else if (evType === 'message_delta') {
      const u = asRecord(obj['usage']);
      if (typeof u?.['output_tokens'] === 'number') completionTokens = u['output_tokens'];
    } else if (evType === 'content_block_start') {
      const idx = typeof obj['index'] === 'number' ? obj['index'] : 0;
      const blk = asRecord(obj['content_block']);
      if (blk?.['type'] === 'tool_use' && typeof blk['name'] === 'string') {
        blocks.set(idx, { id: typeof blk['id'] === 'string' ? blk['id'] : `anth_${idx}`, name: blk['name'] });
      }
    } else if (evType === 'content_block_delta') {
      const idx = typeof obj['index'] === 'number' ? obj['index'] : 0;
      const delta = asRecord(obj['delta']);
      if (delta?.['type'] === 'thinking_delta' && typeof delta['thinking'] === 'string') {
        chunks.push({ type: 'thinking_delta', runtime: 'anthropic', model, text: delta['thinking'] });
      } else if (delta?.['type'] === 'text_delta' && typeof delta['text'] === 'string') {
        chunks.push({ type: 'text_delta', runtime: 'anthropic', model, text: delta['text'] });
      } else if (delta?.['type'] === 'input_json_delta' && typeof delta['partial_json'] === 'string') {
        const blk = blocks.get(idx);
        if (blk) {
          chunks.push({ type: 'toolcall_delta', runtime: 'anthropic', model, toolCallId: blk.id, toolName: blk.name, argsDelta: delta['partial_json'] });
        }
      }
    }
  }
  chunks.push({ type: 'finish', runtime: 'anthropic', model, usage: { promptTokens, completionTokens, totalTokens: promptTokens + completionTokens } });
  return chunks;
}

function parseMcpItems(items: readonly string[], model: string): ExternalStreamChunk[] {
  const chunks: ExternalStreamChunk[] = [{ type: 'start', runtime: 'mcp_http_sse', model }];
  for (const item of items) {
    if (!item || item === '[DONE]') continue;
    const obj = asRecord(tryJsonParse(item));
    const result = asRecord(obj?.['result']);
    if (!result) continue;

    const tools = Array.isArray(result['tools']) ? result['tools'] : [];
    for (let i = 0; i < tools.length; i += 1) {
      const tool = asRecord(tools[i]);
      if (!tool || typeof tool['name'] !== 'string') continue;
      chunks.push({
        type: 'toolcall_delta',
        runtime: 'mcp_http_sse',
        model,
        toolCallId: `mcp_list_${i}`,
        toolName: tool['name'],
        argsDelta: JSON.stringify(tool['inputSchema'] ?? {}),
      });
    }
    const call = asRecord(result['toolCall']);
    if (call && typeof call['name'] === 'string') {
      chunks.push({
        type: 'toolcall_delta',
        runtime: 'mcp_http_sse',
        model,
        toolCallId: typeof call['id'] === 'string' ? call['id'] : 'mcp_call_0',
        toolName: call['name'],
        argsDelta: JSON.stringify(call['arguments'] ?? {}),
      });
    }
    const content = Array.isArray(result['content']) ? result['content'] : [];
    for (const entry of content) {
      const txt = asRecord(entry)?.['text'];
      if (typeof txt === 'string' && txt) {
        chunks.push({ type: 'text_delta', runtime: 'mcp_http_sse', model, text: txt });
      }
    }
    if (content.length === 0) {
      chunks.push({ type: 'text_delta', runtime: 'mcp_http_sse', model, text: JSON.stringify(result) });
    }
  }
  chunks.push({ type: 'finish', runtime: 'mcp_http_sse', model });
  return chunks;
}

export function parseWirePayload(
  runtime: CanonicalExternalRuntimeId,
  payloadText: string,
  contentType: string,
  model: string,
): ExternalStreamChunk[] {
  const protocol = getWireProtocol(runtime);
  if (protocol === 'ollama_ndjson') {
    return parseOllamaLines(payloadText.split(/\r?\n/).map((l) => l.trim()).filter(Boolean), model);
  }
  const isSse = contentType.includes('text/event-stream') || payloadText.includes('data:');
  const items = isSse ? extractSsePayloads(payloadText) : [payloadText.trim()];
  if (protocol === 'openai_sse') return parseOpenAiItems(runtime, items, model);
  if (protocol === 'gemini_sse') return parseGeminiItems(items, model);
  if (protocol === 'anthropic_sse') return parseAnthropicItems(items, model);
  return parseMcpItems(items, model);
}

export async function parseWireStream(
  runtime: CanonicalExternalRuntimeId,
  body: ReadableStream<Uint8Array> | null,
  contentType: string,
  model: string,
): Promise<ExternalStreamChunk[]> {
  if (!body) return parseWirePayload(runtime, '', contentType, model);
  const reader = body.getReader();
  const decoder = new TextDecoder('utf-8');
  let raw = '';
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value && value.byteLength > 0) {
        raw += decoder.decode(value, { stream: true });
      }
    }
    raw += decoder.decode();
  } finally {
    reader.releaseLock();
  }
  return parseWirePayload(runtime, raw, contentType, model);
}
