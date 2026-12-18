// SPDX-License-Identifier: Apache-2.0
import type { CanonicalExternalRuntimeId, ExternalStreamChunk } from '../schema/index.js';
import type { OutboundToolDefinition } from './types.js';

const FORBIDDEN_PROTO_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const STRIPPED_SCHEMA_KEYS = new Set(['$schema', '$id', 'strict']);

export function stripSchemaMetadataDeep<T>(value: T, visited = new WeakSet<object>()): T {
  if (value === null || value === undefined || typeof value !== 'object') return value;
  if (visited.has(value)) return value;
  visited.add(value);
  try {
    if (Array.isArray(value)) {
      return value.map((item) => stripSchemaMetadataDeep(item, visited)) as unknown as T;
    }
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (FORBIDDEN_PROTO_KEYS.has(k) || STRIPPED_SCHEMA_KEYS.has(k)) continue;
      out[k] = stripSchemaMetadataDeep(v, visited);
    }
    return out as T;
  } finally {
    visited.delete(value);
  }
}

export function sanitizeOutboundToolDefinitions(
  tools?: readonly OutboundToolDefinition[],
): readonly Record<string, unknown>[] {
  if (!tools || tools.length === 0) return [];
  return tools.map((tool) => {
    const cleanParams = stripSchemaMetadataDeep(tool.parameters ?? tool.inputSchema ?? { type: 'object', properties: {} });
    const entry: Record<string, unknown> = {
      name: tool.name,
      ...(tool.description !== undefined ? { description: tool.description } : {}),
      parameters: cleanParams,
    };
    return entry;
  });
}

function asRecord(val: unknown): Record<string, unknown> | undefined {
  return typeof val === 'object' && val !== null && !Array.isArray(val)
    ? (val as Record<string, unknown>)
    : undefined;
}

function extractSseDataPayloads(raw: string): string[] {
  const payloads: string[] = [];
  let dataLines: string[] = [];
  for (const rawLine of raw.split(/\r?\n/)) {
    const line = rawLine.trimEnd();
    if (line === '') {
      if (dataLines.length > 0) {
        payloads.push(dataLines.join('\n'));
        dataLines = [];
      }
      continue;
    }
    if (line.startsWith(':')) continue;
    if (line.startsWith('data:')) {
      dataLines.push(line.slice(5).trimStart());
    }
  }
  if (dataLines.length > 0) payloads.push(dataLines.join('\n'));
  return payloads;
}

function extractNdjsonPayloads(raw: string): string[] {
  return raw
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0);
}

function tryJsonParse(raw: string): unknown {
  try {
    return JSON.parse(raw);
  } catch {
    return undefined;
  }
}

function mapOpenAiUsage(rawUsage: unknown): ExternalStreamChunk['usage'] | undefined {
  const u = asRecord(rawUsage);
  if (!u) return undefined;
  const promptTokens = typeof u['prompt_tokens'] === 'number' ? u['prompt_tokens'] : 0;
  const completionTokens = typeof u['completion_tokens'] === 'number' ? u['completion_tokens'] : 0;
  const totalTokens =
    typeof u['total_tokens'] === 'number' ? u['total_tokens'] : promptTokens + completionTokens;
  return { promptTokens, completionTokens, totalTokens };
}

export function parseOpenAiPayloadToChunks(
  runtime: CanonicalExternalRuntimeId,
  payloadText: string,
  contentType: string,
  fallbackModel: string,
): ExternalStreamChunk[] {
  const chunks: ExternalStreamChunk[] = [{ type: 'start', runtime, model: fallbackModel }];
  const isSse = contentType.includes('text/event-stream') || payloadText.includes('data:');
  const items = isSse ? extractSseDataPayloads(payloadText) : [payloadText.trim()];

  let usage: ExternalStreamChunk['usage'] | undefined;
  const toolSlots = new Map<number, { id: string; name: string }>();

  for (const item of items) {
    if (!item || item === '[DONE]') continue;
    const obj = asRecord(tryJsonParse(item));
    if (!obj) continue;
    const model = typeof obj['model'] === 'string' ? obj['model'] : fallbackModel;
    if (obj['usage']) usage = mapOpenAiUsage(obj['usage']);
    const choices = Array.isArray(obj['choices']) ? obj['choices'] : [];
    const first = asRecord(choices[0]);
    if (!first) continue;

    const delta = asRecord(first['delta']);
    const message = asRecord(first['message']);
    const src = delta ?? message;
    if (!src) continue;

    if (typeof src['reasoning_content'] === 'string' && src['reasoning_content'].length > 0) {
      chunks.push({ type: 'thinking_delta', runtime, model, text: src['reasoning_content'] });
    }
    if (typeof src['content'] === 'string' && src['content'].length > 0) {
      chunks.push({ type: 'text_delta', runtime, model, text: src['content'] });
    }
    const toolCalls = Array.isArray(src['tool_calls']) ? src['tool_calls'] : [];
    for (let i = 0; i < toolCalls.length; i++) {
      const tc = asRecord(toolCalls[i]);
      if (!tc) continue;
      const idx = typeof tc['index'] === 'number' ? tc['index'] : i;
      const fn = asRecord(tc['function']);
      const existing = toolSlots.get(idx);
      const id =
        typeof tc['id'] === 'string' && tc['id'].length > 0
          ? tc['id']
          : existing?.id ?? `call_${idx}`;
      const name =
        typeof fn?.['name'] === 'string' && fn['name'].length > 0
          ? fn['name']
          : existing?.name ?? 'unknown_tool';
      toolSlots.set(idx, { id, name });
      const args = typeof fn?.['arguments'] === 'string' ? fn['arguments'] : '';
      chunks.push({
        type: 'toolcall_delta',
        runtime,
        model,
        toolCallId: id,
        toolName: name,
        argsDelta: args,
      });
    }
  }

  chunks.push({ type: 'finish', runtime, model: fallbackModel, usage });
  return chunks;
}

export function parseOllamaPayloadToChunks(
  payloadText: string,
  fallbackModel: string,
): ExternalStreamChunk[] {
  const chunks: ExternalStreamChunk[] = [{ type: 'start', runtime: 'ollama', model: fallbackModel }];
  const lines = extractNdjsonPayloads(payloadText);
  let usage: ExternalStreamChunk['usage'] | undefined;

  for (const line of lines) {
    const obj = asRecord(tryJsonParse(line));
    if (!obj) continue;
    const model = typeof obj['model'] === 'string' ? obj['model'] : fallbackModel;
    const msg = asRecord(obj['message']);
    if (msg) {
      if (typeof msg['thinking'] === 'string' && msg['thinking'].length > 0) {
        chunks.push({ type: 'thinking_delta', runtime: 'ollama', model, text: msg['thinking'] });
      }
      if (typeof msg['content'] === 'string' && msg['content'].length > 0) {
        chunks.push({ type: 'text_delta', runtime: 'ollama', model, text: msg['content'] });
      }
      const toolCalls = Array.isArray(msg['tool_calls']) ? msg['tool_calls'] : [];
      for (let i = 0; i < toolCalls.length; i++) {
        const tc = asRecord(toolCalls[i]);
        const fn = asRecord(tc?.['function']);
        if (!fn || typeof fn['name'] !== 'string') continue;
        const argsRaw = fn['arguments'];
        const argsDelta = typeof argsRaw === 'string' ? argsRaw : JSON.stringify(argsRaw ?? {});
        chunks.push({
          type: 'toolcall_delta',
          runtime: 'ollama',
          model,
          toolCallId: typeof tc?.['id'] === 'string' ? tc['id'] : `ollama_call_${i}`,
          toolName: fn['name'],
          argsDelta,
        });
      }
    }
    if (obj['done'] === true || typeof obj['eval_count'] === 'number') {
      const promptTokens = typeof obj['prompt_eval_count'] === 'number' ? obj['prompt_eval_count'] : 0;
      const completionTokens = typeof obj['eval_count'] === 'number' ? obj['eval_count'] : 0;
      usage = { promptTokens, completionTokens, totalTokens: promptTokens + completionTokens };
    }
  }

  chunks.push({ type: 'finish', runtime: 'ollama', model: fallbackModel, usage });
  return chunks;
}

export function parseGeminiPayloadToChunks(
  payloadText: string,
  contentType: string,
  fallbackModel: string,
): ExternalStreamChunk[] {
  const chunks: ExternalStreamChunk[] = [{ type: 'start', runtime: 'gemini', model: fallbackModel }];
  const isSse = contentType.includes('text/event-stream') || payloadText.includes('data:');
  const items = isSse ? extractSseDataPayloads(payloadText) : [payloadText.trim()];
  let usage: ExternalStreamChunk['usage'] | undefined;
  let callIdx = 0;

  for (const item of items) {
    if (!item || item === '[DONE]') continue;
    const parsed = tryJsonParse(item);
    const docs = Array.isArray(parsed) ? parsed : [parsed];
    for (const doc of docs) {
      const obj = asRecord(doc);
      if (!obj) continue;
      const u = asRecord(obj['usageMetadata']);
      if (u) {
        const promptTokens = typeof u['promptTokenCount'] === 'number' ? u['promptTokenCount'] : 0;
        const completionTokens =
          typeof u['candidatesTokenCount'] === 'number' ? u['candidatesTokenCount'] : 0;
        const totalTokens =
          typeof u['totalTokenCount'] === 'number'
            ? u['totalTokenCount']
            : promptTokens + completionTokens;
        usage = { promptTokens, completionTokens, totalTokens };
      }
      const candidates = Array.isArray(obj['candidates']) ? obj['candidates'] : [];
      const first = asRecord(candidates[0]);
      const content = asRecord(first?.['content']);
      const parts = Array.isArray(content?.['parts']) ? content['parts'] : [];
      for (const rawPart of parts) {
        const part = asRecord(rawPart);
        if (!part) continue;
        if (typeof part['text'] === 'string' && part['text'].length > 0) {
          chunks.push({
            type: part['thought'] === true ? 'thinking_delta' : 'text_delta',
            runtime: 'gemini',
            model: fallbackModel,
            text: part['text'],
          });
        }
        const fc = asRecord(part['functionCall']);
        if (fc && typeof fc['name'] === 'string') {
          chunks.push({
            type: 'toolcall_delta',
            runtime: 'gemini',
            model: fallbackModel,
            toolCallId: `gemini_call_${callIdx++}`,
            toolName: fc['name'],
            argsDelta: JSON.stringify(fc['args'] ?? {}),
          });
        }
      }
    }
  }

  chunks.push({ type: 'finish', runtime: 'gemini', model: fallbackModel, usage });
  return chunks;
}

export function parseAnthropicPayloadToChunks(
  payloadText: string,
  contentType: string,
  fallbackModel: string,
): ExternalStreamChunk[] {
  const chunks: ExternalStreamChunk[] = [{ type: 'start', runtime: 'anthropic', model: fallbackModel }];
  const isSse = contentType.includes('text/event-stream') || payloadText.includes('data:');
  const items = isSse ? extractSseDataPayloads(payloadText) : [payloadText.trim()];

  let promptTokens = 0;
  let completionTokens = 0;
  const activeBlocks = new Map<number, { id: string; name: string }>();

  for (const item of items) {
    if (!item || item === '[DONE]') continue;
    const obj = asRecord(tryJsonParse(item));
    if (!obj) continue;
    const eventType = typeof obj['type'] === 'string' ? obj['type'] : '';

    if (eventType === 'message_start') {
      const msg = asRecord(obj['message']);
      const u = asRecord(msg?.['usage']);
      if (typeof u?.['input_tokens'] === 'number') promptTokens = u['input_tokens'];
      continue;
    }
    if (eventType === 'message_delta') {
      const u = asRecord(obj['usage']);
      if (typeof u?.['output_tokens'] === 'number') completionTokens = u['output_tokens'];
      continue;
    }
    if (eventType === 'content_block_start') {
      const idx = typeof obj['index'] === 'number' ? obj['index'] : 0;
      const block = asRecord(obj['content_block']);
      if (block?.['type'] === 'tool_use' && typeof block['name'] === 'string') {
        activeBlocks.set(idx, {
          id: typeof block['id'] === 'string' ? block['id'] : `anthropic_call_${idx}`,
          name: block['name'],
        });
      }
      continue;
    }
    if (eventType === 'content_block_delta') {
      const idx = typeof obj['index'] === 'number' ? obj['index'] : 0;
      const delta = asRecord(obj['delta']);
      if (!delta) continue;
      if (delta['type'] === 'thinking_delta' && typeof delta['thinking'] === 'string') {
        chunks.push({ type: 'thinking_delta', runtime: 'anthropic', model: fallbackModel, text: delta['thinking'] });
      } else if (delta['type'] === 'text_delta' && typeof delta['text'] === 'string') {
        chunks.push({ type: 'text_delta', runtime: 'anthropic', model: fallbackModel, text: delta['text'] });
      } else if (delta['type'] === 'input_json_delta' && typeof delta['partial_json'] === 'string') {
        const block = activeBlocks.get(idx);
        if (block) {
          chunks.push({
            type: 'toolcall_delta',
            runtime: 'anthropic',
            model: fallbackModel,
            toolCallId: block.id,
            toolName: block.name,
            argsDelta: delta['partial_json'],
          });
        }
      }
      continue;
    }
    const contentBlocks = Array.isArray(obj['content']) ? obj['content'] : [];
    const u = asRecord(obj['usage']);
    if (typeof u?.['input_tokens'] === 'number') promptTokens = u['input_tokens'];
    if (typeof u?.['output_tokens'] === 'number') completionTokens = u['output_tokens'];
    for (let i = 0; i < contentBlocks.length; i++) {
      const blk = asRecord(contentBlocks[i]);
      if (!blk) continue;
      if (blk['type'] === 'thinking' && typeof blk['thinking'] === 'string') {
        chunks.push({ type: 'thinking_delta', runtime: 'anthropic', model: fallbackModel, text: blk['thinking'] });
      } else if (blk['type'] === 'text' && typeof blk['text'] === 'string') {
        chunks.push({ type: 'text_delta', runtime: 'anthropic', model: fallbackModel, text: blk['text'] });
      } else if (blk['type'] === 'tool_use' && typeof blk['name'] === 'string') {
        chunks.push({
          type: 'toolcall_delta',
          runtime: 'anthropic',
          model: fallbackModel,
          toolCallId: typeof blk['id'] === 'string' ? blk['id'] : `anthropic_call_${i}`,
          toolName: blk['name'],
          argsDelta: JSON.stringify(blk['input'] ?? {}),
        });
      }
    }
  }

  chunks.push({
    type: 'finish',
    runtime: 'anthropic',
    model: fallbackModel,
    usage: { promptTokens, completionTokens, totalTokens: promptTokens + completionTokens },
  });
  return chunks;
}

export function parseMcpJsonRpcPayload(payloadText: string, contentType: string): Record<string, unknown> {
  const isSse = contentType.includes('text/event-stream') || payloadText.includes('data:');
  const items = isSse ? extractSseDataPayloads(payloadText) : [payloadText.trim()];
  for (let i = items.length - 1; i >= 0; i--) {
    const item = items[i];
    if (!item || item === '[DONE]') continue;
    const obj = asRecord(tryJsonParse(item));
    if (obj && ('result' in obj || 'error' in obj)) {
      return obj;
    }
  }
  return {};
}
