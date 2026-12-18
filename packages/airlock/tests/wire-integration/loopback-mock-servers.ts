// SPDX-License-Identifier: Apache-2.0
import http, { type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { CanonicalExternalRuntimeId } from '../../src/schema/index.js';

export interface RecordedLoopbackRequest {
  readonly runtimeHint: string;
  readonly method: string;
  readonly url: string;
  readonly headers: Readonly<Record<string, string | string[] | undefined>>;
  readonly body: string;
}

export interface SlowStreamStats {
  readonly startedCount: number;
  readonly abortedCount: number;
  readonly serverSocketClosedCount: number;
}

export interface LoopbackMockCluster {
  readonly primaryBaseUrl: string;
  readonly baseUrls: Readonly<Record<CanonicalExternalRuntimeId, string>>;
  readonly redirectUrl: string;
  readonly slowStreamUrl: string;
  readonly requests: readonly RecordedLoopbackRequest[];
  getSlowStreamStats(): SlowStreamStats;
  waitForSlowStreamClose(timeoutMs?: number): Promise<SlowStreamStats>;
  close(): Promise<void>;
}

interface InternalClusterState {
  readonly requests: RecordedLoopbackRequest[];
  readonly activeTimers: Set<ReturnType<typeof setTimeout>>;
  readonly openSlowResponses: Set<ServerResponse>;
  readonly slowCloseWaiters: Set<() => void>;
  startedCount: number;
  abortedCount: number;
  serverSocketClosedCount: number;
  mcpSessionSeq: number;
}

function readRequestBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer) => chunks.push(chunk));
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function parseJsonBody(raw: string): Record<string, unknown> {
  try {
    const parsed: unknown = JSON.parse(raw);
    return typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : {};
  } catch {
    return {};
  }
}

function writeChunkedFrames(
  res: ServerResponse,
  status: number,
  contentType: string,
  frames: readonly string[],
  state: InternalClusterState,
  extraHeaders?: Readonly<Record<string, string>>,
): void {
  res.writeHead(status, {
    'content-type': contentType,
    'cache-control': 'no-cache',
    connection: 'close',
    ...(extraHeaders ?? {}),
  });
  res.flushHeaders();
  let idx = 0;
  const emitNext = (): void => {
    if (res.destroyed || res.writableEnded) return;
    if (idx >= frames.length) {
      res.end();
      return;
    }
    const frame = frames[idx];
    idx += 1;
    if (frame !== undefined) res.write(frame);
    const t = setTimeout(() => {
      state.activeTimers.delete(t);
      emitNext();
    }, 3);
    state.activeTimers.add(t);
  };
  emitNext();
}

function buildOllamaFrames(model: string): readonly string[] {
  return [
    `${JSON.stringify({ model, message: { role: 'assistant', thinking: 'Checking weather tool.', content: '' }, done: false })}\n`,
    `${JSON.stringify({
      model,
      message: {
        role: 'assistant',
        content: 'Riyadh forecast requested.',
        tool_calls: [{ id: 'ollama_tc_1', function: { name: 'lookup_weather', arguments: { city: 'Riyadh' } } }],
      },
      done: false,
    })}\n`,
    `${JSON.stringify({ model, done: true, prompt_eval_count: 12, eval_count: 8 })}\n`,
  ];
}

function buildOpenAiSseFrames(kind: 'openai' | 'lmstudio' | 'grok' | 'openai_compatible', model: string): readonly string[] {
  const sse = (payload: unknown): string => `data: ${JSON.stringify(payload)}\n\n`;
  if (kind === 'grok') {
    return [
      sse({ id: 'grok-1', model, choices: [{ index: 0, delta: { role: 'assistant', reasoning_content: 'Evaluating city weather.' } }] }),
      sse({
        id: 'grok-1',
        model,
        choices: [{ index: 0, delta: { content: 'Calling tool. ', tool_calls: [{ index: 0, id: 'grok_tc_1', type: 'function', function: { name: 'lookup_weather', arguments: '{"city":"Riyadh"}' } }] } }],
      }),
      sse({ id: 'grok-1', model, choices: [{ index: 0, delta: {}, finish_reason: 'tool_calls' }], usage: { prompt_tokens: 15, completion_tokens: 10, total_tokens: 25 } }),
      'data: [DONE]\n\n',
    ];
  }
  if (kind === 'openai') {
    return [
      sse({ id: 'oai-1', model, choices: [{ index: 0, delta: { role: 'assistant', content: 'Looking up ' } }] }),
      sse({ id: 'oai-1', model, choices: [{ index: 0, delta: { tool_calls: [{ index: 0, id: 'oai_tc_1', type: 'function', function: { name: 'lookup_weather', arguments: '{"city":' } }] } }] }),
      sse({ id: 'oai-1', model, choices: [{ index: 0, delta: { tool_calls: [{ index: 0, function: { arguments: '"Riyadh"}' } }] } }] }),
      sse({ id: 'oai-1', model, choices: [{ index: 0, delta: {}, finish_reason: 'tool_calls' }], usage: { prompt_tokens: 16, completion_tokens: 11, total_tokens: 27 } }),
      'data: [DONE]\n\n',
    ];
  }
  return [
    sse({ id: `${kind}-1`, model, choices: [{ index: 0, delta: { role: 'assistant', content: `Stream from ${kind}.` } }] }),
    sse({
      id: `${kind}-1`,
      model,
      choices: [{ index: 0, delta: { tool_calls: [{ index: 0, id: `${kind}_tc_1`, type: 'function', function: { name: 'lookup_weather', arguments: '{"city":"Riyadh"}' } }] } }],
    }),
    sse({ id: `${kind}-1`, model, choices: [{ index: 0, delta: {}, finish_reason: 'tool_calls' }], usage: { prompt_tokens: 14, completion_tokens: 9, total_tokens: 23 } }),
    'data: [DONE]\n\n',
  ];
}

function buildGeminiSseFrames(): readonly string[] {
  const sse = (payload: unknown): string => `data: ${JSON.stringify(payload)}\n\n`;
  return [
    sse({ candidates: [{ content: { role: 'model', parts: [{ thought: true, text: 'Preparing weather lookup.' }] } }] }),
    sse({ candidates: [{ content: { role: 'model', parts: [{ text: 'Checking Riyadh weather.' }] } }] }),
    sse({
      candidates: [{ content: { role: 'model', parts: [{ functionCall: { name: 'lookup_weather', args: { city: 'Riyadh' } } }] }, finishReason: 'STOP' }],
      usageMetadata: { promptTokenCount: 11, candidatesTokenCount: 7, totalTokenCount: 18 },
    }),
  ];
}

function buildAnthropicSseFrames(model: string): readonly string[] {
  const ev = (name: string, payload: unknown): string => `event: ${name}\ndata: ${JSON.stringify(payload)}\n\n`;
  return [
    ev('message_start', { type: 'message_start', message: { id: 'msg_1', model, usage: { input_tokens: 18 } } }),
    ev('content_block_start', { type: 'content_block_start', index: 0, content_block: { type: 'thinking', thinking: '' } }),
    ev('content_block_delta', { type: 'content_block_delta', index: 0, delta: { type: 'thinking_delta', thinking: 'Reasoning over city.' } }),
    ev('content_block_start', { type: 'content_block_start', index: 1, content_block: { type: 'text', text: '' } }),
    ev('content_block_delta', { type: 'content_block_delta', index: 1, delta: { type: 'text_delta', text: 'Calling tool.' } }),
    ev('content_block_start', { type: 'content_block_start', index: 2, content_block: { type: 'tool_use', id: 'anth_tc_1', name: 'lookup_weather', input: {} } }),
    ev('content_block_delta', { type: 'content_block_delta', index: 2, delta: { type: 'input_json_delta', partial_json: '{"city":' } }),
    ev('content_block_delta', { type: 'content_block_delta', index: 2, delta: { type: 'input_json_delta', partial_json: '"Riyadh"}' } }),
    ev('message_delta', { type: 'message_delta', delta: { stop_reason: 'tool_use' }, usage: { output_tokens: 12 } }),
    ev('message_stop', { type: 'message_stop' }),
  ];
}

function handleMcpPost(req: IncomingMessage, res: ServerResponse, body: Record<string, unknown>, state: InternalClusterState): void {
  const method = typeof body['method'] === 'string' ? body['method'] : 'tools/list';
  const id = body['id'] ?? 1;
  const incomingSess = typeof req.headers['mcp-session-id'] === 'string' ? req.headers['mcp-session-id'] : undefined;
  const sessionId = incomingSess ?? `mcp-sess-${++state.mcpSessionSeq}`;
  const params = (typeof body['params'] === 'object' && body['params'] !== null ? body['params'] : {}) as Record<string, unknown>;

  let result: Record<string, unknown>;
  if (method === 'tools/call') {
    const toolName = typeof params['name'] === 'string' ? params['name'] : 'lookup_weather';
    const toolArgs = params['arguments'] ?? { city: 'Riyadh' };
    result = {
      content: [{ type: 'text', text: 'Riyadh 34C clear' }],
      toolCall: { id: 'mcp_tc_1', name: toolName, arguments: toolArgs },
    };
  } else {
    result = {
      tools: [
        {
          name: 'lookup_weather',
          description: 'Lookup city weather',
          inputSchema: { type: 'object', properties: { city: { type: 'string' } } },
        },
      ],
    };
  }

  const sseFrame = `event: message\ndata: ${JSON.stringify({ jsonrpc: '2.0', id, result })}\n\n`;
  writeChunkedFrames(res, 200, 'text/event-stream', [sseFrame], state, { 'mcp-session-id': sessionId });
}

function handleSlowStream(req: IncomingMessage, res: ServerResponse, state: InternalClusterState): void {
  state.startedCount += 1;
  state.openSlowResponses.add(res);
  let recordedAbort = false;
  let recordedSocketClose = false;

  const notifyWaiters = (): void => {
    for (const cb of state.slowCloseWaiters) cb();
  };

  res.on('close', () => {
    state.openSlowResponses.delete(res);
    if (!res.writableEnded && !recordedAbort) {
      recordedAbort = true;
      state.abortedCount += 1;
      notifyWaiters();
    }
  });

  req.socket.on('close', () => {
    if (!recordedSocketClose) {
      recordedSocketClose = true;
      state.serverSocketClosedCount += 1;
      notifyWaiters();
    }
  });

  res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache' });
  res.flushHeaders();
  res.write('data: {"type":"chunk","seq":1,"text":"initial"}\n\n');
}

function createLoopbackHandler(
  state: InternalClusterState,
  forcedChatKind?: 'openai' | 'grok' | 'openai_compatible',
): (req: IncomingMessage, res: ServerResponse) => void {
  return (req, res) => {
    void (async () => {
      const rawBody = await readRequestBody(req);
      const urlObj = new URL(req.url ?? '/', 'http://127.0.0.1');
      const pathname = urlObj.pathname;
      const body = parseJsonBody(rawBody);
      const model = typeof body['model'] === 'string' ? body['model'] : 'loopback-model';
      const hint = forcedChatKind ?? pathname;
      state.requests.push({ runtimeHint: hint, method: req.method ?? 'GET', url: req.url ?? '/', headers: req.headers, body: rawBody });

      if (pathname === '/redirect-302') {
        res.writeHead(302, { location: 'http://127.0.0.1/chat/completions', connection: 'close' });
        res.end();
        return;
      }
      if (pathname === '/slow-stream') {
        handleSlowStream(req, res, state);
        return;
      }
      if (pathname === '/api/chat') {
        writeChunkedFrames(res, 200, 'application/x-ndjson', buildOllamaFrames(model), state);
        return;
      }
      if (pathname === '/v1/chat/completions') {
        writeChunkedFrames(res, 200, 'text/event-stream', buildOpenAiSseFrames('lmstudio', model), state);
        return;
      }
      if (pathname === '/chat/completions') {
        const kind =
          forcedChatKind ??
          (model.toLowerCase().includes('grok')
            ? 'grok'
            : model.toLowerCase().includes('compat')
              ? 'openai_compatible'
              : 'openai');
        writeChunkedFrames(res, 200, 'text/event-stream', buildOpenAiSseFrames(kind, model), state);
        return;
      }
      if (pathname.startsWith('/models/') && pathname.includes(':streamGenerateContent')) {
        writeChunkedFrames(res, 200, 'text/event-stream', buildGeminiSseFrames(), state);
        return;
      }
      if (pathname === '/messages') {
        writeChunkedFrames(res, 200, 'text/event-stream', buildAnthropicSseFrames(model), state);
        return;
      }
      if (pathname === '/mcp') {
        handleMcpPost(req, res, body, state);
        return;
      }
      res.writeHead(404, { 'content-type': 'application/json', connection: 'close' });
      res.end(JSON.stringify({ error: 'Not found', pathname }));
    })();
  };
}

function listenLoopback(server: http.Server): Promise<number> {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      server.off('error', reject);
      const addr = server.address() as AddressInfo | null;
      if (!addr || typeof addr.port !== 'number') {
        reject(new Error('Failed to bind ephemeral 127.0.0.1 port'));
        return;
      }
      resolve(addr.port);
    });
  });
}

function closeServer(server: http.Server): Promise<void> {
  return new Promise((resolve) => {
    server.closeAllConnections?.();
    server.close(() => resolve());
  });
}

export async function startLoopbackMockServers(): Promise<LoopbackMockCluster> {
  const state: InternalClusterState = {
    requests: [],
    activeTimers: new Set(),
    openSlowResponses: new Set(),
    slowCloseWaiters: new Set(),
    startedCount: 0,
    abortedCount: 0,
    serverSocketClosedCount: 0,
    mcpSessionSeq: 0,
  };

  const primaryServer = http.createServer(createLoopbackHandler(state));
  const grokServer = http.createServer(createLoopbackHandler(state, 'grok'));
  const compatServer = http.createServer(createLoopbackHandler(state, 'openai_compatible'));

  const [primaryPort, grokPort, compatPort] = await Promise.all([
    listenLoopback(primaryServer),
    listenLoopback(grokServer),
    listenLoopback(compatServer),
  ]);

  const primaryBaseUrl = `http://127.0.0.1:${primaryPort}`;
  const baseUrls: Record<CanonicalExternalRuntimeId, string> = {
    ollama: primaryBaseUrl,
    lmstudio: primaryBaseUrl,
    openai: primaryBaseUrl,
    grok: `http://127.0.0.1:${grokPort}`,
    openai_compatible: `http://127.0.0.1:${compatPort}`,
    gemini: primaryBaseUrl,
    anthropic: primaryBaseUrl,
    mcp_http_sse: `${primaryBaseUrl}/mcp`,
  };

  const getSlowStreamStats = (): SlowStreamStats => ({
    startedCount: state.startedCount,
    abortedCount: state.abortedCount,
    serverSocketClosedCount: state.serverSocketClosedCount,
  });

  const waitForSlowStreamClose = (timeoutMs = 3_000): Promise<SlowStreamStats> => {
    if (state.abortedCount > 0 && state.serverSocketClosedCount > 0) {
      return Promise.resolve(getSlowStreamStats());
    }
    return new Promise((resolve, reject) => {
      const done = (): void => {
        if (state.abortedCount > 0 && state.serverSocketClosedCount > 0) {
          clearTimeout(timer);
          state.slowCloseWaiters.delete(done);
          resolve(getSlowStreamStats());
        }
      };
      const timer = setTimeout(() => {
        state.slowCloseWaiters.delete(done);
        reject(new Error(`Timed out waiting for server-side slow-stream socket close (${JSON.stringify(getSlowStreamStats())})`));
      }, timeoutMs);
      state.slowCloseWaiters.add(done);
    });
  };

  return {
    primaryBaseUrl,
    baseUrls,
    redirectUrl: `${primaryBaseUrl}/redirect-302`,
    slowStreamUrl: `${primaryBaseUrl}/slow-stream`,
    requests: state.requests,
    getSlowStreamStats,
    waitForSlowStreamClose,
    async close(): Promise<void> {
      for (const timer of state.activeTimers) clearTimeout(timer);
      state.activeTimers.clear();
      for (const res of state.openSlowResponses) res.destroy();
      state.openSlowResponses.clear();
      await Promise.all([closeServer(primaryServer), closeServer(grokServer), closeServer(compatServer)]);
    },
  };
}
