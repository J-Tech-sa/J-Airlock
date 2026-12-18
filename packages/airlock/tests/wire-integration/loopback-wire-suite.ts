// SPDX-License-Identifier: Apache-2.0
import http from 'node:http';
import dnsPromises from 'node:dns/promises';
import {
  AIRLOCK_ERROR_CODES,
  AirlockError,
  CANONICAL_EXTERNAL_RUNTIME_IDS,
  ExternalSsrfDeniedError,
  PRCExternalDeniedError,
  type CanonicalExternalRuntimeId,
  type ExternalStreamChunk,
} from '../../src/schema/index.js';
import { safeExternalFetch } from '../../src/policy/index.js';
import {
  startLoopbackMockServers,
  type LoopbackMockCluster,
  type SlowStreamStats,
} from './loopback-mock-servers.js';
import { buildWireRequest, parseWireStream } from './wire-parsers.js';

interface WanGuardApi {
  readonly active: boolean;
  readonly mode: string;
  getWanEgressBytes(): number;
  getBlockedAttempts(): number;
}

export interface RuntimeLoopbackResult {
  readonly runtime: CanonicalExternalRuntimeId;
  readonly status: number;
  readonly chunkCount: number;
  readonly toolCallCount: number;
  readonly mcpSessionId?: string | undefined;
}

export interface LoopbackWireSuiteResult {
  readonly runtimesVerified: readonly RuntimeLoopbackResult[];
  readonly redirectBlockedCode: string;
  readonly abortSocketStats: SlowStreamStats;
  readonly pinnedIpSucceeded: boolean;
  readonly metadataRebindBlockedCode: string;
  readonly prcRebindBlockedCode: string;
  readonly wanGuardMode: string;
  readonly wanEgressBytes: number;
  readonly wanBlockedAttempts: number;
}

function assertCondition(cond: boolean, message: string): void {
  if (!cond) throw new Error(`LoopbackWireSuite assertion failed: ${message}`);
}

function getWanGuard(): WanGuardApi | undefined {
  const g = globalThis as unknown as { __JAIRLOCK_WAN_GUARD__?: WanGuardApi };
  return g.__JAIRLOCK_WAN_GUARD__;
}

async function expectErrorCode(
  fn: () => Promise<unknown>,
  expectedCode: string,
  expectedStatus?: number,
): Promise<unknown> {
  try {
    await fn();
  } catch (err) {
    const code = (err as { code?: unknown })?.code;
    const status = (err as { status?: unknown })?.status;
    assertCondition(
      code === expectedCode,
      `Expected error code '${expectedCode}', got '${String(code)}' (${err instanceof Error ? err.message : String(err)})`,
    );
    if (expectedStatus !== undefined) {
      assertCondition(status === expectedStatus, `Expected HTTP status ${expectedStatus}, got ${String(status)}`);
    }
    return err;
  }
  throw new Error(`Expected rejection with '${expectedCode}', but call succeeded`);
}

function expectSyncErrorCode(fn: () => unknown, expectedCode: string): void {
  try {
    fn();
  } catch (err) {
    const code = (err as { code?: unknown })?.code;
    assertCondition(
      code === expectedCode,
      `Expected sync error code '${expectedCode}', got '${String(code)}' (${err instanceof Error ? err.message : String(err)})`,
    );
    return;
  }
  throw new Error(`Expected synchronous throw with '${expectedCode}', but call succeeded`);
}

function assertNormalizedToolCallChunks(
  runtime: CanonicalExternalRuntimeId,
  chunks: readonly ExternalStreamChunk[],
): number {
  assertCondition(chunks.some((c) => c.type === 'start'), `${runtime}: missing start chunk`);
  assertCondition(chunks.some((c) => c.type === 'finish'), `${runtime}: missing finish chunk`);
  assertCondition(
    chunks.some((c) => c.type === 'text_delta' && typeof c.text === 'string' && c.text.length > 0),
    `${runtime}: missing non-empty text_delta chunk`,
  );
  if (runtime === 'ollama' || runtime === 'grok' || runtime === 'gemini' || runtime === 'anthropic') {
    assertCondition(
      chunks.some((c) => c.type === 'thinking_delta' && typeof c.text === 'string' && c.text.length > 0),
      `${runtime}: missing non-empty thinking_delta chunk`,
    );
  }
  const toolChunks = chunks.filter(
    (c) => c.type === 'toolcall_delta' && Boolean(c.toolName) && typeof c.argsDelta === 'string' && c.argsDelta.length > 0,
  );
  assertCondition(toolChunks.length > 0, `${runtime}: missing non-empty toolcall_delta chunk`);
  const mergedByCall = new Map<string, string>();
  for (const tc of toolChunks) {
    const key = tc.toolCallId ?? tc.toolName ?? '0';
    mergedByCall.set(key, `${mergedByCall.get(key) ?? ''}${tc.argsDelta ?? ''}`);
  }
  for (const [callId, rawArgs] of mergedByCall.entries()) {
    try {
      JSON.parse(rawArgs);
    } catch {
      throw new Error(`LoopbackWireSuite assertion failed: ${runtime} tool call '${callId}' emitted invalid JSON args '${rawArgs}'`);
    }
  }
  return toolChunks.length;
}

export async function verifyAllEightRuntimesLoopback(
  cluster: LoopbackMockCluster,
): Promise<readonly RuntimeLoopbackResult[]> {
  const results: RuntimeLoopbackResult[] = [];
  for (const runtime of CANONICAL_EXTERNAL_RUNTIME_IDS) {
    const built = buildWireRequest(runtime, {
      baseUrl: cluster.baseUrls[runtime],
      prompt: 'Check weather for Riyadh',
      ...(runtime === 'mcp_http_sse' ? { mcpMethod: 'tools/list' as const } : {}),
    });

    const response = await safeExternalFetch(built.url, {
      method: built.method,
      headers: built.headers,
      body: built.body,
      allowPrivateNetwork: true,
    });
    assertCondition(response.ok && response.status === 200, `${runtime}: expected HTTP 200, got ${response.status}`);
    const contentType = response.headers.get('content-type') ?? '';
    const chunks = await parseWireStream(runtime, response.body, contentType, built.model);
    let toolCallCount = assertNormalizedToolCallChunks(runtime, chunks);

    let mcpSessionId: string | undefined;
    if (runtime === 'mcp_http_sse') {
      mcpSessionId = response.headers.get('mcp-session-id') ?? undefined;
      assertCondition(Boolean(mcpSessionId), 'mcp_http_sse: missing mcp-session-id response header');
      const callReq = buildWireRequest('mcp_http_sse', {
        baseUrl: cluster.baseUrls.mcp_http_sse,
        prompt: 'Call lookup_weather',
        mcpMethod: 'tools/call',
        mcpSessionId,
        mcpToolName: 'lookup_weather',
        mcpToolArgs: { city: 'Riyadh' },
      });
      const callRes = await safeExternalFetch(callReq.url, {
        method: callReq.method,
        headers: callReq.headers,
        body: callReq.body,
        allowPrivateNetwork: true,
      });
      assertCondition(callRes.ok, `mcp_http_sse tools/call failed with HTTP ${callRes.status}`);
      assertCondition(
        callRes.headers.get('mcp-session-id') === mcpSessionId,
        'mcp_http_sse: session id mismatch across tools/list -> tools/call',
      );
      const callChunks = await parseWireStream(
        'mcp_http_sse',
        callRes.body,
        callRes.headers.get('content-type') ?? '',
        callReq.model,
      );
      toolCallCount += assertNormalizedToolCallChunks('mcp_http_sse', callChunks);
    }

    results.push({
      runtime,
      status: response.status,
      chunkCount: chunks.length,
      toolCallCount,
      ...(mcpSessionId !== undefined ? { mcpSessionId } : {}),
    });
  }
  return results;
}

export async function verifyRedirectAndAbortLoopback(cluster: LoopbackMockCluster): Promise<{
  readonly redirectBlockedCode: string;
  readonly abortSocketStats: SlowStreamStats;
}> {
  const redirectErr = await expectErrorCode(
    () =>
      safeExternalFetch(cluster.redirectUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: '{}',
        allowPrivateNetwork: true,
      }),
    AIRLOCK_ERROR_CODES.EXTERNAL_REDIRECT_BLOCKED,
    403,
  );
  assertCondition(redirectErr instanceof ExternalSsrfDeniedError, '302 must throw ExternalSsrfDeniedError');

  const ac = new AbortController();
  const slowRes = await safeExternalFetch(cluster.slowStreamUrl, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: '{}',
    allowPrivateNetwork: true,
    signal: ac.signal,
  });
  if (!slowRes.ok || !slowRes.body) {
    throw new Error(`slow-stream must return 200 with readable body (got ${slowRes.status})`);
  }
  const reader = slowRes.body.getReader();
  const firstRead = await reader.read();
  const firstText = firstRead.value ? new TextDecoder('utf-8').decode(firstRead.value) : '';
  assertCondition(!firstRead.done && firstText.includes('initial'), 'slow-stream must deliver initial chunk before abort');

  const statsBeforeAbort = cluster.getSlowStreamStats();
  assertCondition(statsBeforeAbort.startedCount >= 1, 'slow-stream server start not recorded');
  ac.abort(new Error('loopback_client_abort'));
  await reader.cancel().catch(() => undefined);
  try {
    reader.releaseLock();
  } catch {
    // Already released by stream cancellation.
  }

  const abortSocketStats = await cluster.waitForSlowStreamClose(3_000);
  assertCondition(abortSocketStats.abortedCount >= 1, 'server did not observe slow-stream abort');
  assertCondition(abortSocketStats.serverSocketClosedCount >= 1, 'server did not observe TCP socket close');

  return {
    redirectBlockedCode: AIRLOCK_ERROR_CODES.EXTERNAL_REDIRECT_BLOCKED,
    abortSocketStats,
  };
}

export async function verifyPinnedIpAndRebindingLoopback(cluster: LoopbackMockCluster): Promise<{
  readonly pinnedIpSucceeded: boolean;
  readonly metadataRebindBlockedCode: string;
  readonly prcRebindBlockedCode: string;
}> {
  const port = new URL(cluster.primaryBaseUrl).port;
  const pinnedUrl = `http://openai.loopback.test:${port}/chat/completions`;
  const reqCountBefore = cluster.requests.length;

  const pinnedRes = await safeExternalFetch(pinnedUrl, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ model: 'gpt-4o-mini', stream: true, messages: [{ role: 'user', content: 'ping' }] }),
    allowPrivateNetwork: true,
    dnsLookup: async () => [{ address: '127.0.0.1', family: 4 }],
  });
  assertCondition(pinnedRes.ok, `Pinned-IP dispatch returned HTTP ${pinnedRes.status}`);
  const pinnedChunks = await parseWireStream(
    'openai',
    pinnedRes.body,
    pinnedRes.headers.get('content-type') ?? '',
    'gpt-4o-mini',
  );
  assertNormalizedToolCallChunks('openai', pinnedChunks);
  assertCondition(
    cluster.requests.length === reqCountBefore + 1,
    'Pinned-IP request did not hit local loopback server',
  );

  const countBeforeBlocks = cluster.requests.length;
  const metaErr = await expectErrorCode(
    () =>
      safeExternalFetch(`http://rebind.loopback.test:${port}/chat/completions`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: '{}',
        allowPrivateNetwork: true,
        dnsLookup: async () => [{ address: '169.254.169.254', family: 4 }],
      }),
    AIRLOCK_ERROR_CODES.EXTERNAL_SSRF_DENIED,
    403,
  );
  assertCondition(metaErr instanceof ExternalSsrfDeniedError, 'Metadata DNS rebinding must throw ExternalSsrfDeniedError');

  const prcErr = await expectErrorCode(
    () =>
      safeExternalFetch(`http://prc-rebind.loopback.test:${port}/chat/completions`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: '{}',
        allowPrivateNetwork: true,
        dnsLookup: async () => [{ address: '223.5.5.5', family: 4 }],
      }),
    AIRLOCK_ERROR_CODES.PRC_EXTERNAL_DENIED,
    403,
  );
  assertCondition(prcErr instanceof PRCExternalDeniedError, 'PRC DNS rebinding must throw PRCExternalDeniedError');
  assertCondition(
    cluster.requests.length === countBeforeBlocks,
    'Blocked DNS-rebinding requests must fail before socket connect',
  );

  return {
    pinnedIpSucceeded: true,
    metadataRebindBlockedCode: AIRLOCK_ERROR_CODES.EXTERNAL_SSRF_DENIED,
    prcRebindBlockedCode: AIRLOCK_ERROR_CODES.PRC_EXTERNAL_DENIED,
  };
}

export async function verifyWanAndDnsGuardInLoopbackMode(requireGuard = true): Promise<{
  readonly wanGuardMode: string;
  readonly wanEgressBytes: number;
  readonly wanBlockedAttempts: number;
}> {
  const guard = getWanGuard();
  if (!guard || !guard.active) {
    if (requireGuard) {
      throw new AirlockError(
        AIRLOCK_ERROR_CODES.WAN_EGRESS_NONZERO,
        'ERR_WAN_EGRESS_NONZERO: wan-egress-guard.mjs is not active in J_AIRLOCK_ALLOW_LOOPBACK=1 mode',
        { status: 500 },
      );
    }
    return { wanGuardMode: 'inactive', wanEgressBytes: 0, wanBlockedAttempts: 0 };
  }
  assertCondition(
    guard.mode === 'loopback_only_zero_wan',
    `Expected guard mode 'loopback_only_zero_wan', got '${guard.mode}'`,
  );

  await expectErrorCode(() => globalThis.fetch('https://example.com'), AIRLOCK_ERROR_CODES.WAN_EGRESS_NONZERO);
  expectSyncErrorCode(() => http.request('http://1.1.1.1/'), AIRLOCK_ERROR_CODES.WAN_EGRESS_NONZERO);
  await expectErrorCode(() => dnsPromises.lookup('example.com'), AIRLOCK_ERROR_CODES.WAN_EGRESS_NONZERO);

  const wanEgressBytes = guard.getWanEgressBytes();
  const wanBlockedAttempts = guard.getBlockedAttempts();
  assertCondition(wanEgressBytes === 0, `Expected 0.0 B WAN egress, got ${wanEgressBytes}`);
  assertCondition(wanBlockedAttempts >= 3, `Expected >= 3 blocked WAN/DNS attempts, got ${wanBlockedAttempts}`);

  return {
    wanGuardMode: guard.mode,
    wanEgressBytes,
    wanBlockedAttempts,
  };
}

export async function runLoopbackWireSuite(options?: { readonly requireWanGuard?: boolean | undefined }): Promise<LoopbackWireSuiteResult> {
  const cluster = await startLoopbackMockServers();
  try {
    const runtimesVerified = await verifyAllEightRuntimesLoopback(cluster);
    const { redirectBlockedCode, abortSocketStats } = await verifyRedirectAndAbortLoopback(cluster);
    const { pinnedIpSucceeded, metadataRebindBlockedCode, prcRebindBlockedCode } =
      await verifyPinnedIpAndRebindingLoopback(cluster);
    const { wanGuardMode, wanEgressBytes, wanBlockedAttempts } = await verifyWanAndDnsGuardInLoopbackMode(
      options?.requireWanGuard ?? true,
    );

    return {
      runtimesVerified,
      redirectBlockedCode,
      abortSocketStats,
      pinnedIpSucceeded,
      metadataRebindBlockedCode,
      prcRebindBlockedCode,
      wanGuardMode,
      wanEgressBytes,
      wanBlockedAttempts,
    };
  } finally {
    await cluster.close();
  }
}
