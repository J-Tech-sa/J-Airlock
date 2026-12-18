// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { describe, it } from 'node:test';
import {
  AIRLOCK_ERROR_CODES,
  AirlockBudgetExceededError,
  AirlockEgressDisabledError,
  AirlockForbiddenError,
  AirlockLoopTrippedError,
  CANONICAL_EXTERNAL_RUNTIME_IDS,
  ExternalSsrfDeniedError,
  PRCExternalDeniedError,
  ZatcaExternalDeniedError,
} from '../../schema/index.js';
import type { DnsLookupFn, ExternalFetchTransport } from '../../policy/index.js';
import { AirlockToggleStore } from '../toggle-store.js';
import { EXTERNAL_RUNTIME_ADAPTERS, invokeMcpHttpSseRpc } from '../runtime-adapters.js';
import { routeLocalFirstWithFailover } from '../router.js';
import { createDoor1EgressAirlock } from '../door1-airlock.js';

const PUBLIC_DNS_MOCK: DnsLookupFn = async () => [{ address: '93.184.216.34', family: 4 }];
const LOCAL_DNS_MOCK: DnsLookupFn = async () => [{ address: '127.0.0.1', family: 4 }];

describe('Door 1 Toggle Store, Precedence, 8 Runtimes, Routing & Budget/Loop Guards', () => {
  it('defaults masterEnabled and all 8 runtimes to false and enforces Rule B admin RBAC', () => {
    const store = new AirlockToggleStore();
    const snap = store.getSnapshot();
    assert.equal(snap.masterEnabled, false);
    assert.equal(store.isMasterEnabled(), false);
    assert.equal(store.hasActiveExternalModel(), false);
    for (const id of CANONICAL_EXTERNAL_RUNTIME_IDS) {
      assert.equal(snap.runtimes[id], false);
      assert.equal(store.isRuntimeEnabled(id), false);
    }

    assert.throws(() => store.setToggleState({ masterEnabled: true }, 'auditor'), AirlockForbiddenError);
    assert.throws(() => store.setToggleState({ masterEnabled: true }, 'user'), AirlockForbiddenError);
    assert.throws(() => store.setToggleState({ masterEnabled: true }, 'team'), AirlockForbiddenError);

    const enabled = store.setToggleState({ masterEnabled: true, enableAll: true }, 'admin');
    assert.equal(enabled.masterEnabled, true);
    assert.equal(enabled.runtimes.openai, true);
    assert.equal(enabled.runtimes.ollama, true);
    // mcp_http_sse stays false unless includeRemoteMcp === true
    assert.equal(enabled.runtimes.mcp_http_sse, false);
    assert.equal(store.hasActiveExternalModel(), true);

    const withMcp = store.setToggleState(
      { enableAll: true, includeRemoteMcp: true },
      'admin',
    );
    assert.equal(withMcp.runtimes.mcp_http_sse, true);
  });

  it('enforces J_AIRLOCK_AIRGAP_LOCK, extraAirgapEnvKeys, and strict-airgap profile fail-closed', () => {
    const envStore = new AirlockToggleStore({ env: { J_AIRLOCK_AIRGAP_LOCK: '1' } });
    assert.equal(envStore.isAirgapLocked(), true);
    assert.equal(envStore.isMasterEnabled(), false);
    assert.throws(
      () => envStore.setToggleState({ masterEnabled: true }, 'admin'),
      (err: unknown) =>
        err instanceof AirlockEgressDisabledError &&
        err.code === AIRLOCK_ERROR_CODES.EGRESS_DISABLED &&
        err.details?.['reasonCode'] === AIRLOCK_ERROR_CODES.SOVEREIGN_AIRGAP_LOCKED,
    );

    const customLockStore = new AirlockToggleStore({
      env: { CUSTOM_AIRGAP_LOCK: '1' },
      extraAirgapEnvKeys: ['CUSTOM_AIRGAP_LOCK'],
    });
    assert.equal(customLockStore.isAirgapLocked(), true);

    const strictProfileStore = new AirlockToggleStore({ profile: 'strict-airgap' });
    assert.equal(strictProfileStore.isAirgapLocked(), true);
    assert.throws(
      () => strictProfileStore.assertReadyForRuntime('ollama'),
      (err: unknown) =>
        err instanceof AirlockEgressDisabledError &&
        err.code === AIRLOCK_ERROR_CODES.EGRESS_DISABLED &&
        err.details?.['reasonCode'] === AIRLOCK_ERROR_CODES.SOVEREIGN_AIRGAP_LOCKED,
    );
  });

  it('persists toggle state atomically (0o700 dir, 0o600 file), validates baseUrls on save & load, and rejects symlinks', () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'j-airlock-toggles-'));
    try {
      const stateDir = path.join(tmpRoot, 'secure-state');
      const filePath = path.join(stateDir, 'toggles.json');
      const store = new AirlockToggleStore({ filePath });

      assert.throws(
        () => store.setToggleState({ baseUrls: { openai: 'https://api.deepseek.com/v1' } }, 'admin'),
        PRCExternalDeniedError,
      );
      assert.throws(
        () => store.setToggleState({ baseUrls: { openai: 'http://169.254.169.254/latest' } }, 'admin'),
        ExternalSsrfDeniedError,
      );

      store.setToggleState(
        {
          masterEnabled: true,
          runtimes: { ollama: true, openai: true },
          baseUrls: { ollama: 'http://127.0.0.1:11434', openai: 'https://api.openai.com/v1' },
        },
        'admin',
      );

      const dirMode = fs.statSync(stateDir).mode & 0o777;
      const fileMode = fs.statSync(filePath).mode & 0o777;
      assert.equal(dirMode, 0o700);
      assert.equal(fileMode, 0o600);

      const reloaded = new AirlockToggleStore({ filePath });
      assert.equal(reloaded.isMasterEnabled(), true);
      assert.equal(reloaded.isRuntimeEnabled('ollama'), true);
      assert.equal(reloaded.getBaseUrl('openai'), 'https://api.openai.com/v1');

      // Tampering persisted file with a PRC baseUrl fails closed on load
      fs.writeFileSync(
        filePath,
        JSON.stringify({
          masterEnabled: true,
          runtimes: { openai: true },
          baseUrls: { openai: 'https://dashscope.aliyuncs.com/v1' },
        }),
        'utf8',
      );
      assert.throws(() => new AirlockToggleStore({ filePath }), PRCExternalDeniedError);

      // Symlinked toggle file fails closed on load
      const linkPath = path.join(stateDir, 'symlink-toggles.json');
      fs.symlinkSync(filePath, linkPath);
      assert.throws(() => new AirlockToggleStore({ filePath: linkPath }), /symlinked/i);
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  it('evaluates 403 PRC and 403 ZATCA BEFORE ERR_AIRLOCK_EGRESS_DISABLED even when Door 1 is OFF', async () => {
    const airlock = createDoor1EgressAirlock();
    try {
      // 1. PRC domain blocked with 403 before 503
      await assert.rejects(
        () =>
          airlock.invoke({
            runtime: 'openai_compatible',
            baseUrl: 'https://api.deepseek.com/v1',
            prompt: 'Hello',
          }),
        PRCExternalDeniedError,
      );

      // 2. PRC model blocked with 403 before 503
      await assert.rejects(
        () =>
          airlock.invoke({
            runtime: 'ollama',
            model: 'qwen-2.5-14b-instruct',
            prompt: 'Hello',
          }),
        PRCExternalDeniedError,
      );

      // 3. ZATCA preservation on external egress blocked with 403 before 503
      await assert.rejects(
        () =>
          airlock.invoke({
            runtime: 'openai',
            prompt: 'Verify VAT 310123456789013',
            preserveCorporateZatcaVat: true,
            boundaryContext: 'external_egress',
          }),
        ZatcaExternalDeniedError,
      );

      // 4. Clean non-PRC request with Door 1 OFF fails closed with ERR_AIRLOCK_EGRESS_DISABLED and 0.0 B WAN
      await assert.rejects(
        () => airlock.invoke({ runtime: 'openai', prompt: 'Hello' }),
        (err: unknown) =>
          err instanceof AirlockEgressDisabledError &&
          err.code === AIRLOCK_ERROR_CODES.EGRESS_DISABLED &&
          err.status === 503 &&
          err.details?.['wanEgressBytes'] === 0,
      );
      assert.equal(airlock.getStatus().wanEgressBytes, 0);
    } finally {
      await airlock.close();
    }
  });

  it('strips $schema/$id/strict from tools and builds exact headers/protocols across all 8 runtimes via safeExternalFetch', async () => {
    const seenRequests: Array<{ url: string; headers: Record<string, string>; body: Record<string, unknown> }> = [];
    const mockTransport: ExternalFetchTransport = async (url, init) => {
      const headers = new Headers(init.headers);
      const hdrObj: Record<string, string> = {};
      headers.forEach((v, k) => {
        hdrObj[k.toLowerCase()] = v;
      });
      const bodyObj = init.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {};
      seenRequests.push({ url, headers: hdrObj, body: bodyObj });

      if (url.includes('/api/chat')) {
        return new Response(
          `${JSON.stringify({ message: { role: 'assistant', content: 'ok-ollama' }, done: false })}\n${JSON.stringify({ message: { role: 'assistant', content: '' }, done: true, prompt_eval_count: 10, eval_count: 5 })}\n`,
          { status: 200, headers: { 'content-type': 'application/x-ndjson' } },
        );
      }
      if (url.includes('generativelanguage.googleapis.com')) {
        return new Response(
          `data: ${JSON.stringify({ candidates: [{ content: { parts: [{ text: 'ok-gemini' }] } }], usageMetadata: { promptTokenCount: 8, candidatesTokenCount: 4, totalTokenCount: 12 } })}\n\n`,
          { status: 200, headers: { 'content-type': 'text/event-stream' } },
        );
      }
      if (url.includes('api.anthropic.com')) {
        return new Response(
          [
            `data: ${JSON.stringify({ type: 'message_start', message: { usage: { input_tokens: 9 } } })}`,
            `data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: 'ok-anthropic' } })}`,
            `data: ${JSON.stringify({ type: 'message_delta', usage: { output_tokens: 6 } })}`,
          ].join('\n\n'),
          { status: 200, headers: { 'content-type': 'text/event-stream' } },
        );
      }
      if (url.includes('mcp.example.com')) {
        return new Response(
          JSON.stringify({ jsonrpc: '2.0', id: 1, result: { tools: [{ name: 'ping' }] } }),
          { status: 200, headers: { 'content-type': 'application/json', 'mcp-session-id': 'mcp-123' } },
        );
      }
      return new Response(
        JSON.stringify({
          model: 'test-model',
          choices: [{ message: { role: 'assistant', content: 'ok-openai' } }],
          usage: { prompt_tokens: 12, completion_tokens: 7, total_tokens: 19 },
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    };

    const tools = [
      {
        name: 'book_flight',
        description: 'Book flight',
        $schema: 'https://json-schema.org/draft/2020-12/schema',
        $id: 'urn:tool:book_flight',
        strict: true,
        parameters: {
          type: 'object',
          $schema: 'https://json-schema.org/draft/2020-12/schema',
          strict: true,
          properties: { city: { type: 'string' } },
        },
      },
    ];

    // Private openai_compatible fails closed unless allowPrivateNetwork: true
    await assert.rejects(
      () =>
        EXTERNAL_RUNTIME_ADAPTERS.openai_compatible.invoke({
          apiKey: 'test-secret-key',
          prompt: 'Hi',
          transport: mockTransport,
        }),
      ExternalSsrfDeniedError,
    );

    for (const runtimeId of ['ollama', 'lmstudio', 'openai', 'gemini', 'anthropic', 'grok', 'openai_compatible'] as const) {
      const res = await EXTERNAL_RUNTIME_ADAPTERS[runtimeId].invoke({
        apiKey: 'test-secret-key',
        prompt: 'Hi',
        tools,
        allowPrivateNetwork: runtimeId === 'openai_compatible' ? true : undefined,
        stream: runtimeId === 'gemini' || runtimeId === 'anthropic' || runtimeId === 'ollama',
        dnsLookup: runtimeId === 'ollama' || runtimeId === 'lmstudio' || runtimeId === 'openai_compatible'
          ? LOCAL_DNS_MOCK
          : PUBLIC_DNS_MOCK,
        transport: mockTransport,
      });
      assert.ok(res.chunks.some((c) => c.type === 'text_delta'));
    }

    const mcpRes = await invokeMcpHttpSseRpc({
      action: 'list_tools',
      endpoint: 'https://mcp.example.com/mcp',
      dnsLookup: PUBLIC_DNS_MOCK,
      transport: mockTransport,
    });
    assert.equal(mcpRes.ok, true);
    assert.equal(mcpRes.mcpSessionId, 'mcp-123');
    assert.equal(mcpRes.tools?.length, 1);

    const geminiReq = seenRequests.find((r) => r.url.includes('generativelanguage.googleapis.com'));
    assert.equal(geminiReq?.headers['x-goog-api-key'], 'test-secret-key');
    assert.equal(geminiReq?.url.includes('key='), false);

    const anthropicReq = seenRequests.find((r) => r.url.includes('api.anthropic.com'));
    assert.equal(anthropicReq?.headers['x-api-key'], 'test-secret-key');
    assert.equal(anthropicReq?.headers['anthropic-version'], '2023-06-01');

    const openaiReq = seenRequests.find((r) => r.url.includes('api.openai.com'));
    assert.equal(openaiReq?.headers['authorization'], 'Bearer test-secret-key');

    for (const req of seenRequests) {
      const bodyStr = JSON.stringify(req.body);
      assert.equal(bodyStr.includes('"$schema"'), false);
      assert.equal(bodyStr.includes('"$id"'), false);
      assert.equal(bodyStr.includes('"strict"'), false);
    }
  });

  it('routes local-first with failover, skips OFF runtimes, and NEVER fails over on 403 or 429', async () => {
    const toggleStore = new AirlockToggleStore();
    toggleStore.setToggleState(
      {
        masterEnabled: true,
        runtimes: { ollama: true, lmstudio: false, openai: true },
      },
      'admin',
    );

    const visited: string[] = [];
    const transport: ExternalFetchTransport = async (url) => {
      visited.push(url);
      if (url.includes('11434')) {
        const err = new Error('Connection refused') as Error & { code: string };
        err.code = 'ECONNREFUSED';
        throw err;
      }
      return new Response(
        JSON.stringify({
          choices: [{ message: { content: 'cloud-fallback-ok' } }],
          usage: { prompt_tokens: 5, completion_tokens: 5, total_tokens: 10 },
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    };

    const res = await routeLocalFirstWithFailover({
      toggleStore,
      allowCloudEscalation: true,
      localTrunkFn: async () => {
        const err = new Error('local trunk offline') as Error & { code: string };
        err.code = 'ERR_LOCAL_TRUNK_UNAVAILABLE';
        throw err;
      },
      request: {
        prompt: 'Status check',
        apiKey: 'sk-test-token',
        dnsLookup: PUBLIC_DNS_MOCK,
        transport,
      },
    });
    assert.equal(res.runtime, 'openai');
    assert.equal(res.escalationKind, 'local_to_cloud');
    assert.equal(visited.some((u) => u.includes('1234')), false);

    // Non-bypass: PRC 403 thrown by localTrunkFn NEVER fails over to ollama/openai
    const beforeCount = visited.length;
    await assert.rejects(
      () =>
        routeLocalFirstWithFailover({
          toggleStore,
          allowCloudEscalation: true,
          localTrunkFn: async () => {
            throw new PRCExternalDeniedError('PRC model denied', 'prc_model');
          },
          request: { prompt: 'Test', dnsLookup: PUBLIC_DNS_MOCK, transport },
        }),
      PRCExternalDeniedError,
    );
    assert.equal(visited.length, beforeCount);
  });

  it('halts runaway spend and identical call loops with HTTP 429 at 0.0 B WAN egress', async () => {
    let transportHits = 0;
    const transport: ExternalFetchTransport = async () => {
      transportHits += 1;
      return new Response(
        JSON.stringify({
          choices: [{ message: { content: 'ok' } }],
          usage: { prompt_tokens: 50, completion_tokens: 50, total_tokens: 100 },
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    };

    const budgetAirlock = createDoor1EgressAirlock({
      config: { budgetCaps: { maxSessionTokens: 500, maxTurnsPerSession: 5 } },
    });
    budgetAirlock.toggleStore.setToggleState({ masterEnabled: true, runtimes: { ollama: true } }, 'admin');
    try {
      await assert.rejects(
        () =>
          budgetAirlock.invoke({
            runtime: 'ollama',
            estimatedPromptTokens: 400,
            maxTokens: 200,
            prompt: 'Too many tokens',
            transport,
          }),
        (err: unknown) =>
          err instanceof AirlockBudgetExceededError && err.status === 429 && err.limitKind === 'token_cap',
      );
      assert.equal(transportHits, 0);
    } finally {
      await budgetAirlock.close();
    }

    const loopAirlock = createDoor1EgressAirlock();
    loopAirlock.toggleStore.setToggleState({ masterEnabled: true, runtimes: { ollama: true } }, 'admin');
    try {
      const req = {
        runtime: 'ollama' as const,
        prompt: 'repeat same call',
        estimatedPromptTokens: 10,
        maxTokens: 20,
        transport,
      };
      await loopAirlock.invoke(req);
      await loopAirlock.invoke(req);
      await assert.rejects(
        () => loopAirlock.invoke(req),
        (err: unknown) =>
          err instanceof AirlockLoopTrippedError &&
          err.status === 429 &&
          err.tripKind === 'identical_call',
      );
      assert.equal(transportHits, 2);
    } finally {
      await loopAirlock.close();
    }
  });
});
