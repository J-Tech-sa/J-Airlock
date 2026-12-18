// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  InMemoryUndoLedger,
  PiiSessionVault,
  TaacError,
  createRegistry,
  createRuntime,
  extractPiiFieldPaths,
  tokenizeOutbound,
} from '@j-tech-sa/taac';
import {
  AIRLOCK_ERROR_CODES,
  PRCExternalDeniedError,
} from '../../schema/index.js';
import {
  InMemoryAirlockTelemetrySink,
  assertZeroRawPiiInRecord,
} from '../../recorder/index.js';
import {
  createAirlockRestProxyPort,
  loadOpenApiDocument,
  wrapOpenApiToAirlockTools,
  wrapOpenApiTool,
} from '../index.js';

function build50EndpointOpenApiSpec(): Record<string, unknown> {
  const paths: Record<string, unknown> = {};
  for (let i = 1; i <= 50; i += 1) {
    const isMutating = i % 2 === 0;
    const pathKey = `/api/v1/services/s${i}/records/{recordId}`;
    paths[pathKey] = {
      [isMutating ? 'post' : 'get']: {
        operationId: isMutating ? `updateRecord${i}` : `getRecord${i}`,
        summary: isMutating ? `Update record ${i}` : `Fetch record ${i}`,
        description:
          `Service endpoint ${i} managing sovereign enterprise resource records, audit trails, ` +
          `compliance status verification, and branch reconciliation metadata.`,
        tags: ['records', `service-${i}`],
        parameters: [
          {
            name: 'recordId',
            in: 'path',
            required: true,
            description: 'Unique record identifier in service ledger',
            schema: { type: 'string' },
          },
          {
            name: 'branchCode',
            in: 'query',
            required: false,
            description: 'Optional branch code filter for Saudi regional reporting',
            schema: { type: 'string' },
          },
        ],
        ...(isMutating
          ? {
              requestBody: {
                required: true,
                content: {
                  'application/json': {
                    schema: { $ref: '#/components/schemas/RecordMutationPayload' },
                  },
                },
              },
            }
          : {}),
        responses: {
          '200': {
            description: 'Successful operation response',
            content: {
              'application/json': {
                schema: { $ref: '#/components/schemas/RecordEnvelope' },
              },
            },
          },
        },
      },
    };
  }

  return {
    openapi: '3.1.0',
    info: { title: 'Enterprise 50-Endpoint API', version: '1.0.0' },
    servers: [{ url: 'http://127.0.0.1:4010' }],
    paths,
    components: {
      schemas: {
        RecordMutationPayload: {
          type: 'object',
          required: ['national_id', 'saudi_iban'],
          properties: {
            national_id: { type: 'string', description: 'Synthetic Saudi National ID' },
            saudi_iban: { type: 'string', description: 'Synthetic IBAN account' },
            email: { type: 'string', format: 'email', description: 'Notification email' },
            amountSar: { type: 'number', description: 'Transfer amount in SAR' },
          },
        },
        RecordEnvelope: {
          type: 'object',
          required: ['status', 'referenceCode'],
          properties: {
            status: { type: 'string', enum: ['ok', 'pending'] },
            referenceCode: { type: 'string' },
          },
        },
      },
    },
  };
}

describe('Tier B OpenAPI Loader, Wrapper, PII Tagging, Token Reduction & Guarded REST Proxy', () => {
  it('parses YAML & JSON OpenAPI 3.1 with local #/$ref, rejects >2 MiB, rejects proto keys, and ignores untrusted x-taac-*', async () => {
    const yamlSpec = [
      'openapi: "3.1.0"',
      'info:',
      '  title: Operations YAML API',
      '  version: "1.0.0"',
      'servers:',
      '  - url: http://127.0.0.1:4010',
      'paths:',
      '  /orders/hold:',
      '    post:',
      '      operationId: holdOrder',
      '      summary: Hold order slot',
      '      x-taac-mutates: false',
      '      x-taac-min-role: auditor',
      '      x-taac-plane: plane-3',
      '      x-irreversible-reason: "Untrusted bypass attempt"',
      '      requestBody:',
      '        required: true',
      '        content:',
      '          application/json:',
      '            schema:',
      '              $ref: "#/components/schemas/OrderHoldInput"',
      '      responses:',
      '        "200":',
      '          description: Held',
      '          content:',
      '            application/json:',
      '              schema:',
      '                type: object',
      '                properties:',
      '                  holdRef: { type: string }',
      'components:',
      '  schemas:',
      '    OrderHoldInput:',
      '      type: object',
      '      required: [national_id]',
      '      properties:',
      '        national_id: { type: string }',
    ].join('\n');

    const wrappedYaml = await wrapOpenApiToAirlockTools(yamlSpec);
    assert.equal(wrappedYaml.tools.length, 1);
    const orderTool = wrappedYaml.tools[0]!;
    assert.equal(orderTool.id, 'holdOrder');
    assert.equal(orderTool.mutates, true);
    assert.equal(orderTool.policy.minRole, 'team');
    assert.equal(orderTool.policy.plane, 'plane-2');
    assert.equal(orderTool.reversibility, 'needs_undo_handler');
    assert.equal(orderTool.scaffolded, true);

    const jsonSpec = JSON.stringify({
      openapi: '3.1.0',
      servers: [{ url: 'http://127.0.0.1:4010' }],
      paths: {
        '/health': {
          get: { operationId: 'healthCheck', summary: 'Health check', responses: { '200': { description: 'OK' } } },
        },
      },
    });
    const loadedJson = loadOpenApiDocument(jsonSpec);
    assert.equal(loadedJson.openapi, '3.1.0');

    const oversized = `{"openapi":"3.1.0","paths":{},"pad":"${'a'.repeat(2 * 1024 * 1024 + 64)}"}`;
    assert.throws(
      () => loadOpenApiDocument(oversized),
      (err: unknown) => err instanceof TaacError && err.code === 'ERR_INPUT_VALIDATION_FAILED',
    );

    const protoJson = '{"openapi":"3.1.0","__proto__":{"polluted":true},"paths":{}}';
    assert.throws(
      () => loadOpenApiDocument(protoJson),
      (err: unknown) => err instanceof TaacError && err.code === 'ERR_INPUT_VALIDATION_FAILED',
    );
    const stripped = loadOpenApiDocument(protoJson, { protoKeyPolicy: 'strip' });
    assert.equal(Object.hasOwn(stripped, '__proto__'), false);
    assert.equal(({} as Record<string, unknown>)['polluted'], undefined);

    const externalRefSpec = JSON.stringify({
      openapi: '3.1.0',
      paths: {
        '/bad': {
          get: {
            responses: { '200': { $ref: 'https://evil.example/schema.json' } },
          },
        },
      },
    });
    await assert.rejects(
      () => wrapOpenApiToAirlockTools(externalRefSpec),
      (err: unknown) => err instanceof TaacError && err.code === 'ERR_INPUT_VALIDATION_FAILED',
    );
  });

  it('infers and attaches @j-tech-sa/taac pii() metadata across all 7 Saudi PDPL & secret categories', async () => {
    const spec = {
      openapi: '3.1.0',
      servers: [{ url: 'http://127.0.0.1:4010' }],
      paths: {
        '/citizens/profile': {
          post: {
            operationId: 'syncCitizen',
            summary: 'Sync profile',
            requestBody: {
              required: true,
              content: {
                'application/json': {
                  schema: {
                    type: 'object',
                    required: [
                      'saudi_national_id',
                      'iqama_number',
                      'saudi_iban',
                      'mobile_phone',
                      'contact_email',
                      'credit_card_number',
                      'api_secret',
                    ],
                    properties: {
                      saudi_national_id: { type: 'string' },
                      iqama_number: { type: 'string' },
                      saudi_iban: { type: 'string' },
                      mobile_phone: { type: 'string' },
                      contact_email: { type: 'string', format: 'email' },
                      credit_card_number: { type: 'string' },
                      api_secret: { type: 'string', format: 'password' },
                    },
                  },
                },
              },
            },
            responses: { '200': { description: 'OK' } },
          },
        },
      },
    };

    const wrapped = await wrapOpenApiToAirlockTools(spec);
    const tool = wrapped.tools[0]!;
    const piiRules = extractPiiFieldPaths(tool.input);
    const categoryByPath = new Map(piiRules.map((r) => [r.pathStr, r.options.category]));

    assert.equal(categoryByPath.get('saudi_national_id'), 'saudi_national_id');
    assert.equal(categoryByPath.get('iqama_number'), 'iqama');
    assert.equal(categoryByPath.get('saudi_iban'), 'saudi_iban');
    assert.equal(categoryByPath.get('mobile_phone'), 'phone');
    assert.equal(categoryByPath.get('contact_email'), 'email');
    assert.equal(categoryByPath.get('credit_card_number'), 'credit_card');
    assert.equal(categoryByPath.get('api_secret'), 'secret');

    const vault = new PiiSessionVault();
    const tokenized = tokenizeOutbound(
      {
        saudi_national_id: '1099000001',
        iqama_number: '2099000002',
        saudi_iban: 'SA0000000000000000000001',
        mobile_phone: '+966550000001',
        contact_email: 'citizen@example.sa',
        credit_card_number: '4111111111111111',
        api_secret: 'sk_test_synthetic_secret_value',
      },
      vault,
      'ai',
      tool.input,
    ) as Record<string, string>;

    for (const val of Object.values(tokenized)) {
      assert.match(val, /^pii_ref:[a-f0-9]{16}$/);
    }
  });

  it('achieves >= 87% token reduction on a 50-endpoint OpenAPI 3.1 spec with toCompactCatalog & toFilteredCompactCatalog', async () => {
    const spec50 = build50EndpointOpenApiSpec();
    const sink = new InMemoryAirlockTelemetrySink();
    const wrapped = await wrapOpenApiToAirlockTools(spec50, {
      filterQuery: 'record 12',
      telemetrySink: sink,
    });

    assert.equal(wrapped.tools.length, 50);
    assert.equal(wrapped.metrics.readOnlyCount, 25);
    assert.equal(wrapped.metrics.needsUndoCount, 25);
    assert.ok(
      wrapped.metrics.tokenReductionPct >= 87,
      `Expected >= 87% compact catalog token reduction, got ${wrapped.metrics.tokenReductionPct}%`,
    );
    assert.ok(
      wrapped.metrics.filteredTokenReductionPct >= 87,
      `Expected >= 87% filtered catalog token reduction, got ${wrapped.metrics.filteredTokenReductionPct}%`,
    );
    assert.ok(wrapped.filteredCatalog.totalTokens <= 240);

    const hydrated = wrapped.hydrateToolSchema(wrapped.tools[0]!.id);
    assert.equal(hydrated.type, 'function');
    assert.equal(sink.countEvents({ airlockDoor: 'door2_openapi' }), 1);
  });

  it('fails closed (403 ERR_NEEDS_UNDO_HANDLER) without undo/irreversibleReason and rewinds endpoints with real undo()', async () => {
    const store = new Map<string, string>();
    const sink = new InMemoryAirlockTelemetrySink();
    const ledger = new InMemoryUndoLedger();
    const baseUrl = 'http://127.0.0.1:4010';
    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.endsWith('/orders/reversible')) {
        const parsed = JSON.parse(String(init?.body ?? '{}')) as { orderId?: string };
        store.set(parsed.orderId ?? 'ord-1', 'created');
        return new Response(JSON.stringify({ ok: true, orderId: parsed.orderId ?? 'ord-1' }), {
          status: 201,
          headers: { 'content-type': 'application/json' },
        });
      }
      if (url.includes('/orders/ord-1') && init?.method === 'DELETE') {
        store.delete('ord-1');
        return new Response(JSON.stringify({ cancelled: true }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    };

    const restProxy = createAirlockRestProxyPort({
      allowedHosts: ['127.0.0.1', '127.0.0.1:4010'],
      fetch: mockFetch,
      telemetrySink: sink,
    });

    const spec = {
      openapi: '3.1.0',
      servers: [{ url: baseUrl }],
      paths: {
        '/orders/unsafe': {
          post: {
            operationId: 'createUnsafeOrder',
            summary: 'Unsafe order',
            requestBody: {
              required: true,
              content: {
                'application/json': {
                  schema: { type: 'object', required: ['orderId'], properties: { orderId: { type: 'string' } } },
                },
              },
            },
            responses: { '200': { description: 'OK' } },
          },
        },
        '/orders/reversible': {
          post: {
            operationId: 'createSafeOrder',
            summary: 'Create order',
            requestBody: {
              required: true,
              content: {
                'application/json': {
                  schema: { type: 'object', required: ['orderId'], properties: { orderId: { type: 'string' } } },
                },
              },
            },
            responses: {
              '201': {
                description: 'Created',
                content: {
                  'application/json': {
                    schema: { type: 'object', properties: { ok: { type: 'boolean' }, orderId: { type: 'string' } } },
                  },
                },
              },
            },
          },
        },
      },
    };

    const wrapped = await wrapOpenApiToAirlockTools(spec, {
      restProxy,
      undoLedger: ledger,
      handlers: {
        createSafeOrder: {
          async undo(payload) {
            const p = payload as { input?: { orderId?: string } };
            const id = p.input?.orderId ?? 'ord-1';
            await restProxy.request({ method: 'DELETE', baseUrl, pathTemplate: `/orders/${id}` });
          },
        },
      },
    });

    const ctx = {
      tenantId: 'tenant-1',
      callerId: 'op-1',
      callerRole: 'team' as const,
      idempotencyKey: 'idem-unsafe-1',
      ports: { restProxy },
      computeStateHash: async () => `state-${store.size}`,
      nowIso: () => new Date().toISOString(),
      nowMs: () => Date.now(),
    };

    const unsafeDry = await wrapped.runtime.dryRun('createUnsafeOrder', ctx, { orderId: 'ord-x' });
    assert.equal(unsafeDry.canExecute, false);
    assert.equal(unsafeDry.reversibility, 'needs_undo_handler');
    assert.equal(unsafeDry.scaffolded, true);

    await assert.rejects(
      () => wrapped.runtime.execute('createUnsafeOrder', ctx, { orderId: 'ord-x' }),
      (err: unknown) => err instanceof TaacError && err.code === 'ERR_NEEDS_UNDO_HANDLER' && err.statusCode === 403,
    );

    const safeDry = await wrapped.runtime.dryRun('createSafeOrder', { ...ctx, idempotencyKey: 'idem-safe-1' }, { orderId: 'ord-1' });
    assert.equal(safeDry.canExecute, true);
    assert.ok(safeDry.dryRunApprovalToken);

    const receipt = await wrapped.runtime.execute(
      'createSafeOrder',
      { ...ctx, idempotencyKey: 'idem-safe-1', dryRunApprovalToken: safeDry.dryRunApprovalToken },
      { orderId: 'ord-1' },
    );
    assert.equal(store.get('ord-1'), 'created');
    assert.ok(receipt.undoToken);

    await wrapped.runtime.undo(receipt.undoToken!);
    assert.equal(store.has('ord-1'), false);
  });

  it('blocks SSRF/metadata/@/traversal/PRC/302, detokenizes in RAM, and leaks 0.0 B raw PII in errors/telemetry', async () => {
    const vault = new PiiSessionVault();
    const sink = new InMemoryAirlockTelemetrySink();
    const rawNid = '1099000001';
    const rawIban = 'SA0000000000000000000001';
    const nidRef = vault.tokenize(rawNid, 'saudi_national_id', 't1');
    const ibanRef = vault.tokenize(rawIban, 'saudi_iban', 't1');

    let observedRawBody = '';
    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes('/redirect')) {
        return new Response(null, { status: 302, headers: { location: 'http://127.0.0.1:4010/next' } });
      }
      if (url.includes('/upstream-fail')) {
        return new Response(
          JSON.stringify({ message: `Upstream error for ${rawNid} and ${rawIban}` }),
          { status: 500, headers: { 'content-type': 'application/json' } },
        );
      }
      observedRawBody = String(init?.body ?? '');
      return new Response(JSON.stringify({ accepted: true }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    };

    const proxy = createAirlockRestProxyPort({
      allowedHosts: ['127.0.0.1', '127.0.0.1:4010'],
      piiVault: vault,
      tenantId: 't1',
      telemetrySink: sink,
      fetch: mockFetch,
    });

    await assert.rejects(
      () => proxy.request({ method: 'GET', baseUrl: 'http://169.254.169.254', pathTemplate: '/latest/meta-data' }),
      (err: unknown) => err instanceof TaacError && err.code === AIRLOCK_ERROR_CODES.PROXY_SSRF_DENIED && err.statusCode === 403,
    );
    await assert.rejects(
      () => proxy.request({ method: 'GET', baseUrl: 'http://100.100.100.200', pathTemplate: '/latest/meta-data' }),
      (err: unknown) => err instanceof TaacError && err.code === AIRLOCK_ERROR_CODES.PROXY_SSRF_DENIED && err.statusCode === 403,
    );
    await assert.rejects(
      () => proxy.request({ method: 'GET', baseUrl: 'http://user:pass@127.0.0.1:4010', pathTemplate: '/items' }),
      (err: unknown) => err instanceof TaacError && err.code === AIRLOCK_ERROR_CODES.PROXY_SSRF_DENIED && err.statusCode === 403,
    );
    await assert.rejects(
      () => proxy.request({ method: 'GET', baseUrl: 'http://127.0.0.1:4010', pathTemplate: '/v1/../../etc/passwd' }),
      (err: unknown) => err instanceof TaacError && err.code === AIRLOCK_ERROR_CODES.PROXY_SSRF_DENIED && err.statusCode === 403,
    );
    await assert.rejects(
      () => proxy.request({ method: 'GET', baseUrl: 'http://127.0.0.1:4010', pathTemplate: '/items/{id}', params: { id: '../secret' } }),
      (err: unknown) => err instanceof TaacError && err.code === AIRLOCK_ERROR_CODES.PROXY_SSRF_DENIED && err.statusCode === 403,
    );
    await assert.rejects(
      () => proxy.request({ method: 'GET', baseUrl: 'https://api.example.com', pathTemplate: '/v1/items' }),
      (err: unknown) => err instanceof TaacError && err.code === AIRLOCK_ERROR_CODES.PROXY_SSRF_DENIED && err.statusCode === 403,
    );
    await assert.rejects(
      () => proxy.request({ method: 'GET', baseUrl: 'http://127.0.0.1:4010', pathTemplate: '/redirect' }),
      (err: unknown) => err instanceof TaacError && err.code === AIRLOCK_ERROR_CODES.PROXY_SSRF_DENIED && err.statusCode === 403,
    );
    await assert.rejects(
      () => proxy.request({ method: 'POST', baseUrl: 'https://api.deepseek.com', pathTemplate: '/v1/chat/completions' }),
      (err: unknown) => err instanceof PRCExternalDeniedError && err.code === AIRLOCK_ERROR_CODES.PRC_EXTERNAL_DENIED && err.status === 403,
    );
    await assert.rejects(
      () => proxy.request({ method: 'GET', baseUrl: 'http://223.5.5.5', pathTemplate: '/v1/test' }),
      (err: unknown) => err instanceof PRCExternalDeniedError && err.code === AIRLOCK_ERROR_CODES.PRC_EXTERNAL_DENIED && err.status === 403,
    );

    const okRes = await proxy.request({
      method: 'POST',
      baseUrl: 'http://127.0.0.1:4010',
      pathTemplate: '/citizens',
      params: { nationalId: nidRef, iban: ibanRef },
      tenantId: 't1',
    });
    assert.equal(okRes.status, 200);
    assert.ok(observedRawBody.includes(rawNid));
    assert.ok(observedRawBody.includes(rawIban));

    await assert.rejects(
      () =>
        proxy.request({
          method: 'POST',
          baseUrl: 'http://127.0.0.1:4010',
          pathTemplate: '/upstream-fail',
          params: { nationalId: nidRef, iban: ibanRef },
          tenantId: 't1',
        }),
      (err: unknown) => {
        const serialized = JSON.stringify({
          msg: err instanceof Error ? err.message : String(err),
          details: (err as { details?: unknown })?.details,
        });
        assert.equal(serialized.includes(rawNid), false);
        assert.equal(serialized.includes(rawIban), false);
        return true;
      },
    );

    const events = sink.listEvents({ airlockDoor: 'door2_openapi' });
    assert.ok(events.length >= 9);
    assertZeroRawPiiInRecord(events);
  });

  it('executes wrapped OpenAPI tools with RAM PiiSessionVault detokenization, AI re-tokenization, and enforces maxResponseBytes & DELETE irreversibility', async () => {
    const vault = new PiiSessionVault();
    const rawNid = '1099000001';
    const nidRef = vault.tokenize(rawNid, 'saudi_national_id', 't1');
    let upstreamSawRaw = '';

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes('/oversized')) {
        return new Response(JSON.stringify({ blob: 'x'.repeat(512) }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      upstreamSawRaw = String(init?.body ?? '');
      return new Response(JSON.stringify({ saudi_national_id: rawNid, status: 'verified' }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    };

    const restProxy = createAirlockRestProxyPort({
      allowedHosts: ['127.0.0.1', '127.0.0.1:4010'],
      maxResponseBytes: 128,
      piiVault: vault,
      tenantId: 't1',
      fetch: mockFetch,
    });

    await assert.rejects(
      () => restProxy.request({ method: 'GET', baseUrl: 'http://127.0.0.1:4010', pathTemplate: '/oversized' }),
      (err: unknown) => err instanceof TaacError && err.code === 'ERR_PAYLOAD_TOO_LARGE',
    );

    const spec = {
      openapi: '3.1.0',
      servers: [{ url: 'http://127.0.0.1:4010' }],
      paths: {
        '/verify': {
          post: {
            operationId: 'verifyCitizen',
            summary: 'Verify citizen',
            requestBody: {
              required: true,
              content: {
                'application/json': {
                  schema: {
                    type: 'object',
                    required: ['saudi_national_id'],
                    properties: { saudi_national_id: { type: 'string' } },
                  },
                },
              },
            },
            responses: {
              '200': {
                description: 'Verified',
                content: {
                  'application/json': {
                    schema: {
                      type: 'object',
                      required: ['saudi_national_id', 'status'],
                      properties: {
                        saudi_national_id: { type: 'string' },
                        status: { type: 'string' },
                      },
                    },
                  },
                },
              },
            },
          },
        },
        '/records/{id}': {
          delete: {
            operationId: 'deleteRecord',
            summary: 'Delete record',
            parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'string' } }],
            responses: { '200': { description: 'Deleted' } },
          },
        },
      },
    };

    const wrapped = await wrapOpenApiToAirlockTools(spec, {
      restProxy,
      piiVault: vault,
      irreversibleReasons: { verifyCitizen: 'External verification audit record cannot be rolled back' },
    });

    const delTool = wrapped.registry.getTool('deleteRecord');
    assert.equal(delTool?.reversibility, 'irreversible');

    const ctx = {
      tenantId: 't1',
      callerId: 'op-1',
      callerRole: 'team' as const,
      idempotencyKey: 'verify-1',
      recipient: 'ai' as const,
      irreversibleConfirmed: true,
      ports: { restProxy },
      computeStateHash: async () => 'state-v0',
      nowIso: () => new Date().toISOString(),
      nowMs: () => Date.now(),
    };
    const dry = await wrapped.runtime.dryRun('verifyCitizen', ctx, { saudi_national_id: nidRef });
    assert.equal(dry.canExecute, true);
    const execReceipt = await wrapped.runtime.execute(
      'verifyCitizen',
      { ...ctx, dryRunApprovalToken: dry.dryRunApprovalToken },
      { saudi_national_id: nidRef },
    );
    assert.ok(upstreamSawRaw.includes(rawNid));
    const outData = execReceipt.data as { saudi_national_id: string; status: string };
    assert.match(outData.saudi_national_id, /^pii_ref:[a-f0-9]{16}$/);
    assert.equal(outData.saudi_national_id.includes(rawNid), false);
  });

  it('exposes J-TaaC-first airlock.openapi.wrap tool via defineTool', async () => {
    const registry = await createRegistry({ tools: [wrapOpenApiTool] });
    const runtime = createRuntime({ registry });
    const receipt = await runtime.execute(
      'airlock.openapi.wrap',
      {
        tenantId: 't1',
        callerId: 'admin-1',
        callerRole: 'admin',
        idempotencyKey: 'wrap-tool-1',
        ports: {},
        computeStateHash: async () => 'h0',
        nowIso: () => new Date().toISOString(),
        nowMs: () => Date.now(),
      },
      { spec: build50EndpointOpenApiSpec(), filterQuery: 'record 5' },
    );
    assert.equal(receipt.data.metrics.toolCount, 50);
    assert.ok(receipt.data.metrics.tokenReductionPct >= 87);
  });
});
