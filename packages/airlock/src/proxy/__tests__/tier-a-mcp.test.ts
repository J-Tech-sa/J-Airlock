// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { describe, it } from 'node:test';

if (!globalThis.crypto || !(globalThis.crypto as { subtle?: unknown }).subtle) {
  Object.defineProperty(globalThis, 'crypto', { value: webcrypto, configurable: true });
}

import { InMemoryUndoLedger, PiiSessionVault, TaacError, z } from '@j-tech-sa/taac';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { ElicitRequestSchema, ProgressNotificationSchema } from '@modelcontextprotocol/sdk/types.js';
import { AIRLOCK_ERROR_CODES } from '../../schema/index.js';
import { InMemoryAirlockTelemetrySink } from '../../recorder/index.js';
import {
  AirlockTierAElicitationGuard,
  DEFAULT_MAX_MCP_HTTP_BODY_BYTES,
  TierACompensateRegistry,
  createTierAStdioMcpProxy,
  createTierAStreamableHttpProxy,
  type TierAUpstreamTool,
} from '../index.js';

const TEST_NID = '1099000001';
const TEST_IBAN = 'SA0380000000608010167519';
const TEST_SECRET = 'tier-a-mcp-test-secret-32-bytes-01';

function parseMcpJsonText(res: { content: Array<{ type: string; text?: string }> }): Record<string, unknown> {
  const first = res.content[0];
  assert.ok(first && first.type === 'text' && typeof first.text === 'string');
  return JSON.parse(first.text) as Record<string, unknown>;
}

describe('Door 2 Tier A Transparent MCP Proxy (src/proxy/)', () => {
  it('(a) exposes 5 PROGRESSIVE_TOOLS and RBAC-filtered taac:// resources', async () => {
    const readTool: TierAUpstreamTool = {
      id: 'crm.readCustomer',
      summary: 'Read customer record',
      summaryAr: 'قراءة سجل العميل',
      mutates: false,
      minRole: 'auditor',
      inputSchema: z.object({ customerId: z.string() }),
      outputSchema: z.object({ ok: z.boolean() }),
      goldenTestInput: { customerId: 'c-boot' },
      goldenTestOutput: { ok: true },
    };
    const adminMutTool: TierAUpstreamTool = {
      id: 'vault.rotateKey',
      summary: 'Rotate cryptographic key',
      mutates: true,
      minRole: 'admin',
      irreversibleReason: 'Key rotation cannot be reverted automatically',
      inputSchema: z.object({ keyId: z.string() }),
      goldenTestInput: { keyId: 'k-boot' },
    };

    const proxy = await createTierAStdioMcpProxy({
      tools: [readTool, adminMutTool],
      upstreamClient: { callTool: async () => ({ ok: true }) },
      defaultCallerRole: 'team',
      systemSecret: TEST_SECRET,
    });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: 'test-client-a', version: '1.0.0' }, { capabilities: {} });
    await Promise.all([proxy.connect(serverTransport), client.connect(clientTransport)]);

    try {
      const toolsList = await client.listTools();
      assert.deepEqual(
        toolsList.tools.map((t) => t.name).sort(),
        ['taac_dry_run', 'taac_execute', 'taac_inspect_tool', 'taac_list_tools', 'taac_undo'],
      );

      const resources = await client.listResources();
      const uris = resources.resources.map((r) => r.uri);
      assert.ok(uris.includes('taac://catalog'));
      assert.ok(uris.includes('taac://policies'));
      assert.ok(uris.includes('taac://tools/crm.readCustomer'));
      assert.equal(uris.includes('taac://tools/vault.rotateKey'), false);

      const catalog = await client.readResource({ uri: 'taac://catalog' });
      const catText = (catalog.contents[0] as { text: string }).text;
      assert.ok(catText.includes('crm.readCustomer'));

      const policies = await client.readResource({ uri: 'taac://policies' });
      const polJson = JSON.parse((policies.contents[0] as { text: string }).text) as {
        auditorReadOnly: boolean;
        tools: Array<{ id: string }>;
      };
      assert.equal(polJson.auditorReadOnly, true);
      assert.ok(polJson.tools.some((t) => t.id === 'crm.readCustomer'));
    } finally {
      await client.close();
      await proxy.close();
    }
  });

  it('(b) mutates: false emits readOnlyHint and bypasses UndoLedger writes while enforcing RBAC, PII scrub, telemetry, and RiskGate', async () => {
    const sink = new InMemoryAirlockTelemetrySink();
    const undoLedger = new InMemoryUndoLedger();
    const riskGateCalls: string[] = [];
    let gateAction: 'allow' | 'deny' = 'allow';
    const upstreamCalls: Array<{ name: string; args: Record<string, unknown> }> = [];

    const lookupTool: TierAUpstreamTool = {
      id: 'citizen.lookupProfile',
      summary: 'Lookup citizen profile summary',
      mutates: false,
      minRole: 'auditor',
      inputSchema: z.object({ query: z.string() }),
      outputSchema: z.object({ summary: z.string() }),
      goldenTestInput: { query: 'boot' },
      goldenTestOutput: { summary: 'ok' },
    };

    const proxy = await createTierAStdioMcpProxy({
      tools: [lookupTool],
      undoLedger,
      telemetrySink: sink,
      defaultCallerRole: 'auditor',
      systemSecret: TEST_SECRET,
      riskGate: (params) => {
        riskGateCalls.push(params.toolId);
        return { action: gateAction, reasonCode: gateAction === 'allow' ? 'OK' : 'RISK_BLOCKED' };
      },
      upstreamClient: {
        callTool: async (name, args) => {
          upstreamCalls.push({ name, args });
          return { summary: `Matched citizen ${TEST_NID} on IBAN ${TEST_IBAN}` };
        },
      },
    });

    const ann = proxy.getToolAnnotations('citizen.lookupProfile');
    assert.deepEqual(ann, {
      title: 'citizen.lookupProfile',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    });

    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: 'test-client-b', version: '1.0.0' }, { capabilities: {} });
    await Promise.all([proxy.connect(serverTransport), client.connect(clientTransport)]);

    try {
      const okRes = await client.callTool({
        name: 'taac_execute',
        arguments: {
          toolId: 'citizen.lookupProfile',
          input: { query: `Find ${TEST_NID}` },
        },
      });
      assert.equal(okRes.isError, false);
      const parsed = parseMcpJsonText(okRes as { content: Array<{ type: string; text?: string }> });
      const dataText = JSON.stringify(parsed['data']);
      assert.equal(dataText.includes(TEST_NID), false);
      assert.equal(dataText.includes(TEST_IBAN), false);
      assert.ok(dataText.includes('pii_ref:'));
      assert.equal(parsed['undoToken'], undefined);
      assert.equal(undoLedger.size(), 0);
      assert.deepEqual(riskGateCalls, ['citizen.lookupProfile']);
      assert.equal(upstreamCalls.length, 1);

      const events = sink.listEvents({ logsourceCategory: 'mcp_airlock' });
      assert.ok(events.length >= 1);
      const serializedSink = JSON.stringify(events);
      assert.equal(serializedSink.includes(TEST_NID), false);
      assert.equal(serializedSink.includes(TEST_IBAN), false);
      assert.equal(events.at(-1)?.reversibilityReceipt?.tier, 'tier_a_mcp');

      // RiskGate deny blocks mutates: false call cleanly
      gateAction = 'deny';
      const deniedRes = await client.callTool({
        name: 'taac_execute',
        arguments: {
          toolId: 'citizen.lookupProfile',
          input: { query: 'blocked' },
        },
      });
      assert.equal(deniedRes.isError, true);
      const errBody = parseMcpJsonText(deniedRes as { content: Array<{ type: string; text?: string }> });
      assert.equal(errBody['code'], AIRLOCK_ERROR_CODES.RBAC_DENIED);
      assert.equal(errBody['statusCode'], 403);
      assert.equal(upstreamCalls.length, 1);
      assert.equal(undoLedger.size(), 0);
    } finally {
      await client.close();
      await proxy.close();
    }
  });

  it('(c) allowUnverifiedClaimsForDev: false rejects forged callerRole admin with 403 ERR_RBAC_DENIED and blocks auditor mutations', async () => {
    const mutTool: TierAUpstreamTool = {
      id: 'git.pushBranch',
      summary: 'Push branch to remote',
      mutates: true,
      minRole: 'team',
      irreversibleReason: 'Remote push cannot be automatically undone',
      inputSchema: z.object({ branch: z.string() }),
      goldenTestInput: { branch: 'main' },
    };

    let activeRole: 'auditor' | 'team' = 'auditor';
    const proxy = await createTierAStdioMcpProxy({
      tools: [mutTool],
      upstreamClient: { callTool: async () => ({ pushed: true }) },
      contextFactory: () => ({
        tenantId: 'tenant-sec',
        callerId: 'op-1',
        callerRole: activeRole,
        recipient: 'mcp',
      }),
      onElicitConfirmation: async () => true,
      systemSecret: TEST_SECRET,
    });

    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: 'test-client-c', version: '1.0.0' }, { capabilities: {} });
    await Promise.all([proxy.connect(serverTransport), client.connect(clientTransport)]);

    try {
      const forgedRes = await client.callTool({
        name: 'taac_execute',
        arguments: {
          toolId: 'git.pushBranch',
          input: { branch: 'feat/x' },
          callerRole: 'admin',
        },
      });
      assert.equal(forgedRes.isError, true);
      const forgedErr = parseMcpJsonText(forgedRes as { content: Array<{ type: string; text?: string }> });
      assert.equal(forgedErr['code'], AIRLOCK_ERROR_CODES.RBAC_DENIED);
      assert.equal(forgedErr['statusCode'], 403);

      const auditorMutRes = await client.callTool({
        name: 'taac_execute',
        arguments: {
          toolId: 'git.pushBranch',
          input: { branch: 'feat/x' },
        },
      });
      assert.equal(auditorMutRes.isError, true);
      const auditorMutErr = parseMcpJsonText(auditorMutRes as { content: Array<{ type: string; text?: string }> });
      assert.equal(auditorMutErr['code'], 'ERR_FORBIDDEN');
      assert.equal(auditorMutErr['statusCode'], 403);

      const auditorRegRes = await client.callTool({
        name: 'taac_execute',
        arguments: {
          toolId: 'airlock.tier_a.register_compensation',
          input: { toolId: 'git.pushBranch', hookId: 'comp_push' },
        },
      });
      assert.equal(auditorRegRes.isError, true);
      const auditorRegErr = parseMcpJsonText(auditorRegRes as { content: Array<{ type: string; text?: string }> });
      assert.equal(auditorRegErr['code'], 'ERR_FORBIDDEN');
      assert.equal(auditorRegErr['statusCode'], 403);

      const auditorListRes = await client.callTool({
        name: 'taac_execute',
        arguments: {
          toolId: 'airlock.tier_a.list_compensations',
          input: {},
        },
      });
      assert.equal(auditorListRes.isError, false);
      activeRole = 'team';
      assert.equal(activeRole, 'team');
    } finally {
      await client.close();
      await proxy.close();
    }
  });

  it('(d) scrubs notifications/progress messages with 0.0 B raw National ID or IBAN', async () => {
    const progressObserved: Array<Record<string, unknown>> = [];
    const scanTool: TierAUpstreamTool = {
      id: 'docs.scanBatch',
      summary: 'Scan document batch',
      mutates: false,
      minRole: 'user',
      inputSchema: z.object({ batchId: z.string() }),
      goldenTestInput: { batchId: 'b-0' },
    };

    const proxy = await createTierAStdioMcpProxy({
      tools: [scanTool],
      defaultCallerRole: 'user',
      systemSecret: TEST_SECRET,
      upstreamClient: {
        callTool: async (_name, _args, opts) => {
          await opts?.reportProgress?.({
            current: 1,
            total: 2,
            message: `Scanning record for ID ${TEST_NID} and IBAN ${TEST_IBAN}`,
          });
          return { scanned: true };
        },
      },
    });

    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: 'test-client-d', version: '1.0.0' }, { capabilities: {} });
    client.setNotificationHandler(ProgressNotificationSchema, (notif) => {
      progressObserved.push(notif.params as Record<string, unknown>);
    });
    await Promise.all([proxy.connect(serverTransport), client.connect(clientTransport)]);

    try {
      const res = await client.callTool(
        {
          name: 'taac_execute',
          arguments: { toolId: 'docs.scanBatch', input: { batchId: 'b-9' } },
        },
        undefined,
        { onprogress: (p) => progressObserved.push(p as unknown as Record<string, unknown>) },
      );
      assert.equal(res.isError, false);
      assert.ok(progressObserved.length >= 1);
      const wireDump = JSON.stringify(progressObserved);
      assert.equal(wireDump.includes(TEST_NID), false);
      assert.equal(wireDump.includes(TEST_IBAN), false);
      assert.ok(wireDump.includes('pii_ref:'));
    } finally {
      await client.close();
      await proxy.close();
    }
  });

  it('(e) propagates AbortSignal cancellation and enforces 499 ERR_ABORTED', async () => {
    const sink = new InMemoryAirlockTelemetrySink();
    let upstreamSawAbort = false;

    const slowTool: TierAUpstreamTool = {
      id: 'ops.longQuery',
      summary: 'Run long read query',
      mutates: false,
      minRole: 'user',
      inputSchema: z.object({ id: z.string() }),
      goldenTestInput: { id: '1' },
    };

    const proxy = await createTierAStdioMcpProxy({
      tools: [slowTool],
      telemetrySink: sink,
      defaultCallerRole: 'user',
      systemSecret: TEST_SECRET,
      upstreamClient: {
        callTool: (_name, _args, opts) =>
          new Promise((resolve, reject) => {
            if (opts?.signal?.aborted) {
              upstreamSawAbort = true;
              reject(TaacError.aborted('Cancelled'));
              return;
            }
            const timer = setTimeout(() => resolve({ ok: true }), 5000);
            opts?.signal?.addEventListener(
              'abort',
              () => {
                clearTimeout(timer);
                upstreamSawAbort = true;
                reject(TaacError.aborted('Cancelled via signal'));
              },
              { once: true },
            );
          }),
      },
    });

    const directAbort = new AbortController();
    setTimeout(() => directAbort.abort('client-stop'), 15);
    await assert.rejects(
      () =>
        proxy.runtime.execute(
          'ops.longQuery',
          {
            tenantId: 'default',
            callerId: 'u1',
            callerRole: 'user',
            idempotencyKey: 'abort-direct-1',
            signal: directAbort.signal,
            ports: {},
            computeStateHash: async () => '',
            nowIso: () => new Date().toISOString(),
            nowMs: () => Date.now(),
          },
          { id: 'slow-1' },
        ),
      (err: unknown) =>
        err instanceof TaacError && err.code === AIRLOCK_ERROR_CODES.ABORTED && err.statusCode === 499,
    );
    assert.equal(upstreamSawAbort, true);
    const abortEvents = sink.listEvents({ logsourceCategory: 'mcp_airlock' });
    assert.ok(abortEvents.some((e) => e.event.error_code === 'ERR_ABORTED' && e.event.http_status === 499));

    upstreamSawAbort = false;
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: 'test-client-e', version: '1.0.0' }, { capabilities: {} });
    await Promise.all([proxy.connect(serverTransport), client.connect(clientTransport)]);

    try {
      const wireAbort = new AbortController();
      setTimeout(() => wireAbort.abort('wire-stop'), 15);
      await assert.rejects(() =>
        client.callTool(
          { name: 'taac_execute', arguments: { toolId: 'ops.longQuery', input: { id: 'slow-2' } } },
          undefined,
          { signal: wireAbort.signal },
        ),
      );
      await new Promise((r) => setTimeout(r, 25));
      assert.equal(upstreamSawAbort, true);
    } finally {
      await client.close();
      await proxy.close();
    }
  });

  it('(f) enforces elicitation confirmation gate: fails closed 403 without capability, scrubs prompts, and honors decline/accept', async () => {
    const sink = new InMemoryAirlockTelemetrySink();
    const irrevTool: TierAUpstreamTool = {
      id: 'mail.sendExternalNotice',
      summary: `Send external notice mentioning ${TEST_NID}`,
      mutates: true,
      minRole: 'team',
      irreversibleReason: `External email for IBAN ${TEST_IBAN} cannot be unsent`,
      inputSchema: z.object({ recipientEmail: z.string() }),
      goldenTestInput: { recipientEmail: 'a@example.com' },
    };

    let upstreamInvoked = 0;
    const noCapProxy = await createTierAStdioMcpProxy({
      tools: [irrevTool],
      telemetrySink: sink,
      defaultCallerRole: 'team',
      systemSecret: TEST_SECRET,
      upstreamClient: {
        callTool: async () => {
          upstreamInvoked += 1;
          return { sent: true };
        },
      },
    });
    const [ct1, st1] = InMemoryTransport.createLinkedPair();
    const noCapClient = new Client({ name: 'no-elicit-client', version: '1.0.0' }, { capabilities: {} });
    await Promise.all([noCapProxy.connect(st1), noCapClient.connect(ct1)]);
    try {
      const res = await noCapClient.callTool({
        name: 'taac_execute',
        arguments: { toolId: 'mail.sendExternalNotice', input: { recipientEmail: 'user@example.com' } },
      });
      assert.equal(res.isError, true);
      const err = parseMcpJsonText(res as { content: Array<{ type: string; text?: string }> });
      assert.equal(err['statusCode'], 403);
      assert.equal(upstreamInvoked, 0);
    } finally {
      await noCapClient.close();
      await noCapProxy.close();
    }

    const seenPrompts: string[] = [];
    let allow = false;
    const elicitProxy = await createTierAStdioMcpProxy({
      tools: [irrevTool],
      telemetrySink: sink,
      defaultCallerRole: 'team',
      systemSecret: TEST_SECRET,
      upstreamClient: {
        callTool: async () => {
          upstreamInvoked += 1;
          return { sent: true };
        },
      },
    });
    const [ct2, st2] = InMemoryTransport.createLinkedPair();
    const elicitClient = new Client(
      { name: 'elicit-client', version: '1.0.0' },
      { capabilities: { elicitation: { form: {} } } },
    );
    elicitClient.setRequestHandler(ElicitRequestSchema, async (req) => {
      seenPrompts.push(req.params.message);
      if (!allow) return { action: 'decline' as const };
      return { action: 'accept' as const, content: { confirmed: true } };
    });
    await Promise.all([elicitProxy.connect(st2), elicitClient.connect(ct2)]);
    try {
      const declined = await elicitClient.callTool({
        name: 'taac_execute',
        arguments: { toolId: 'mail.sendExternalNotice', input: { recipientEmail: 'user@example.com' } },
      });
      assert.equal(declined.isError, true);
      assert.equal(upstreamInvoked, 0);
      assert.equal(seenPrompts.length, 1);
      assert.equal(seenPrompts[0]!.includes(TEST_NID), false);
      assert.equal(seenPrompts[0]!.includes(TEST_IBAN), false);

      allow = true;
      const accepted = await elicitClient.callTool({
        name: 'taac_execute',
        arguments: { toolId: 'mail.sendExternalNotice', input: { recipientEmail: 'user@example.com' } },
      });
      assert.equal(accepted.isError, false);
      assert.equal(upstreamInvoked, 1);
    } finally {
      await elicitClient.close();
      await elicitProxy.close();
    }

    const guard = new AirlockTierAElicitationGuard({
      server: elicitProxy.server,
      telemetrySink: sink,
      piiVault: new PiiSessionVault(TEST_SECRET),
    });
    const preAborted = new AbortController();
    preAborted.abort('stop');
    await assert.rejects(
      () =>
        guard.confirm({
          tool: elicitProxy.registry.getTool('mail.sendExternalNotice')!,
          context: {
            tenantId: 'default',
            callerId: 'u1',
            callerRole: 'team',
            recipient: 'mcp',
            idempotencyKey: 'g-1',
            ports: {},
            computeStateHash: async () => '',
            nowIso: () => new Date().toISOString(),
            nowMs: () => Date.now(),
          },
          signal: preAborted.signal,
        }),
      (err: unknown) => err instanceof TaacError && err.code === AIRLOCK_ERROR_CODES.ABORTED && err.statusCode === 499,
    );
  });

  it('(g) enforces strict reversible: false default on opaque mutating tools and opt-in compensate() toggling reversible: true + taac_undo', async () => {
    const sink = new InMemoryAirlockTelemetrySink();
    const compRegistry = new TierACompensateRegistry();
    const compensationCalls: Array<{ input: unknown; receipt: unknown }> = [];

    const writeTool: TierAUpstreamTool = {
      id: 'fs.writeDraft',
      summary: 'Write draft file on remote MCP',
      mutates: true,
      minRole: 'team',
      requireDryRunBeforeExecute: true,
      inputSchema: z.object({ path: z.string(), content: z.string() }),
      goldenTestInput: { path: '/tmp/boot.txt', content: 'boot' },
    };

    const proxy = await createTierAStdioMcpProxy({
      tools: [writeTool],
      compensateRegistry: compRegistry,
      telemetrySink: sink,
      defaultCallerRole: 'team',
      systemSecret: TEST_SECRET,
      onElicitConfirmation: async () => true,
      upstreamClient: {
        callTool: async (_name, args) => ({ writtenPath: args['path'], revisionId: 'rev-42' }),
      },
    });

    const [ct, st] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: 'test-client-g', version: '1.0.0' }, { capabilities: {} });
    await Promise.all([proxy.connect(st), client.connect(ct)]);

    try {
      const dryDefault = await client.callTool({
        name: 'taac_dry_run',
        arguments: { toolId: 'fs.writeDraft', input: { path: 'notes.md', content: 'v1' } },
      });
      assert.equal(dryDefault.isError, false);
      const dryDefaultJson = parseMcpJsonText(dryDefault as { content: Array<{ type: string; text?: string }> });
      assert.equal(dryDefaultJson['reversible'], false);
      assert.equal(dryDefaultJson['reversibility'], 'irreversible');

      const execDefault = await client.callTool({
        name: 'taac_execute',
        arguments: {
          toolId: 'fs.writeDraft',
          input: { path: 'notes.md', content: 'v1' },
          dryRunApprovalToken: dryDefaultJson['dryRunApprovalToken'],
        },
      });
      assert.equal(execDefault.isError, false);
      const execDefaultJson = parseMcpJsonText(execDefault as { content: Array<{ type: string; text?: string }> });
      assert.equal(execDefaultJson['undoToken'], undefined);

      await proxy.registerCompensation(
        {
          toolId: 'fs.writeDraft',
          hookId: 'comp_fs_write_draft',
          compensate: async (input, receipt) => {
            compensationCalls.push({ input, receipt });
          },
        },
        false,
      );
      assert.equal(compRegistry.resolveReversibility('fs.writeDraft').reversible, false);
      assert.equal(compRegistry.resolveReversibility('fs.writeDraft').reversibility, 'irreversible');

      await compRegistry.verify('fs.writeDraft');
      await proxy.syncToolReversibility('fs.writeDraft');
      assert.equal(compRegistry.resolveReversibility('fs.writeDraft').reversible, true);

      const dryRev = await client.callTool({
        name: 'taac_dry_run',
        arguments: { toolId: 'fs.writeDraft', input: { path: 'notes.md', content: 'v2' } },
      });
      assert.equal(dryRev.isError, false);
      const dryRevJson = parseMcpJsonText(dryRev as { content: Array<{ type: string; text?: string }> });
      assert.equal(dryRevJson['reversible'], true);
      assert.equal(dryRevJson['reversibility'], 'reversible');

      const execRev = await client.callTool({
        name: 'taac_execute',
        arguments: {
          toolId: 'fs.writeDraft',
          input: { path: 'notes.md', content: 'v2' },
          dryRunApprovalToken: dryRevJson['dryRunApprovalToken'],
        },
      });
      assert.equal(execRev.isError, false);
      const execRevJson = parseMcpJsonText(execRev as { content: Array<{ type: string; text?: string }> });
      assert.equal(typeof execRevJson['undoToken'], 'string');

      const undoRes = await client.callTool({
        name: 'taac_undo',
        arguments: { undoToken: execRevJson['undoToken'] },
      });
      assert.equal(undoRes.isError, false);
      const undoJson = parseMcpJsonText(undoRes as { content: Array<{ type: string; text?: string }> });
      assert.equal(undoJson['status'], 'UNDONE');
      assert.equal(compensationCalls.length, 1);
      assert.deepEqual(compensationCalls[0], {
        input: { path: 'notes.md', content: 'v2' },
        receipt: { writtenPath: 'notes.md', revisionId: 'rev-42' },
      });
    } finally {
      await client.close();
      await proxy.close();
    }
  });

  it('(h) Streamable HTTP via Hono enforces stateful mcp-session-id, DNS-rebinding 403, cross-owner 403, 1 MiB 413, and closeAll()', async () => {
    const pingTool: TierAUpstreamTool = {
      id: 'sys.ping',
      summary: 'Read-only system ping',
      mutates: false,
      minRole: 'user',
      inputSchema: z.object({}),
      goldenTestInput: {},
    };
    const sink = new InMemoryAirlockTelemetrySink();

    const httpProxy = await createTierAStreamableHttpProxy({
      path: '/mcp',
      stateful: true,
      enableJsonResponse: true,
      telemetrySink: sink,
      upstream: {
        tools: [pingTool],
        upstreamClient: { callTool: async () => ({ pong: true }) },
        systemSecret: TEST_SECRET,
      },
      contextFactory: (req) => ({
        tenantId: req.headers.get('x-tenant-id') ?? 'tenant-a',
        callerId: req.headers.get('x-caller-id') ?? 'alice',
        callerRole: 'user',
      }),
    });

    try {
      const badHostRes = await httpProxy.handleRequest(
        new Request('http://localhost/mcp', {
          method: 'POST',
          headers: {
            host: 'evil.rebind.test',
            'content-type': 'application/json',
            accept: 'application/json, text/event-stream',
          },
          body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
        }),
      );
      assert.equal(badHostRes.status, 403);

      const badOriginRes = await httpProxy.handleRequest(
        new Request('http://localhost/mcp', {
          method: 'POST',
          headers: {
            host: 'localhost',
            origin: 'https://evil.origin.test',
            'content-type': 'application/json',
            accept: 'application/json, text/event-stream',
          },
          body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }),
        }),
      );
      assert.equal(badOriginRes.status, 403);

      const oversizedPayload = JSON.stringify({
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/list',
        params: { pad: 'x'.repeat(DEFAULT_MAX_MCP_HTTP_BODY_BYTES + 256) },
      });
      const tooLargeRes = await httpProxy.app.request('http://localhost/mcp', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
        },
        body: oversizedPayload,
      });
      assert.equal(tooLargeRes.status, 413);

      const initRes = await httpProxy.app.request('http://localhost/mcp', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
          'x-tenant-id': 'tenant-a',
          'x-caller-id': 'alice',
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 4,
          method: 'initialize',
          params: {
            protocolVersion: '2025-03-26',
            capabilities: {},
            clientInfo: { name: 'http-client', version: '1.0.0' },
          },
        }),
      });
      assert.equal(initRes.status, 200);
      const sessionId = initRes.headers.get('mcp-session-id');
      assert.ok(sessionId && sessionId.length > 0);
      assert.equal(httpProxy.activeSessionCount, 1);

      const crossOwnerRes = await httpProxy.app.request('http://localhost/mcp', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
          'mcp-session-id': sessionId,
          'x-tenant-id': 'tenant-b',
          'x-caller-id': 'mallory',
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 5, method: 'tools/list', params: {} }),
      });
      assert.equal(crossOwnerRes.status, 403);

      const ownerRes = await httpProxy.app.request('http://localhost/mcp', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
          'mcp-session-id': sessionId,
          'x-tenant-id': 'tenant-a',
          'x-caller-id': 'alice',
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 6, method: 'tools/list', params: {} }),
      });
      assert.equal(ownerRes.status, 200);
    } finally {
      await httpProxy.closeAll();
    }
    assert.equal(httpProxy.activeSessionCount, 0);
  });

  it('(i) supports dynamic upstreamClient.listTools(), RiskGate stepUp on mutates: false, and J-TaaC register_compensation execute/undo', async () => {
    const undoLedger = new InMemoryUndoLedger();
    let stepUpApproved = false;
    let role: 'user' | 'team' = 'user';
    const hookRan: string[] = [];

    const dynamicRead: TierAUpstreamTool = {
      id: 'kv.read',
      summary: 'Read key',
      mutates: false,
      minRole: 'user',
      inputSchema: z.object({ key: z.string() }),
      goldenTestInput: { key: 'k' },
    };
    const dynamicMut: TierAUpstreamTool = {
      id: 'kv.put',
      summary: 'Put key',
      mutates: true,
      minRole: 'team',
      inputSchema: z.object({ key: z.string(), val: z.string() }),
      goldenTestInput: { key: 'k', val: 'v' },
    };

    const proxy = await createTierAStdioMcpProxy({
      undoLedger,
      systemSecret: TEST_SECRET,
      contextFactory: () => ({
        tenantId: 't1',
        callerId: 'op',
        callerRole: role,
        recipient: 'mcp',
      }),
      onElicitConfirmation: async () => stepUpApproved,
      riskGate: ({ mutates }) =>
        mutates ? { action: 'allow', reasonCode: 'OK' } : { action: 'stepUp', reasonCode: 'SENSITIVE_READ' },
      resolveCompensateHook: (hookId) =>
        hookId === 'kv_undo_hook'
          ? async (input) => {
              hookRan.push(String((input as { key?: string }).key ?? ''));
            }
          : undefined,
      upstreamClient: {
        listTools: async () => [dynamicRead, dynamicMut],
        callTool: async (name, args) => ({ tool: name, args }),
      },
    });

    const [ct, st] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: 'test-client-i', version: '1.0.0' }, { capabilities: {} });
    await Promise.all([proxy.connect(st), client.connect(ct)]);

    try {
      const deniedRead = await client.callTool({
        name: 'taac_execute',
        arguments: { toolId: 'kv.read', input: { key: 'alpha' } },
      });
      assert.equal(deniedRead.isError, true);

      stepUpApproved = true;
      const allowedRead = await client.callTool({
        name: 'taac_execute',
        arguments: { toolId: 'kv.read', input: { key: 'alpha' } },
      });
      assert.equal(allowedRead.isError, false);
      assert.equal(undoLedger.size(), 0);

      const userDenied = await client.callTool({
        name: 'taac_execute',
        arguments: {
          toolId: 'airlock.tier_a.register_compensation',
          input: { toolId: 'kv.put', hookId: 'kv_undo_hook' },
        },
      });
      assert.equal(userDenied.isError, true);
      assert.equal(parseMcpJsonText(userDenied as { content: Array<{ type: string; text?: string }> })['statusCode'], 403);

      role = 'team';
      const bindRes = await client.callTool({
        name: 'taac_execute',
        arguments: {
          toolId: 'airlock.tier_a.register_compensation',
          input: { toolId: 'kv.put', hookId: 'kv_undo_hook', verifyNow: true },
        },
      });
      assert.equal(bindRes.isError, false);
      const bindJson = parseMcpJsonText(bindRes as { content: Array<{ type: string; text?: string }> });
      assert.equal(proxy.compensateRegistry.resolveReversibility('kv.put').reversible, true);

      const undoBind = await client.callTool({
        name: 'taac_undo',
        arguments: { undoToken: bindJson['undoToken'] },
      });
      assert.equal(undoBind.isError, false);
      assert.equal(proxy.compensateRegistry.resolveReversibility('kv.put').reversible, false);
      assert.deepEqual(hookRan, []);
    } finally {
      await client.close();
      await proxy.close();
    }
  });
});
