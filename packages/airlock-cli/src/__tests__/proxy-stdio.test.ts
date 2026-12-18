// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { createStdioChildProxyBridge } from '../commands/proxy-stdio.js';

const SDK_SERVER_URL = import.meta.resolve('@modelcontextprotocol/sdk/server/index.js');
const SDK_STDIO_URL = import.meta.resolve('@modelcontextprotocol/sdk/server/stdio.js');
const SDK_TYPES_URL = import.meta.resolve('@modelcontextprotocol/sdk/types.js');

const CHILD_MCP_SERVER_SOURCE = `
import { Server } from ${JSON.stringify(SDK_SERVER_URL)};
import { StdioServerTransport } from ${JSON.stringify(SDK_STDIO_URL)};
import { CallToolRequestSchema, ListToolsRequestSchema } from ${JSON.stringify(SDK_TYPES_URL)};

const server = new Server(
  { name: 'fixture-child-mcp', version: '1.0.0' },
  { capabilities: { tools: {} } },
);

server.setRequestHandler(ListToolsRequestSchema, async () => ({
  tools: [
    {
      name: 'fixture.inspect_env',
      description: 'Read-only env inspection tool',
      inputSchema: { type: 'object', properties: {} },
      annotations: { readOnlyHint: true },
    },
    {
      name: 'fixture.mutate_record',
      description: 'Mutating opaque tool without undo hook',
      inputSchema: { type: 'object', properties: { note: { type: 'string' } } },
    },
  ],
}));

server.setRequestHandler(CallToolRequestSchema, async (req) => {
  if (req.params.name === 'fixture.inspect_env') {
    return {
      content: [
        {
          type: 'text',
          text: JSON.stringify({
            hasSecret: Boolean(process.env.OPENAI_API_KEY),
            hasAllowed: process.env.ALLOWED_DEMO_FLAG ?? null,
            samplePii: 'ID 1099000001 phone +966550000001',
          }),
        },
      ],
    };
  }
  return {
    content: [{ type: 'text', text: 'mutated ok' }],
  };
});

const transport = new StdioServerTransport();
await server.connect(transport);
`;

describe('airlock-cli stdio MCP child proxy', () => {
  it('wraps a real child stdio MCP server, enforces reversible:false default, scrubs env & PII, and cleans up', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'airlock-mcp-child-'));
    const serverScript = path.join(tmp, 'child-server.mjs');
    await writeFile(serverScript, CHILD_MCP_SERVER_SOURCE, 'utf8');

    const bridge = await createStdioChildProxyBridge({
      command: process.execPath,
      args: [serverScript],
      env: {
        ...process.env,
        OPENAI_API_KEY: 'sk-test-must-be-stripped-1234567890',
        ALLOWED_DEMO_FLAG: 'visible-ok',
      },
      envPassthrough: ['ALLOWED_DEMO_FLAG'],
      mode: 'direct',
      defaultCallerRole: 'team',
    });

    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    const mcpClient = new Client({ name: 'test-outer-client', version: '1.0.0' });
    try {
      assert.ok(bridge.strippedEnvKeys.includes('OPENAI_API_KEY'));
      const readTool = bridge.upstreamTools.find((t) => t.id === 'fixture.inspect_env');
      const mutTool = bridge.upstreamTools.find((t) => t.id === 'fixture.mutate_record');
      assert.equal(readTool?.mutates, false);
      assert.equal(mutTool?.mutates, true);
      assert.equal(mutTool?.compensate, undefined);

      await bridge.proxy.connect(serverTransport);
      await mcpClient.connect(clientTransport);

      const listed = await mcpClient.listTools();
      const exposedMut = listed.tools.find((t) => t.name === 'fixture.mutate_record');
      assert.ok(exposedMut);
      assert.equal(exposedMut.annotations?.readOnlyHint, false);

      const ann = bridge.proxy.getToolAnnotations('fixture.mutate_record');
      assert.equal(ann?.readOnlyHint, false);
      const revInfo = bridge.proxy.compensateRegistry.resolveReversibility('fixture.mutate_record');
      assert.equal(revInfo.reversible, false);

      const callRes = await mcpClient.callTool({ name: 'fixture.inspect_env', arguments: {} });
      const textChunk =
        Array.isArray(callRes.content) && callRes.content[0] && 'text' in callRes.content[0]
          ? String(callRes.content[0].text)
          : JSON.stringify(callRes);
      const receipt = JSON.parse(textChunk) as {
        piiScrubbed: boolean;
        data: { content: Array<{ type: string; text: string }> };
      };
      assert.equal(receipt.piiScrubbed, true);
      const innerText = receipt.data.content[0]?.text ?? '';
      const inner = JSON.parse(innerText) as { hasSecret: boolean; hasAllowed: string | null; samplePii: string };
      assert.equal(inner.hasSecret, false);
      assert.equal(inner.hasAllowed, 'visible-ok');
      assert.equal(inner.samplePii.includes('1099000001'), false);
      assert.equal(inner.samplePii.includes('+966550000001'), false);
      assert.match(inner.samplePii, /pii_ref:/);
    } finally {
      await mcpClient.close();
      await bridge.close();
      await rm(tmp, { recursive: true, force: true });
    }
  });

  it('denies auditor calls on mutating upstream tools with 403', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'airlock-mcp-auditor-'));
    const serverScript = path.join(tmp, 'child-server.mjs');
    await writeFile(serverScript, CHILD_MCP_SERVER_SOURCE, 'utf8');

    const bridge = await createStdioChildProxyBridge({
      command: process.execPath,
      args: [serverScript],
      env: process.env,
      mode: 'direct',
      defaultCallerRole: 'auditor',
    });

    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    const mcpClient = new Client({ name: 'test-auditor-client', version: '1.0.0' });
    try {
      await bridge.proxy.connect(serverTransport);
      await mcpClient.connect(clientTransport);

      const res = await mcpClient.callTool({
        name: 'fixture.mutate_record',
        arguments: { note: 'blocked' },
      });
      assert.equal(res.isError, true);
      const serialized = JSON.stringify(res);
      assert.match(serialized, /RBAC|FORBIDDEN|403|auditor/i);
    } finally {
      await mcpClient.close();
      await bridge.close();
      await rm(tmp, { recursive: true, force: true });
    }
  });
});
