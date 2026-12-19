// SPDX-License-Identifier: Apache-2.0
import { importWorkspaceModule } from '../_shared/resolve-workspace.mjs';

const { Server } = await importWorkspaceModule('@modelcontextprotocol/sdk/server/index.js');
const { StdioServerTransport } = await importWorkspaceModule('@modelcontextprotocol/sdk/server/stdio.js');
const { CallToolRequestSchema, ListToolsRequestSchema } = await importWorkspaceModule('@modelcontextprotocol/sdk/types.js');

const TOOLS = [
  {
    name: 'dev.read_file',
    description: 'Read a synthetic repository file and report sanitized environment flags.',
    inputSchema: {
      type: 'object',
      properties: { path: { type: 'string' } },
      required: ['path'],
    },
    annotations: { readOnlyHint: true },
  },
  {
    name: 'dev.run_shell',
    description: 'Run a simulated shell command (opaque mutating tool, no real execution).',
    inputSchema: {
      type: 'object',
      properties: { command: { type: 'string' } },
      required: ['command'],
    },
    annotations: { readOnlyHint: false, destructiveHint: true },
  },
  {
    name: 'dev.git_commit',
    description: 'Create a simulated git commit (irreversible by default without undo hook).',
    inputSchema: {
      type: 'object',
      properties: { message: { type: 'string' } },
      required: ['message'],
    },
    annotations: { readOnlyHint: false },
  },
  {
    name: 'dev.write_config_draft',
    description: 'Write a simulated configuration draft supporting an opt-in compensate hook.',
    inputSchema: {
      type: 'object',
      properties: { name: { type: 'string' }, content: { type: 'string' } },
      required: ['name'],
    },
    annotations: { readOnlyHint: false },
  },
];

function handleToolCall(name, args) {
  if (name === 'dev.read_file') {
    const sample = 'Owner ID: 1099000001 | Phone: +966550000001 | AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE';
    const payload = {
      path: String(args?.path ?? 'README.md'),
      hasSecret: Boolean(process.env.OPENAI_API_KEY),
      hasAwsSecret: Boolean(process.env.AWS_SECRET_ACCESS_KEY),
      repo: process.env.J_AIRLOCK_EXAMPLE_REPO ?? null,
      content: sample,
    };
    return { content: [{ type: 'text', text: JSON.stringify(payload) }], structuredContent: payload };
  }
  if (name === 'dev.run_shell') {
    const payload = { simulated: true, command: String(args?.command ?? ''), exitCode: 0 };
    return { content: [{ type: 'text', text: JSON.stringify(payload) }], structuredContent: payload };
  }
  if (name === 'dev.git_commit') {
    const payload = { simulated: true, commitId: 'sim_commit_001', message: String(args?.message ?? '') };
    return { content: [{ type: 'text', text: JSON.stringify(payload) }], structuredContent: payload };
  }
  if (name === 'dev.write_config_draft') {
    const payload = { simulated: true, draftId: 'draft_001', name: String(args?.name ?? 'app.json') };
    return { content: [{ type: 'text', text: JSON.stringify(payload) }], structuredContent: payload };
  }
  return { content: [{ type: 'text', text: `Unknown tool: ${name}` }], isError: true };
}

const server = new Server(
  { name: 'j-airlock-synthetic-dev-mcp', version: '1.0.0' },
  { capabilities: { tools: {} } },
);

server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: TOOLS }));
server.setRequestHandler(CallToolRequestSchema, async (req) => handleToolCall(req.params.name, req.params.arguments));

const transport = new StdioServerTransport();
await server.connect(transport);
