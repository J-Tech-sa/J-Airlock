// SPDX-License-Identifier: Apache-2.0
import { mkdir } from 'node:fs/promises';
import path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import type { Tool as McpTool } from '@modelcontextprotocol/sdk/types.js';
import { InMemoryUndoLedger, PiiSessionVault, type Role, type UndoLedger } from '@j-tech-sa/taac';
import { scrubAirlockEnvironment } from '@j-tech-sa/airlock/policy';
import {
  createTierAStdioMcpProxy,
  scrubTierAText,
  type TierAStdioMcpProxy,
  type TierAUpstreamClient,
  type TierAUpstreamTool,
} from '@j-tech-sa/airlock/proxy';
import { createJFlightRecorder, InMemoryAirlockTelemetrySink } from '@j-tech-sa/airlock/recorder';
import type { AirlockProfileId } from '@j-tech-sa/airlock/schema';
import type { CliDeps, CliRunResult, ParsedCliCommand } from '../args.js';

type ProxyCmd = Extract<ParsedCliCommand, { readonly kind: 'proxy' }>;

const DEFAULT_IRREVERSIBLE_REASON =
  'Upstream stdio MCP tool does not declare a verified compensate() hook (reversible: false)';

export interface CreateStdioChildProxyBridgeOptions {
  readonly command?: string | undefined;
  readonly args?: readonly string[] | undefined;
  readonly env?: Record<string, string | undefined> | undefined;
  readonly envPassthrough?: readonly string[] | undefined;
  readonly stderr?: 'pipe' | 'ignore' | 'inherit' | undefined;
  readonly upstreamClient?: TierAUpstreamClient | undefined;
  readonly tools?: readonly TierAUpstreamTool[] | undefined;
  readonly profileId?: AirlockProfileId | undefined;
  readonly dbPath?: string | undefined;
  readonly flightDir?: string | undefined;
  readonly defaultCallerRole?: Role | undefined;
  readonly defaultTenantId?: string | undefined;
  readonly defaultCallerId?: string | undefined;
  readonly mode?: 'progressive' | 'direct' | 'both' | undefined;
}

export interface StdioChildProxyBridge {
  readonly proxy: TierAStdioMcpProxy;
  readonly strippedEnvKeys: readonly string[];
  readonly upstreamTools: readonly TierAUpstreamTool[];
  readonly transportPid: number | null;
  startStdio(): Promise<void>;
  close(): Promise<void>;
}

function mapMcpToolToUpstreamSpec(tool: McpTool): TierAUpstreamTool {
  const mutates = tool.annotations?.readOnlyHint !== true;
  return {
    id: tool.name,
    summary: tool.description ?? tool.title ?? tool.name,
    mutates,
    ...(mutates
      ? {
          irreversibleReason: DEFAULT_IRREVERSIBLE_REASON,
          riskLevel: 'high' as const,
        }
      : {
          riskLevel: 'low' as const,
        }),
  };
}

function wrapMcpClientAsUpstream(
  client: Client,
  transport: StdioClientTransport,
  vault: PiiSessionVault,
  tenantId: string,
): TierAUpstreamClient {
  return {
    async listTools() {
      const response = await client.listTools();
      return response.tools.map(mapMcpToolToUpstreamSpec);
    },
    async callTool(name, args, callOpts) {
      const reqOptions: Record<string, unknown> = {};
      if (callOpts?.signal !== undefined) {
        reqOptions['signal'] = callOpts.signal;
      }
      if (callOpts?.reportProgress !== undefined) {
        reqOptions['onprogress'] = (progress: { progress: number; total?: number; message?: string }) => {
          const cleanMessage =
            typeof progress.message === 'string'
              ? scrubTierAText(progress.message, vault, tenantId)
              : undefined;
          void callOpts.reportProgress?.({
            current: progress.progress,
            ...(progress.total !== undefined ? { total: progress.total } : {}),
            ...(cleanMessage !== undefined ? { message: cleanMessage } : {}),
          });
        };
      }
      return await client.callTool({ name, arguments: args }, undefined, reqOptions);
    },
    async close() {
      await client.close();
      await transport.close();
    },
  };
}

export async function createStdioChildProxyBridge(
  options: CreateStdioChildProxyBridgeOptions,
): Promise<StdioChildProxyBridge> {
  const scrubbed = scrubAirlockEnvironment(
    options.env ?? process.env,
    options.envPassthrough && options.envPassthrough.length > 0
      ? { allowKeys: options.envPassthrough }
      : undefined,
  );
  const piiVault = new PiiSessionVault();
  const tenantId = options.defaultTenantId ?? 'default-tenant';
  const telemetrySink = new InMemoryAirlockTelemetrySink();

  let sqliteLedger: { close(): void } | undefined;
  let undoLedger: UndoLedger;
  if (options.dbPath !== undefined) {
    const { SqliteWalUndoLedger } = await import('@j-tech-sa/taac/node');
    const opened = new SqliteWalUndoLedger(path.resolve(options.dbPath));
    sqliteLedger = opened;
    undoLedger = opened;
  } else {
    undoLedger = new InMemoryUndoLedger();
  }

  let recorder: Awaited<ReturnType<typeof createJFlightRecorder>> | undefined;
  if (options.flightDir !== undefined) {
    const flightPath = options.flightDir.endsWith('.jsonl')
      ? path.resolve(options.flightDir)
      : path.join(path.resolve(options.flightDir), 'airlock.jflight.jsonl');
    await mkdir(path.dirname(flightPath), { recursive: true });
    recorder = await createJFlightRecorder({ filePath: flightPath, piiVault });
  }

  let transport: StdioClientTransport | undefined;
  let upstreamClient: TierAUpstreamClient;
  let transportPid: number | null = null;
  if (options.upstreamClient !== undefined) {
    upstreamClient = options.upstreamClient;
  } else {
    if (!options.command) {
      throw new Error('ERR_MISSING_MCP_COMMAND: command or upstreamClient is required');
    }
    transport = new StdioClientTransport({
      command: options.command,
      args: [...(options.args ?? [])],
      env: scrubbed.cleanEnv,
      stderr: options.stderr ?? 'pipe',
    });
    const client = new Client({ name: 'j-airlock-stdio-client', version: '1.0.0' });
    await client.connect(transport);
    transportPid = transport.pid;
    if (transport.stderr && options.stderr !== 'inherit') {
      transport.stderr.on('data', () => undefined);
    }
    upstreamClient = wrapMcpClientAsUpstream(client, transport, piiVault, tenantId);
  }

  const upstreamTools =
    options.tools !== undefined
      ? [...options.tools]
      : typeof upstreamClient.listTools === 'function'
        ? [...(await upstreamClient.listTools())]
        : [];

  const proxy = await createTierAStdioMcpProxy({
    upstreamClient,
    tools: upstreamTools,
    telemetrySink,
    undoLedger,
    piiVault,
    airlockProfile: options.profileId ?? 'saudi-sme',
    mode: options.mode ?? 'direct',
    defaultTenantId: tenantId,
    defaultCallerRole: options.defaultCallerRole ?? 'team',
    ...(options.defaultCallerId !== undefined ? { defaultCallerId: options.defaultCallerId } : {}),
  });

  let closed = false;
  return {
    proxy,
    strippedEnvKeys: scrubbed.strippedKeys,
    upstreamTools,
    transportPid,
    startStdio: () => proxy.startStdio(),
    async close() {
      if (closed) return;
      closed = true;
      try {
        await proxy.close();
      } finally {
        recorder?.destroy();
        sqliteLedger?.close();
      }
    },
  };
}

export async function runProxyCommand(cmd: ProxyCmd, deps: CliDeps): Promise<CliRunResult> {
  let bridge: StdioChildProxyBridge;
  try {
    bridge = await createStdioChildProxyBridge({
      command: cmd.mcpCommand,
      args: cmd.mcpArgs,
      env: deps.env ?? process.env,
      envPassthrough: cmd.envPassthrough,
      profileId: cmd.profileId,
      ...(cmd.dbPath !== undefined ? { dbPath: cmd.dbPath } : {}),
      ...(cmd.flightDir !== undefined ? { flightDir: cmd.flightDir } : {}),
      stderr: 'pipe',
    });
  } catch (err) {
    return {
      exitCode: 1,
      stdout: '',
      stderr: `ERR_PROXY_START_FAILED: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
  try {
    await bridge.startStdio();
    await new Promise<void>((resolve) => {
      const shutdown = (): void => {
        cleanup();
        void bridge.close().finally(resolve);
      };
      const cleanup = (): void => {
        deps.abortSignal?.removeEventListener('abort', shutdown);
        process.removeListener('SIGINT', shutdown);
        process.removeListener('SIGTERM', shutdown);
      };
      if (deps.abortSignal?.aborted) {
        shutdown();
        return;
      }
      deps.abortSignal?.addEventListener('abort', shutdown, { once: true });
      process.once('SIGINT', shutdown);
      process.once('SIGTERM', shutdown);
    });
    return { exitCode: 0, stdout: '', stderr: '' };
  } catch (err) {
    await bridge.close();
    return {
      exitCode: 1,
      stdout: '',
      stderr: `ERR_PROXY_RUNTIME_FAILED: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
}
