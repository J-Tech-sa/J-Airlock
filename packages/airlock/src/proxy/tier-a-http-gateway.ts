// SPDX-License-Identifier: Apache-2.0
import { PiiSessionVault, TaacError, type Runtime } from '@j-tech-sa/taac';
import {
  DEFAULT_MAX_MCP_HTTP_BODY_BYTES,
  DEFAULT_MCP_ALLOWED_HOSTS,
  createMcpStreamableHttpGateway,
  createMcpStreamableHttpHandler,
  mountMcpStreamableHttp,
  type McpAdapterOptions,
  type McpStreamableHttpGateway,
  type McpStreamableHttpHandler,
  type McpStreamableHttpOptions,
} from '@j-tech-sa/taac-mcp';
import { Hono } from 'hono';
import { AIRLOCK_ERROR_CODES, type AirlockProfileId } from '../schema/index.js';
import { InMemoryAirlockTelemetrySink, type AirlockTelemetrySink } from '../recorder/index.js';
import { scrubTierAText } from './tier-a-bridge.js';
import { createTierAStdioMcpProxy, type TierAStdioMcpProxyOptions } from './tier-a-stdio.js';

export { DEFAULT_MAX_MCP_HTTP_BODY_BYTES, DEFAULT_MCP_ALLOWED_HOSTS };

export interface TierAStreamableHttpProxyOptions
  extends Omit<McpStreamableHttpOptions, 'adapterOptions'> {
  readonly runtime?: Runtime<any> | undefined;
  readonly upstream?: Omit<TierAStdioMcpProxyOptions, 'mode' | 'contextFactory'> | undefined;
  readonly adapterOptions?: Omit<McpAdapterOptions, 'allowUnverifiedClaimsForDev'> | undefined;
  readonly app?: Hono | undefined;
  readonly telemetrySink?: AirlockTelemetrySink | undefined;
  readonly airlockProfile?: AirlockProfileId | undefined;
  readonly piiVault?: PiiSessionVault | undefined;
  readonly sessionId?: string | undefined;
}

export interface TierAStreamableHttpProxy {
  readonly app: Hono;
  readonly gateway: McpStreamableHttpGateway;
  readonly runtime: Runtime<any>;
  readonly telemetrySink: AirlockTelemetrySink;
  readonly maxBodyBytes: number;
  readonly allowedHosts: readonly string[];
  readonly path: string;
  readonly activeSessionCount: number;
  handleRequest(req: Request): Promise<Response>;
  closeAll(): Promise<void>;
  close(): Promise<void>;
  stop(): Promise<void>;
}

function buildSanitizedHttpOptions(
  options: TierAStreamableHttpProxyOptions,
): McpStreamableHttpOptions {
  const rawAdapterOpts = options.adapterOptions as Record<string, unknown> | undefined;
  if (rawAdapterOpts?.['allowUnverifiedClaimsForDev'] === true) {
    throw TaacError.rbacDenied(
      'allowUnverifiedClaimsForDev is strictly forbidden on Tier A Streamable HTTP proxy',
    );
  }
  const safeAdapterOptions: McpAdapterOptions = {
    ...(options.adapterOptions ?? {}),
    allowUnverifiedClaimsForDev: false,
  };
  return {
    ...options,
    stateful: options.stateful ?? true,
    enableJsonResponse: options.enableJsonResponse ?? true,
    enableDnsRebindingProtection: options.enableDnsRebindingProtection ?? true,
    maxBodyBytes: options.maxBodyBytes ?? DEFAULT_MAX_MCP_HTTP_BODY_BYTES,
    allowedHosts: options.allowedHosts ?? DEFAULT_MCP_ALLOWED_HOSTS,
    path: options.path ?? '/mcp',
    adapterOptions: safeAdapterOptions,
  };
}

function emitHttpGatewayTelemetry(params: {
  readonly sink: AirlockTelemetrySink;
  readonly req: Request;
  readonly status: number;
  readonly airlockProfile: AirlockProfileId;
  readonly sessionId: string;
  readonly vault: PiiSessionVault;
}): void {
  let pathname = '/mcp';
  try {
    pathname = scrubTierAText(new URL(params.req.url).pathname, params.vault);
  } catch {
    pathname = '/mcp';
  }
  const mcpSessionId = params.req.headers.get('mcp-session-id');
  const safeSession = mcpSessionId ? scrubTierAText(mcpSessionId, params.vault) : params.sessionId;
  const errorCode =
    params.status === 403
      ? AIRLOCK_ERROR_CODES.RBAC_DENIED
      : params.status === 413
        ? AIRLOCK_ERROR_CODES.BUDGET_EXCEEDED
        : params.status >= 400
          ? AIRLOCK_ERROR_CODES.EXTERNAL_RUNTIME_FAILED
          : undefined;

  params.sink.emit({
    sessionId: safeSession,
    airlockDoor: 'door2_mcp',
    airlockProfile: params.airlockProfile,
    httpMethod: params.req.method.toUpperCase(),
    httpUri: pathname,
    httpStatus: params.status,
    action: params.status < 400 ? 'http_dispatch' : 'http_rejected',
    status: params.status < 400 ? 'ALLOWED' : 'DENIED',
    ...(errorCode !== undefined ? { errorCode } : {}),
    unmapped: {
      airlock_tier: 'tier_a_mcp',
      mcp_transport: 'streamable_http',
      mcp_session_id: safeSession,
      tool_mutates: 'false',
      tool_reversibility: 'irreversible',
      tool_compensate_registered: 'false',
      undo_ledger_status: 'NONE',
    },
    reversibilityReceipt: {
      tier: 'tier_a_mcp',
      reversibility: 'irreversible',
      reversible: false,
      compensateRegistered: false,
      compensateHookId: null,
      undoToken: null,
      undoLedgerStatus: 'NONE',
    },
  });
}

export function createTierAStreamableHttpGateway(
  runtime: Runtime<any>,
  options?: Omit<TierAStreamableHttpProxyOptions, 'runtime' | 'upstream'>,
): McpStreamableHttpGateway {
  const httpOptions = buildSanitizedHttpOptions({ ...(options ?? {}), runtime });
  return createMcpStreamableHttpGateway(runtime, httpOptions);
}

export function createTierAStreamableHttpHandler(
  runtime: Runtime<any>,
  options?: Omit<TierAStreamableHttpProxyOptions, 'runtime' | 'upstream'>,
): McpStreamableHttpHandler {
  const httpOptions = buildSanitizedHttpOptions({ ...(options ?? {}), runtime });
  return createMcpStreamableHttpHandler(runtime, httpOptions);
}

export async function createTierAStreamableHttpProxy(
  options: TierAStreamableHttpProxyOptions,
): Promise<TierAStreamableHttpProxy> {
  const telemetrySink = options.telemetrySink ?? new InMemoryAirlockTelemetrySink();
  const airlockProfile = options.airlockProfile ?? 'saudi-sme';
  const defaultSessionId = options.sessionId ?? 'tier-a-http-session';

  let ownedProxyClose: (() => Promise<void>) | undefined;
  let runtime = options.runtime;
  let vault = options.piiVault ?? runtime?.piiVault;

  if (!runtime) {
    if (!options.upstream) {
      throw TaacError.inputValidationFailed(
        'createTierAStreamableHttpProxy requires either runtime or upstream options',
      );
    }
    const stdioProxy = await createTierAStdioMcpProxy({
      ...options.upstream,
      telemetrySink,
      airlockProfile,
      sessionId: defaultSessionId,
      ...(vault !== undefined ? { piiVault: vault } : {}),
    });
    runtime = stdioProxy.runtime;
    vault = stdioProxy.piiVault;
    ownedProxyClose = () => stdioProxy.close();
  }

  const activeVault = vault ?? new PiiSessionVault();
  const httpOptions = buildSanitizedHttpOptions(options);
  const path = httpOptions.path ?? '/mcp';
  const maxBodyBytes = httpOptions.maxBodyBytes ?? DEFAULT_MAX_MCP_HTTP_BODY_BYTES;
  const allowedHosts = httpOptions.allowedHosts ?? DEFAULT_MCP_ALLOWED_HOSTS;
  const app = options.app ?? new Hono();

  app.use(path, async (c, next) => {
    await next();
    emitHttpGatewayTelemetry({
      sink: telemetrySink,
      req: c.req.raw,
      status: c.res.status,
      airlockProfile,
      sessionId: defaultSessionId,
      vault: activeVault,
    });
  });

  const gateway = mountMcpStreamableHttp(app, runtime, httpOptions);

  const closeAll = async (): Promise<void> => {
    await gateway.closeAll();
    if (ownedProxyClose) {
      await ownedProxyClose();
    }
  };

  return {
    app,
    gateway,
    runtime,
    telemetrySink,
    maxBodyBytes,
    allowedHosts,
    path,
    get activeSessionCount(): number {
      return gateway.activeSessionCount;
    },
    handleRequest: (req: Request) => Promise.resolve(app.fetch(req)),
    closeAll,
    close: closeAll,
    stop: closeAll,
  };
}
