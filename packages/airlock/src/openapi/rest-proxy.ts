// SPDX-License-Identifier: Apache-2.0
import {
  PiiSessionVault,
  TaacError,
  scrubErrorForVault,
  scrubFreeTextPii,
} from '@j-tech-sa/taac';
import {
  DEFAULT_PROXY_ALLOWED_HOSTS,
  REST_PROXY_PORT,
  createRestProxyPort,
  validateProxyTargetUrl,
  type RestProxyPort,
  type RestProxyPortOptions,
  type RestProxyRequest,
  type RestProxyResponse,
} from '@j-tech-sa/taac-http';
import {
  AIRLOCK_ERROR_CODES,
  AirlockError,
  PRCExternalDeniedError,
  type AirlockProfileId,
  type Role,
} from '../schema/index.js';
import { assertNonPrcAirlockTarget } from '../policy/index.js';
import type { AirlockTelemetrySink } from '../recorder/index.js';

export const DEFAULT_AIRLOCK_REST_PROXY_MAX_BYTES = 5 * 1024 * 1024;
export const DEFAULT_AIRLOCK_REST_PROXY_TIMEOUT_MS = 30_000;

export { DEFAULT_PROXY_ALLOWED_HOSTS, REST_PROXY_PORT, validateProxyTargetUrl };

export interface AirlockRestProxyPortOptions extends RestProxyPortOptions {
  readonly telemetrySink?: AirlockTelemetrySink | undefined;
  readonly sessionId?: string | undefined;
  readonly tenantId?: string | undefined;
  readonly actorRole?: Role | undefined;
  readonly airlockProfile?: AirlockProfileId | undefined;
}

function scrubUnknownError(err: unknown, vault: PiiSessionVault, tenantId: string | undefined): Error {
  const scrubbed = scrubErrorForVault(err, vault, 'ai', tenantId);
  if (err instanceof PRCExternalDeniedError) {
    const safeMsg = scrubFreeTextPii(scrubbed instanceof Error ? scrubbed.message : err.message, vault, 'ai', tenantId);
    return new PRCExternalDeniedError(safeMsg, err.prcBlockReason, err.details);
  }
  if (err instanceof AirlockError) {
    const safeMsg = scrubFreeTextPii(scrubbed instanceof Error ? scrubbed.message : err.message, vault, 'ai', tenantId);
    return new AirlockError(err.code, safeMsg, { status: err.status, details: err.details });
  }
  if (scrubbed instanceof Error) return scrubbed;
  return new Error(scrubFreeTextPii(String(err), vault, 'ai', tenantId));
}

function extractSafeHost(rawUrl: string): string | undefined {
  try {
    return new URL(rawUrl).hostname;
  } catch {
    return undefined;
  }
}

function emitProxyTelemetry(
  sink: AirlockTelemetrySink | undefined,
  vault: PiiSessionVault,
  req: RestProxyRequest,
  opts: AirlockRestProxyPortOptions,
  outcome: {
    readonly ok: boolean;
    readonly httpStatus: number;
    readonly safeUrl?: string | undefined;
    readonly error?: Error | undefined;
  },
): void {
  if (!sink) return;
  const tenantId = req.tenantId ?? opts.tenantId;
  const rawUri = outcome.safeUrl ?? req.pathTemplate;
  const safeUri = scrubFreeTextPii(rawUri, vault, 'ai', tenantId);
  const host = outcome.safeUrl ? extractSafeHost(outcome.safeUrl) : extractSafeHost(req.baseUrl);
  const safeHost = host ? scrubFreeTextPii(host, vault, 'ai', tenantId) : undefined;
  const errorCode =
    outcome.error instanceof AirlockError || outcome.error instanceof TaacError
      ? outcome.error.code
      : undefined;
  const rawMessage = outcome.error
    ? scrubFreeTextPii(outcome.error.message, vault, 'ai', tenantId).slice(0, 240)
    : undefined;

  sink.emit({
    sessionId: opts.sessionId ?? 'rest-proxy-session',
    ...(tenantId !== undefined ? { tenantId } : {}),
    actorRole: opts.actorRole ?? 'team',
    airlockDoor: 'door2_openapi',
    ...(opts.airlockProfile !== undefined ? { airlockProfile: opts.airlockProfile } : {}),
    httpMethod: req.method,
    httpUri: safeUri,
    httpStatus: outcome.httpStatus,
    ...(safeHost !== undefined ? { httpHost: safeHost } : {}),
    ...(errorCode !== undefined ? { errorCode } : {}),
    action: outcome.ok ? 'allow' : 'deny',
    status: outcome.ok ? 'success' : 'failure',
    severityId: outcome.ok ? 1 : 4,
    wanEgressBytes: 0,
    ...(rawMessage !== undefined ? { rawMessage } : {}),
    unmapped: {
      airlock_tier: 'tier_b_openapi',
      ...(outcome.error instanceof PRCExternalDeniedError ? { prc_block_reason: outcome.error.prcBlockReason } : {}),
    },
  });
}

function buildGuardedDnsLookup(
  customLookup: RestProxyPortOptions['dnsLookup'],
  hasCustomFetch: boolean,
): RestProxyPortOptions['dnsLookup'] {
  if (customLookup) {
    return async (hostname: string) => {
      const ips = await customLookup(hostname);
      assertNonPrcAirlockTarget({ resolvedIps: ips });
      return ips;
    };
  }
  if (hasCustomFetch) return undefined;
  return async (hostname: string) => {
    const dnsMod = await import('node:dns/promises');
    const recs = await dnsMod.lookup(hostname, { all: true, verbatim: true });
    const ips = recs.map((r) => r.address);
    assertNonPrcAirlockTarget({ resolvedIps: ips });
    return ips;
  };
}

function buildRedirectBlockingFetch(baseFetch: NonNullable<RestProxyPortOptions['fetch']>): NonNullable<RestProxyPortOptions['fetch']> {
  return async (input, init) => {
    const response = await baseFetch(input, { ...init, redirect: 'error' });
    if (response.status >= 300 && response.status < 400) {
      await response.body?.cancel().catch(() => undefined);
      throw new TaacError(
        AIRLOCK_ERROR_CODES.PROXY_SSRF_DENIED,
        `ERR_PROXY_SSRF_DENIED: HTTP ${response.status} redirect blocked by Airlock REST proxy`,
        403,
        { status: response.status, ssrfBlockReason: 'redirect' },
      );
    }
    return response;
  };
}

export function createAirlockRestProxyPort(options: AirlockRestProxyPortOptions = {}): RestProxyPort {
  const defaultVault = options.piiVault ?? new PiiSessionVault();
  const baseFetch = options.fetch ?? globalThis.fetch.bind(globalThis);
  const dnsLookup = buildGuardedDnsLookup(options.dnsLookup, Boolean(options.fetch));

  const innerPort = createRestProxyPort({
    ...options,
    allowedHosts: options.allowedHosts ?? DEFAULT_PROXY_ALLOWED_HOSTS,
    timeoutMs: options.timeoutMs ?? DEFAULT_AIRLOCK_REST_PROXY_TIMEOUT_MS,
    maxResponseBytes: options.maxResponseBytes ?? DEFAULT_AIRLOCK_REST_PROXY_MAX_BYTES,
    fetch: buildRedirectBlockingFetch(baseFetch),
    ...(dnsLookup !== undefined ? { dnsLookup } : {}),
  });

  const port: RestProxyPort = {
    async request<TData = unknown>(req: RestProxyRequest): Promise<RestProxyResponse<TData>> {
      const vault = req.piiVault ?? defaultVault;
      const tenantId = req.tenantId ?? options.tenantId;
      try {
        assertNonPrcAirlockTarget({ url: req.baseUrl });
        const response = await innerPort.request<TData>({
          ...req,
          piiVault: vault,
          ...(tenantId !== undefined ? { tenantId } : {}),
        });
        emitProxyTelemetry(options.telemetrySink, vault, req, options, {
          ok: true,
          httpStatus: response.status,
          safeUrl: response.url,
        });
        return response;
      } catch (rawErr) {
        const scrubbedErr = scrubUnknownError(rawErr, vault, tenantId);
        const httpStatus =
          scrubbedErr instanceof AirlockError
            ? scrubbedErr.status
            : scrubbedErr instanceof TaacError
              ? scrubbedErr.statusCode
              : 502;
        emitProxyTelemetry(options.telemetrySink, vault, req, options, {
          ok: false,
          httpStatus,
          error: scrubbedErr,
        });
        throw scrubbedErr;
      }
    },
  };

  for (const sym of Object.getOwnPropertySymbols(innerPort)) {
    const descriptor = Object.getOwnPropertyDescriptor(innerPort, sym);
    if (descriptor) Object.defineProperty(port, sym, descriptor);
  }
  return port;
}
