// SPDX-License-Identifier: Apache-2.0
import {
  PiiSessionVault,
  ROLE_RANKS,
  TaacError,
  VALID_RECIPIENTS,
  VALID_ROLES,
  enforceClaim,
  parseSingleClaim,
  z,
  type ExtendedToolContext,
  type RecipientSurface,
  type Role,
  type Runtime,
} from '@j-tech-sa/taac';
import { createHttpAdapter, type HttpAdapterOptions } from '@j-tech-sa/taac-http';
import { Hono, type Context } from 'hono';
import { AIRLOCK_ERROR_CODES, AirlockError, AirlockForbiddenError } from '../schema/index.js';
import { assertZeroRawPiiInRecord, mintCleanUuid, type AirlockTelemetrySink } from '../recorder/index.js';
import {
  AirlockTransactionHost,
  scrubErrorObject,
  scrubStringsDeep,
} from '../openapi/index.js';

export interface TierBOpenApiHostOptions {
  readonly bundle?: {
    readonly wrapped: { readonly runtime: Runtime<any> };
    readonly host: AirlockTransactionHost;
    readonly piiVault?: PiiSessionVault | undefined;
  } | undefined;
  readonly runtime?: Runtime<any> | undefined;
  readonly host?: AirlockTransactionHost | undefined;
  readonly piiVault?: PiiSessionVault | undefined;
  readonly telemetrySink?: AirlockTelemetrySink | undefined;
  readonly basePath?: string | undefined;
  readonly contextFactory?: HttpAdapterOptions['contextFactory'] | undefined;
  readonly defaultCallerRole?: Role | undefined;
  readonly defaultTenantId?: string | undefined;
  readonly defaultCallerId?: string | undefined;
  readonly defaultRecipient?: RecipientSurface | undefined;
  readonly maxBodyBytes?: number | undefined;
  readonly computeStateHash?: HttpAdapterOptions['computeStateHash'] | undefined;
}

export interface TierBOpenApiHost {
  readonly app: Hono;
  readonly runtime: Runtime<any>;
  readonly host: AirlockTransactionHost;
  readonly basePath: string;
  handleRequest(req: Request): Promise<Response>;
}

const RewindBodySchema = z.object({
  transactionId: z.string().min(1),
  resume: z.boolean().optional(),
  summaryJsonPath: z.string().min(1).optional(),
  jflightJsonlPath: z.string().min(1).optional(),
});

async function readBoundedRewindBody(c: Context, maxBytes = 1_048_576): Promise<Record<string, unknown>> {
  const ct = (c.req.header('content-type') ?? '').toLowerCase();
  if (ct && !ct.includes('application/json') && !ct.includes('+json')) {
    throw new TaacError('ERR_UNSUPPORTED_MEDIA_TYPE', 'Content-Type must be application/json', 415);
  }
  const rawLen = c.req.header('content-length');
  if (rawLen !== undefined && rawLen.trim().length > 0) {
    const n = Number(rawLen);
    if (Number.isFinite(n) && n > maxBytes) {
      throw new TaacError('ERR_PAYLOAD_TOO_LARGE', `Body exceeds ${maxBytes} bytes`, 413);
    }
  }
  const rawText = await c.req.text();
  if (Buffer.byteLength(rawText, 'utf8') > maxBytes) {
    throw new TaacError('ERR_PAYLOAD_TOO_LARGE', `Body exceeds ${maxBytes} bytes`, 413);
  }
  if (!rawText.trim()) return {};
  try {
    const parsed: unknown = JSON.parse(rawText);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? (parsed as Record<string, unknown>) : {};
  } catch (err) {
    throw TaacError.inputValidationFailed('Invalid JSON body on /airlock/rewind', err);
  }
}

async function resolveRewindContext(
  c: Context,
  body: Record<string, unknown>,
  options: TierBOpenApiHostOptions,
): Promise<ExtendedToolContext> {
  const custom = options.contextFactory ? await options.contextFactory(c) : undefined;
  const headerValues = (names: readonly string[]): string[] =>
    names.map((n) => c.req.header(n)).filter((v): v is string => v !== undefined);

  const roleClaims = [...(typeof body['callerRole'] === 'string' ? [body['callerRole']] : []), ...headerValues(['x-caller-role', 'x-role'])];
  const tenantClaims = [...(typeof body['tenantId'] === 'string' ? [body['tenantId']] : []), ...headerValues(['x-tenant-id', 'x-taac-tenant-id'])];
  const callerClaims = [...(typeof body['callerId'] === 'string' ? [body['callerId']] : []), ...headerValues(['x-caller-id', 'x-user-id'])];
  const recipientClaims = [...(typeof body['recipient'] === 'string' ? [body['recipient']] : []), ...headerValues(['x-recipient', 'x-taac-recipient'])];

  const claimedRole = parseSingleClaim(roleClaims, 'callerRole', true, 'request');
  if (claimedRole !== undefined && !VALID_ROLES.has(claimedRole as Role)) {
    throw TaacError.rbacDenied(`Invalid caller role '${claimedRole}'`);
  }
  enforceClaim(claimedRole, custom?.callerRole, false, 'callerRole');
  const claimedTenant = parseSingleClaim(tenantClaims, 'tenantId', false, 'request');
  enforceClaim(claimedTenant, custom?.tenantId, false, 'tenantId');
  const claimedCaller = parseSingleClaim(callerClaims, 'callerId', false, 'request');
  enforceClaim(claimedCaller, custom?.callerId, false, 'callerId');
  const claimedRecipient = parseSingleClaim(recipientClaims, 'recipient', true, 'request');
  if (claimedRecipient !== undefined && !VALID_RECIPIENTS.has(claimedRecipient as RecipientSurface)) {
    throw TaacError.rbacDenied(`Invalid recipient '${claimedRecipient}'`);
  }
  enforceClaim(claimedRecipient, custom?.recipient, false, 'recipient');

  const callerRole: Role = custom?.callerRole ?? (claimedRole as Role | undefined) ?? options.defaultCallerRole ?? 'user';
  const tenantId = custom?.tenantId ?? claimedTenant ?? options.defaultTenantId ?? 'default';
  const callerId = custom?.callerId ?? claimedCaller ?? options.defaultCallerId ?? 'anonymous';
  const recipient: RecipientSurface = custom?.recipient ?? (claimedRecipient as RecipientSurface | undefined) ?? options.defaultRecipient ?? 'ai';

  return {
    tenantId,
    callerId,
    callerRole,
    recipient,
    idempotencyKey: custom?.idempotencyKey ?? (c.req.header('idempotency-key') || mintCleanUuid()),
    ...(custom?.sessionId ? { sessionId: custom.sessionId } : {}),
    ports: custom?.ports ?? {},
    computeStateHash: custom?.computeStateHash ?? (async () => ''),
    nowIso: custom?.nowIso ?? (() => new Date().toISOString()),
    nowMs: custom?.nowMs ?? (() => Date.now()),
  };
}

export function createTierBOpenApiHost(options: TierBOpenApiHostOptions): TierBOpenApiHost {
  const runtime = options.bundle?.wrapped.runtime ?? options.runtime;
  const host = options.bundle?.host ?? options.host;
  if (!runtime || !host) {
    throw TaacError.inputValidationFailed('createTierBOpenApiHost requires either bundle or { runtime, host }');
  }
  const basePath = options.basePath ?? '/taac';
  const vault = options.piiVault ?? options.bundle?.piiVault ?? runtime.piiVault ?? host.piiVault;

  const adapterOpts: HttpAdapterOptions = {
    basePath,
    allowUnverifiedClaimsForDev: false,
    csrfProtection: false,
    ...(options.contextFactory !== undefined ? { contextFactory: options.contextFactory } : {}),
    ...(options.defaultCallerRole !== undefined ? { defaultCallerRole: options.defaultCallerRole } : {}),
    ...(options.defaultTenantId !== undefined ? { defaultTenantId: options.defaultTenantId } : {}),
    ...(options.defaultCallerId !== undefined ? { defaultCallerId: options.defaultCallerId } : {}),
    ...(options.defaultRecipient !== undefined ? { defaultRecipient: options.defaultRecipient } : {}),
    ...(options.maxBodyBytes !== undefined ? { maxBodyBytes: options.maxBodyBytes } : {}),
    ...(options.computeStateHash !== undefined ? { computeStateHash: options.computeStateHash } : {}),
  };

  const app = createHttpAdapter(runtime, adapterOpts);

  app.post('/airlock/rewind', async (c) => {
    let activeTenantId: string | undefined;
    try {
      const body = await readBoundedRewindBody(c, options.maxBodyBytes);
      const ctx = await resolveRewindContext(c, body, options);
      activeTenantId = ctx.tenantId;
      if (ctx.callerRole === 'auditor') {
        throw new AirlockForbiddenError('Auditors are strictly read-only and cannot invoke /airlock/rewind');
      }
      if (ROLE_RANKS[ctx.callerRole] < ROLE_RANKS.team) {
        throw TaacError.rbacDenied(`Role '${ctx.callerRole}' is not authorized to invoke /airlock/rewind`);
      }
      const parsed = RewindBodySchema.safeParse(body);
      if (!parsed.success) {
        throw TaacError.inputValidationFailed('Invalid /airlock/rewind payload', parsed.error.issues);
      }
      const result = await host.rewindTransaction(parsed.data.transactionId, ctx, {
        ...(parsed.data.resume !== undefined ? { resume: parsed.data.resume } : {}),
        ...(parsed.data.summaryJsonPath !== undefined ? { summaryJsonPath: parsed.data.summaryJsonPath } : {}),
        ...(parsed.data.jflightJsonlPath !== undefined ? { jflightJsonlPath: parsed.data.jflightJsonlPath } : {}),
      });
      const safeOut = scrubStringsDeep(result, vault, ctx.tenantId);
      assertZeroRawPiiInRecord(safeOut, { includeCorporateTin: true });
      return c.json(safeOut, 200);
    } catch (err) {
      const scrubbed = scrubErrorObject(err instanceof Error ? err : new Error(String(err)), vault, activeTenantId);
      const code =
        scrubbed instanceof AirlockError || scrubbed instanceof TaacError
          ? scrubbed.code
          : AIRLOCK_ERROR_CODES.EXTERNAL_RUNTIME_FAILED;
      const rawStatus =
        scrubbed instanceof AirlockError
          ? scrubbed.status
          : scrubbed instanceof TaacError
            ? scrubbed.statusCode
            : (scrubbed as { status?: unknown; statusCode?: unknown }).status ??
              (scrubbed as { statusCode?: unknown }).statusCode;
      const status = typeof rawStatus === 'number' && rawStatus >= 400 && rawStatus < 600 ? rawStatus : 500;
      const details = (scrubbed as { details?: unknown }).details;
      const payload = scrubStringsDeep(
        { error: { code, message: scrubbed.message, ...(details !== undefined ? { details } : {}) } },
        vault,
        activeTenantId,
      );
      assertZeroRawPiiInRecord(payload, { includeCorporateTin: true });
      return c.json(payload, status as 400 | 403 | 404 | 409 | 500);
    }
  });

  return {
    app,
    runtime,
    host,
    basePath,
    handleRequest: (req: Request) => Promise.resolve(app.fetch(req)),
  };
}
