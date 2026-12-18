// SPDX-License-Identifier: Apache-2.0
import { randomBytes, randomUUID } from 'node:crypto';
import {
  PiiSessionVault,
  collectPiiHandlesFromValue,
  projectOutboundForRecipient,
  registerInboundPii,
  restoreTokensInRam,
  stripCallerCredentialsDeep,
} from '@j-tech-sa/taac';
import {
  type BoundaryContext,
  type OutboundPrivacyPort,
  type PrivacyScrubMode,
  type PrivacyScrubOptions,
  type PrivacyScrubResult,
  type WireAliasFormat,
} from '../schema/index.js';
import {
  assertNonPrcAirlockTarget,
  assertZatcaVatEgressPolicy,
  scrubAirlockEnvironment,
} from '../policy/index.js';
import { SessionHandleAliasTable } from './alias-table.js';
import { applyPass2ToString, scrubStringPass1 } from './privacy-helpers.js';
import type {
  SessionRamWipeReceipt,
  StackedPrivacyHandle,
  StackedScrubTelemetry,
} from './types.js';

const FORBIDDEN_PROTO_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export interface StackedOutboundPrivacyOptions {
  readonly sessionId?: string | undefined;
  readonly tenantId?: string | undefined;
  readonly wireAliasFormat?: WireAliasFormat | undefined;
  readonly externalPort?: OutboundPrivacyPort | undefined;
  readonly secondaryRedactor?:
    | ((
        text: string,
        mode?: PrivacyScrubMode,
        options?: PrivacyScrubOptions,
      ) => Promise<PrivacyScrubResult> | PrivacyScrubResult)
    | undefined;
  readonly stackingMode?: 'mode1' | 'mode2' | undefined;
  readonly includeCyberIndicators?: boolean | undefined;
  readonly preserveCorporateZatcaVat?: boolean | undefined;
  readonly boundaryContext?: BoundaryContext | undefined;
  readonly maxEntries?: number | undefined;
  readonly ttlMs?: number | undefined;
  readonly blockOnSecretSpan?: boolean | undefined;
  readonly env?: Readonly<Record<string, string | undefined>> | undefined;
  readonly extraSecrets?: readonly string[] | undefined;
}

function wrapSecondaryRedactorPort(
  secondaryRedactor: NonNullable<StackedOutboundPrivacyOptions['secondaryRedactor']>,
): OutboundPrivacyPort {
  return {
    scrubForOutbound(text: string, options?: PrivacyScrubOptions) {
      return secondaryRedactor(text, options?.mode, options);
    },
    assertNonPrcTarget(endpointOrModel: string, kind?: 'endpoint' | 'model' | 'mcp') {
      if (kind === 'model') {
        assertNonPrcAirlockTarget({ model: endpointOrModel, provider: endpointOrModel });
      } else {
        assertNonPrcAirlockTarget({ url: endpointOrModel, provider: endpointOrModel });
      }
    },
    assertZatcaVatEgressPolicy(input) {
      assertZatcaVatEgressPolicy(input);
    },
  };
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  if (typeof v !== 'object' || v === null || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
}

interface WalkScrubContext {
  readonly vault: PiiSessionVault;
  readonly sessionPinId: string;
  readonly externalPort: OutboundPrivacyPort | undefined;
  readonly stackingMode: 'mode1' | 'mode2';
  readonly blockOnSecretSpan: boolean;
  readonly extraSecrets: readonly string[];
  readonly tenantId: string | undefined;
  readonly includeCyberIndicators: boolean;
  readonly scrubOpts: {
    readonly mode: PrivacyScrubMode;
    readonly preserveCorporateZatcaVat: boolean;
    readonly boundaryContext: BoundaryContext;
    readonly tenantId?: string | undefined;
    readonly includeCyberIndicators: boolean;
  };
  readonly categoriesDetected: Set<string>;
  readonly visited: WeakSet<object>;
  blockedCount: number;
}

async function walkScrubPass1And2(node: unknown, ctx: WalkScrubContext): Promise<unknown> {
  if (node === null || node === undefined) return node;
  if (typeof node === 'string') {
    const pass1 = scrubStringPass1(
      node,
      ctx.vault,
      ctx.tenantId,
      ctx.includeCyberIndicators,
      ctx.extraSecrets,
    );
    ctx.blockedCount += pass1.blockedSecrets;
    if (!ctx.externalPort) return pass1.text;
    const pass2 = await applyPass2ToString(
      pass1.text,
      ctx.externalPort,
      ctx.stackingMode,
      ctx.vault,
      ctx.tenantId,
      ctx.sessionPinId,
      ctx.scrubOpts,
      ctx.categoriesDetected,
      ctx.blockOnSecretSpan,
    );
    ctx.blockedCount += pass2.blockedCount;
    return pass2.text;
  }
  if (typeof node !== 'object') return node;
  if (ctx.visited.has(node)) return '[Circular]';
  ctx.visited.add(node);
  try {
    if (Array.isArray(node)) {
      const arr: unknown[] = [];
      for (const item of node) arr.push(await walkScrubPass1And2(item, ctx));
      return arr;
    }
    if (!isPlainObject(node)) return node;
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(node)) {
      if (FORBIDDEN_PROTO_KEYS.has(k)) continue;
      out[k] = await walkScrubPass1And2(v, ctx);
    }
    return out;
  } finally {
    ctx.visited.delete(node);
  }
}

async function runStackedScrub<T>(
  payload: T,
  state: {
    readonly vault: PiiSessionVault;
    readonly aliasTable: SessionHandleAliasTable;
    readonly sessionPinId: string;
    readonly wireAliasFormat: WireAliasFormat;
    readonly stackingMode: 'mode1' | 'mode2';
    readonly blockOnSecretSpan: boolean;
    readonly extraSecrets: readonly string[];
    readonly defaultTenantId: string | undefined;
    readonly defaultIncludeCyber: boolean;
    readonly defaultBoundary: BoundaryContext;
    readonly defaultPreserveZatca: boolean;
    readonly env: Readonly<Record<string, string | undefined>> | undefined;
    readonly externalPort: OutboundPrivacyPort | undefined;
  },
  callOpts?: {
    readonly schema?: unknown;
    readonly tenantId?: string | undefined;
    readonly target?: {
      readonly url?: string | undefined;
      readonly model?: string | undefined;
      readonly provider?: string | undefined;
      readonly resolvedIps?: readonly string[] | undefined;
    } | undefined;
    readonly preserveCorporateZatcaVat?: boolean | undefined;
    readonly boundaryContext?: BoundaryContext | undefined;
    readonly mode?: PrivacyScrubMode | undefined;
    readonly includeCyberIndicators?: boolean | undefined;
  },
): Promise<{ readonly scrubbedPayload: T; readonly telemetry: StackedScrubTelemetry }> {
  const boundaryContext: BoundaryContext = callOpts?.boundaryContext ?? state.defaultBoundary;
  const preserveCorporateZatcaVat =
    callOpts?.preserveCorporateZatcaVat ?? state.defaultPreserveZatca;
  const tenantId = callOpts?.tenantId ?? state.defaultTenantId;
  const includeCyberIndicators = callOpts?.includeCyberIndicators ?? state.defaultIncludeCyber;
  const mode: PrivacyScrubMode = callOpts?.mode ?? 'IDE_WORKSPACE_MODE';

  if (callOpts?.target) assertNonPrcAirlockTarget(callOpts.target);
  assertZatcaVatEgressPolicy({ preserveCorporateZatcaVat, boundaryContext });
  if (state.externalPort) {
    state.externalPort.assertZatcaVatEgressPolicy({ preserveCorporateZatcaVat, boundaryContext });
  }
  scrubAirlockEnvironment(state.env);
  const stripped = stripCallerCredentialsDeep(payload);

  if (callOpts?.schema) registerInboundPii(stripped, state.vault, callOpts.schema, tenantId);
  const projected = projectOutboundForRecipient(
    stripped,
    state.vault,
    'ai',
    callOpts?.schema,
    tenantId,
  );

  const categoriesDetected = new Set<string>();
  const walkCtx: WalkScrubContext = {
    vault: state.vault,
    sessionPinId: state.sessionPinId,
    externalPort: state.externalPort,
    stackingMode: state.stackingMode,
    blockOnSecretSpan: state.blockOnSecretSpan,
    extraSecrets: state.extraSecrets,
    tenantId,
    includeCyberIndicators,
    scrubOpts: {
      mode,
      preserveCorporateZatcaVat,
      boundaryContext,
      tenantId,
      includeCyberIndicators,
    },
    categoriesDetected,
    visited: new WeakSet<object>(),
    blockedCount: 0,
  };
  const canonicalScrubbed = (await walkScrubPass1And2(projected, walkCtx)) as T;

  const handles = Array.from(collectPiiHandlesFromValue(canonicalScrubbed));
  state.vault.pinHandles(handles, state.sessionPinId);
  for (const h of handles) {
    const meta = state.vault.detokenizeWithCategory(h, tenantId);
    if (meta?.category) categoriesDetected.add(meta.category);
  }

  const wireValue = state.aliasTable.toWireValue(canonicalScrubbed);
  const wireAliases = handles.map((h) => state.aliasTable.toWireHandle(h));
  const telemetry: StackedScrubTelemetry = {
    vaultMode: state.stackingMode,
    wireAliasFormat: state.wireAliasFormat,
    tokensMinted: handles.length,
    rawBlockedCount: walkCtx.blockedCount + handles.length,
    categoriesDetected: Array.from(categoriesDetected),
    placeholderIntegrity: 'verified',
    handles,
    wireAliases,
  };
  return { scrubbedPayload: wireValue, telemetry };
}

export async function wipeAirlockSessionRam(target: {
  readonly vault: PiiSessionVault;
  readonly aliasTable: SessionHandleAliasTable;
  readonly sessionPinId: string;
  readonly sessionSecret: Uint8Array;
}): Promise<SessionRamWipeReceipt> {
  await target.vault.flush();
  target.vault.unpin(target.sessionPinId);
  target.vault.clear();
  target.aliasTable.zero();
  target.sessionSecret.fill(0);
  return {
    wiped: true,
    secretAllZeroBytes: target.sessionSecret.every((b) => b === 0),
    unpinnedSessionId: target.sessionPinId,
  };
}

export function createStackedOutboundPrivacyPort(
  options?: StackedOutboundPrivacyOptions,
): StackedPrivacyHandle & { readonly aliasTable: SessionHandleAliasTable } {
  const sessionSecret = new Uint8Array(randomBytes(32));
  const vault = new PiiSessionVault({
    sessionSecret,
    maxEntries: options?.maxEntries,
    ttlMs: options?.ttlMs,
    includeCyberIndicators: options?.includeCyberIndicators,
  });
  const wireAliasFormat: WireAliasFormat = options?.wireAliasFormat ?? 'short_checksummed';
  const aliasTable = new SessionHandleAliasTable({ format: wireAliasFormat, vault });
  const sessionPinId = options?.sessionId ?? `airlock-pin-${randomUUID()}`;
  const defaultTenantId = options?.tenantId;
  const defaultIncludeCyber = options?.includeCyberIndicators ?? false;
  const defaultStackingMode = options?.stackingMode ?? 'mode1';
  const blockOnSecretSpan = options?.blockOnSecretSpan ?? false;
  const extraSecrets = options?.extraSecrets ?? [];
  let externalPort: OutboundPrivacyPort | undefined =
    options?.externalPort ??
    (options?.secondaryRedactor ? wrapSecondaryRedactorPort(options.secondaryRedactor) : undefined);
  let activePass2Depth = 0;

  const handle: StackedPrivacyHandle & { readonly aliasTable: SessionHandleAliasTable } = {
    vault,
    aliasTable,
    sessionPinId,
    wireAliasFormat,
    stackingMode: defaultStackingMode,

    getExternalPort: () => externalPort,
    setExternalPort: (port) => {
      externalPort = port;
    },

    async scrubOutboundPayload(payload, callOpts) {
      const pass2Port = activePass2Depth === 0 ? externalPort : undefined;
      activePass2Depth += 1;
      try {
        return await runStackedScrub(
          payload,
          {
            vault,
            aliasTable,
            sessionPinId,
            wireAliasFormat,
            stackingMode: defaultStackingMode,
            blockOnSecretSpan,
            extraSecrets,
            defaultTenantId,
            defaultIncludeCyber,
            defaultBoundary: options?.boundaryContext ?? 'external_egress',
            defaultPreserveZatca: options?.preserveCorporateZatcaVat ?? false,
            env: options?.env,
            externalPort: pass2Port,
          },
          callOpts,
        );
      } finally {
        activePass2Depth -= 1;
      }
    },

    async scrubOutboundText(text, callOpts) {
      const res = await this.scrubOutboundPayload(text, callOpts);
      return { scrubbedText: res.scrubbedPayload, telemetry: res.telemetry };
    },

    toWireValue: <T>(value: T) => aliasTable.toWireValue(value),
    toCanonicalValue: <T>(value: T, opts?: { readonly strict?: boolean | undefined }) =>
      aliasTable.toCanonicalValue(value, opts),

    detokenizeInboundInRam<T>(
      value: T,
      opts?: { readonly tenantId?: string | undefined; readonly strict?: boolean | undefined },
    ): T {
      const strict = opts?.strict ?? true;
      const tenantId = opts?.tenantId ?? defaultTenantId;
      const canonical = aliasTable.toCanonicalValue(value, { strict });
      return restoreTokensInRam(canonical, vault, tenantId, { strict }) as T;
    },

    projectForHuman<T>(
      value: T,
      opts?: { readonly schema?: unknown; readonly tenantId?: string | undefined },
    ): T {
      const tenantId = opts?.tenantId ?? defaultTenantId;
      const canonical = aliasTable.toCanonicalValue(value, { strict: false });
      return projectOutboundForRecipient(canonical, vault, 'human', opts?.schema, tenantId) as T;
    },

    wipeAirlockSessionRam: () =>
      wipeAirlockSessionRam({ vault, aliasTable, sessionPinId, sessionSecret }),
  };

  return handle;
}
