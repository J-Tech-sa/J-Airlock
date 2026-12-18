// SPDX-License-Identifier: Apache-2.0
import {
  createRegistry,
  createRuntime,
  defineTool,
  estimateTokenCount,
  toCompactCatalog,
  toFilteredCompactCatalog,
  toZoneBHydrationSchema,
  z,
  type FilteredCatalogResult,
  type DryRunReceipt,
  type GoldenTest,
  type LlamaServerToolSchema,
  type PiiSessionVault,
  type Role,
  type Runtime,
  type ToolContext,
  type ToolDefinition,
  type ToolPolicy,
  type ToolRegistry,
  type UndoLedger,
} from '@j-tech-sa/taac';
import {
  defineHttpProxyTool,
  parseOpenApiToToolDrafts,
  type OpenApiToolDraft,
  type ParseOpenApiOptions,
  type RestProxyPort,
} from '@j-tech-sa/taac-http';
import type { AirlockProfileId } from '../schema/index.js';
import type { AirlockTelemetrySink } from '../recorder/index.js';
import {
  DEFAULT_MAX_OPENAPI_SPEC_BYTES,
  loadOpenApiDocument,
  type LoadOpenApiOptions,
  type OpenApiDocument,
} from './loader.js';
import {
  buildDraftFieldShape,
  createDraftBootGoldenTests,
  type WrappedPiiFieldRef,
} from './schema-builder.js';

export const DEFAULT_OPENAPI_MAX_DEPTH = 32;
export const DEFAULT_OPENAPI_MAX_EXPANDED_NODES = 4_096;

export interface OpenApiToolHandlerOverride {
  readonly undo?: ((undoPayload: unknown, ctx: ToolContext<any>) => Promise<unknown>) | undefined;
  readonly buildUndoPayload?: ((input: unknown, responseData: unknown, ctx: ToolContext<any>) => unknown) | undefined;
  readonly dryRun?: ((input: unknown, ctx: ToolContext<any>) => Promise<DryRunReceipt>) | undefined;
  readonly requireDryRunBeforeExecute?: boolean | undefined;
  readonly policy?: Partial<ToolPolicy> | undefined;
  readonly summaryAr?: string | undefined;
  readonly irreversibleReason?: string | undefined;
  readonly goldenTests?: GoldenTest<any, any, any>[] | undefined;
}

export interface WrapOpenApiMetrics {
  readonly rawOpenApiTokens: number;
  readonly compactCatalogTokens: number;
  readonly filteredCatalogTokens: number;
  readonly tokenReductionPct: number;
  readonly filteredTokenReductionPct: number;
  readonly toolCount: number;
  readonly piiFieldCount: number;
  readonly readOnlyCount: number;
  readonly reversibleCount: number;
  readonly irreversibleCount: number;
  readonly needsUndoCount: number;
}

export interface WrapOpenApiOptions extends ParseOpenApiOptions, LoadOpenApiOptions {
  readonly defaultBaseUrl?: string | undefined;
  readonly restProxy?: RestProxyPort | undefined;
  readonly piiVault?: PiiSessionVault | undefined;
  readonly undoLedger?: UndoLedger | undefined;
  readonly systemSecret?: string | Uint8Array | undefined;
  readonly handlers?: Readonly<Record<string, OpenApiToolHandlerOverride>> | undefined;
  readonly undoHandlers?: Readonly<Record<string, (undoPayload: unknown, ctx: ToolContext<any>) => Promise<unknown>>> | undefined;
  readonly irreversibleReasons?: Readonly<Record<string, string>> | undefined;
  readonly filterQuery?: string | undefined;
  readonly filterMaxTokens?: number | undefined;
  readonly filterTopK?: number | undefined;
  readonly callerRole?: Role | undefined;
  readonly telemetrySink?: AirlockTelemetrySink | undefined;
  readonly sessionId?: string | undefined;
  readonly tenantId?: string | undefined;
  readonly airlockProfile?: AirlockProfileId | undefined;
}

export interface WrapOpenApiResult {
  readonly document: OpenApiDocument;
  readonly drafts: readonly OpenApiToolDraft[];
  readonly tools: readonly ToolDefinition[];
  readonly registry: ToolRegistry<any>;
  readonly runtime: Runtime<any>;
  readonly compactCatalog: string;
  readonly filteredCatalog: FilteredCatalogResult;
  readonly piiFields: readonly WrappedPiiFieldRef[];
  readonly metrics: WrapOpenApiMetrics;
  hydrateToolSchema(toolId: string): LlamaServerToolSchema;
}

function buildSingleWrappedTool(
  draft: OpenApiToolDraft,
  options: WrapOpenApiOptions,
  piiCollector: WrappedPiiFieldRef[],
): { readonly tool: ToolDefinition; readonly reversibilityClass: 'readonly' | 'reversible' | 'irreversible' | 'needs_undo_handler' } {
  const inputFields = [...draft.pathParams, ...draft.queryParams, ...draft.bodyFields];
  const inputSchema = z.object(buildDraftFieldShape(inputFields, draft.toolId, 'input', piiCollector));
  const outputSchema =
    draft.outputFields.length > 0
      ? z.object(buildDraftFieldShape(draft.outputFields, draft.toolId, 'output', piiCollector))
      : z.unknown();

  const override = options.handlers?.[draft.toolId];
  const undo = override?.undo ?? options.undoHandlers?.[draft.toolId];
  const hasRealUndo = typeof undo === 'function';
  const explicitIrrev =
    override?.irreversibleReason ??
    override?.policy?.irreversibleReason ??
    options.irreversibleReasons?.[draft.toolId];
  const irrevReason = hasRealUndo ? undefined : (explicitIrrev?.trim() || draft.irreversibleReason);

  const reversibilityClass: 'readonly' | 'reversible' | 'irreversible' | 'needs_undo_handler' = !draft.mutates
    ? 'readonly'
    : hasRealUndo
      ? 'reversible'
      : irrevReason
        ? 'irreversible'
        : 'needs_undo_handler';

  const {
    reversibility: _ignoredPolicyRev,
    scaffolded: _ignoredPolicyScaffolded,
    irreversibleReason: _ignoredPolicyIrrev,
    ...overridePolicyRest
  } = override?.policy ?? {};
  const mergedPolicy: Partial<ToolPolicy> & { minRole: Role } = {
    ...overridePolicyRest,
    minRole: override?.policy?.minRole ?? draft.minRole,
    plane: override?.policy?.plane ?? draft.plane,
    ...(override?.requireDryRunBeforeExecute !== undefined
      ? { requireDryRunBeforeExecute: override.requireDryRunBeforeExecute }
      : {}),
  };

  const baseUrl = draft.baseUrl ?? options.baseUrl ?? options.defaultBaseUrl ?? 'http://127.0.0.1';
  const tool = defineHttpProxyTool({
    id: draft.toolId,
    summary: draft.summary,
    ...(override?.summaryAr !== undefined ? { summaryAr: override.summaryAr } : {}),
    ...(draft.tags ? { tags: draft.tags } : {}),
    method: draft.method,
    baseUrl,
    path: draft.path,
    mutates: draft.mutates,
    policy: mergedPolicy,
    ...(draft.mutates && reversibilityClass === 'reversible' ? { reversibility: 'reversible' as const, scaffolded: false } : {}),
    ...(draft.mutates && reversibilityClass === 'irreversible' ? { reversibility: 'irreversible' as const, irreversibleReason: irrevReason, scaffolded: false } : {}),
    ...(draft.mutates && reversibilityClass === 'needs_undo_handler' ? { reversibility: 'needs_undo_handler' as const, scaffolded: true } : {}),
    input: inputSchema,
    output: outputSchema,
    ...(draft.outputDescriptor ? { outputDescriptor: draft.outputDescriptor } : {}),
    ...(draft.pathParams.length > 0 ? { pathParamKeys: draft.pathParams.map((f) => f.name) } : {}),
    ...(draft.queryParams.length > 0 ? { queryParamKeys: draft.queryParams.map((f) => f.name) } : {}),
    ...(options.restProxy ? { restProxy: options.restProxy } : {}),
    ...(options.piiVault ? { piiVault: options.piiVault } : {}),
    ...(override?.dryRun ? { dryRun: override.dryRun } : {}),
    ...(hasRealUndo ? { undo } : {}),
    ...(override?.buildUndoPayload ? { buildUndoPayload: override.buildUndoPayload } : {}),
    goldenTests: createDraftBootGoldenTests(draft, baseUrl, override?.goldenTests),
  });

  return { tool, reversibilityClass };
}

function buildParseOptions(options: WrapOpenApiOptions): ParseOpenApiOptions {
  return {
    maxSpecBytes: options.maxSpecBytes ?? DEFAULT_MAX_OPENAPI_SPEC_BYTES,
    maxDepth: options.maxDepth ?? DEFAULT_OPENAPI_MAX_DEPTH,
    maxExpandedNodes: options.maxExpandedNodes ?? DEFAULT_OPENAPI_MAX_EXPANDED_NODES,
    trustVendorExtensions: options.trustVendorExtensions ?? false,
    ...(options.namespace !== undefined ? { namespace: options.namespace } : {}),
    ...(options.baseUrl !== undefined ? { baseUrl: options.baseUrl } : {}),
    ...(options.includeMethods !== undefined ? { includeMethods: options.includeMethods } : {}),
    ...(options.allowedServerHosts !== undefined ? { allowedServerHosts: options.allowedServerHosts } : {}),
  };
}

export async function wrapOpenApiToAirlockTools(
  specOrInput: string | Uint8Array | Record<string, unknown>,
  options: WrapOpenApiOptions = {},
): Promise<WrapOpenApiResult> {
  const maxSpecBytes = options.maxSpecBytes ?? DEFAULT_MAX_OPENAPI_SPEC_BYTES;
  const document = loadOpenApiDocument(specOrInput, {
    maxSpecBytes,
    ...(options.protoKeyPolicy !== undefined ? { protoKeyPolicy: options.protoKeyPolicy } : {}),
    ...(options.maxYamlAliases !== undefined ? { maxYamlAliases: options.maxYamlAliases } : {}),
  });

  const rawJsonText =
    typeof specOrInput === 'string' && specOrInput.trimStart().startsWith('{')
      ? specOrInput
      : JSON.stringify(document);
  const rawOpenApiTokens = estimateTokenCount(rawJsonText);

  const drafts = parseOpenApiToToolDrafts(document, buildParseOptions(options));
  const piiFields: WrappedPiiFieldRef[] = [];
  const tools: ToolDefinition[] = [];
  let readOnlyCount = 0;
  let reversibleCount = 0;
  let irreversibleCount = 0;
  let needsUndoCount = 0;

  for (const draft of drafts) {
    const wrapped = buildSingleWrappedTool(draft, options, piiFields);
    tools.push(wrapped.tool);
    if (wrapped.reversibilityClass === 'readonly') readOnlyCount += 1;
    else if (wrapped.reversibilityClass === 'reversible') reversibleCount += 1;
    else if (wrapped.reversibilityClass === 'irreversible') irreversibleCount += 1;
    else needsUndoCount += 1;
  }

  const registry = await createRegistry({ tools });
  const runtime = createRuntime({
    registry,
    ...(options.undoLedger !== undefined ? { undoLedger: options.undoLedger } : {}),
    ...(options.piiVault !== undefined ? { piiVault: options.piiVault } : {}),
    ...(options.systemSecret !== undefined ? { systemSecret: options.systemSecret } : {}),
    ...(options.restProxy !== undefined ? { ports: { restProxy: options.restProxy } } : {}),
  });

  const compactCatalog = toCompactCatalog(tools);
  const compactCatalogTokens = estimateTokenCount(compactCatalog);
  const filteredCatalog = toFilteredCompactCatalog(tools, options.filterQuery ?? '', {
    ...(options.filterMaxTokens !== undefined ? { maxTokens: options.filterMaxTokens } : {}),
    ...(options.filterTopK !== undefined ? { topK: options.filterTopK } : {}),
    ...(options.callerRole !== undefined ? { callerRole: options.callerRole } : {}),
  });
  const filteredCatalogTokens = filteredCatalog.totalTokens;
  const pct = (saved: number, total: number): number => (total > 0 ? Number(((saved / total) * 100).toFixed(2)) : 0);

  const metrics: WrapOpenApiMetrics = {
    rawOpenApiTokens,
    compactCatalogTokens,
    filteredCatalogTokens,
    tokenReductionPct: pct(rawOpenApiTokens - compactCatalogTokens, rawOpenApiTokens),
    filteredTokenReductionPct: pct(rawOpenApiTokens - filteredCatalogTokens, rawOpenApiTokens),
    toolCount: tools.length,
    piiFieldCount: piiFields.length,
    readOnlyCount,
    reversibleCount,
    irreversibleCount,
    needsUndoCount,
  };

  if (options.telemetrySink) {
    options.telemetrySink.emit({
      sessionId: options.sessionId ?? 'openapi-wrap-session',
      ...(options.tenantId !== undefined ? { tenantId: options.tenantId } : {}),
      actorRole: options.callerRole ?? 'team',
      airlockDoor: 'door2_openapi',
      ...(options.airlockProfile !== undefined ? { airlockProfile: options.airlockProfile } : {}),
      toolId: 'airlock.openapi.wrap',
      action: 'wrap_openapi',
      status: 'success',
      severityId: 1,
      piiTokensMinted: piiFields.length,
      wanEgressBytes: 0,
      unmapped: {
        airlock_tier: 'tier_b_openapi',
        tool_reversibility: needsUndoCount > 0 ? 'needs_undo_handler' : 'reversible',
      },
    });
  }

  return {
    document,
    drafts,
    tools,
    registry,
    runtime,
    compactCatalog,
    filteredCatalog,
    piiFields,
    metrics,
    hydrateToolSchema(toolId: string): LlamaServerToolSchema {
      const target = registry.getTool(toolId);
      if (!target) throw new Error(`Wrapped OpenAPI tool '${toolId}' not found`);
      return toZoneBHydrationSchema(target);
    },
  };
}

export function createWrapOpenApiTool(defaults: WrapOpenApiOptions = {}) {
  return defineTool({
    id: 'airlock.openapi.wrap',
    version: '1.0.0',
    summary: 'Wrap OpenAPI into tools',
    mutates: false,
    policy: { minRole: 'team', plane: 'plane-2' },
    input: z.object({
      spec: z.union([z.string(), z.record(z.string(), z.unknown())]),
      namespace: z.string().optional(),
      baseUrl: z.string().optional(),
      trustVendorExtensions: z.boolean().optional(),
      filterQuery: z.string().optional(),
    }),
    output: z.object({
      toolIds: z.array(z.string()),
      compactCatalog: z.string(),
      metrics: z.object({
        rawOpenApiTokens: z.number(),
        compactCatalogTokens: z.number(),
        filteredCatalogTokens: z.number(),
        tokenReductionPct: z.number(),
        filteredTokenReductionPct: z.number(),
        toolCount: z.number(),
        piiFieldCount: z.number(),
        readOnlyCount: z.number(),
        reversibleCount: z.number(),
        irreversibleCount: z.number(),
        needsUndoCount: z.number(),
      }),
    }),
    async execute(input, ctx) {
      const wrapped = await wrapOpenApiToAirlockTools(input.spec, {
        ...defaults,
        ...(input.namespace !== undefined ? { namespace: input.namespace } : {}),
        ...(input.baseUrl !== undefined ? { baseUrl: input.baseUrl } : {}),
        ...(input.trustVendorExtensions !== undefined ? { trustVendorExtensions: input.trustVendorExtensions } : {}),
        ...(input.filterQuery !== undefined ? { filterQuery: input.filterQuery } : {}),
        tenantId: ctx.tenantId,
        callerRole: ctx.callerRole,
      });
      return {
        data: {
          toolIds: wrapped.tools.map((t) => t.id),
          compactCatalog: wrapped.compactCatalog,
          metrics: wrapped.metrics,
        },
      };
    },
    goldenTests: [
      {
        name: 'wrap_minimal_openapi_3_1',
        input: {
          spec: JSON.stringify({
            openapi: '3.1.0',
            info: { title: 'Sample', version: '1.0.0' },
            servers: [{ url: 'http://127.0.0.1:4010' }],
            paths: {
              '/ping': {
                get: { operationId: 'getPing', summary: 'Ping API', responses: { '200': { description: 'OK' } } },
              },
            },
          }),
        },
        expectOutput: (out) => out.metrics.toolCount === 1 && out.toolIds[0] === 'getPing',
      },
    ],
  });
}

export const wrapOpenApiTool = createWrapOpenApiTool();
