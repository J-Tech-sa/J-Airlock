// SPDX-License-Identifier: Apache-2.0
import { createHash } from 'node:crypto';
import {
  canonicalizeJson,
  checkRbac,
  defineTool,
  z,
  type ToolContext,
  type ToolDefinition,
} from '@j-tech-sa/taac';
import {
  compileSigmaRule,
  type OpenSearchDslQuery,
  type RegexCompatibilityIssue,
  type SigmaSchemaRegistry,
} from '@j-tech-sa/sigma';
import {
  compileSigmaRuleWithPlugin,
  kqlDialectPlugin,
  qradarAqlDialectPlugin,
  splunkSplDialectPlugin,
  type SigmaDialectPlugin,
} from '@j-tech-sa/sigma/dialects';
import {
  AIRLOCK_ERROR_CODES,
  AirlockError,
  createOcsfAgentSchemaRegistry,
  type AirlockSigmaRuleEntry,
} from '../schema/index.js';
import { ALL_AIRLOCK_SIGMA_RULES } from './jflight-ocsf-schema.js';

z.config({ jitless: true });

export const AIRLOCK_SIEM_DIALECTS = [
  'sqlite',
  'duckdb',
  'opensearch_dsl',
  'splunk_spl',
  'sentinel_kql',
  'qradar_aql',
] as const;

export type AirlockSiemDialect = (typeof AIRLOCK_SIEM_DIALECTS)[number];

type CoreSigmaDialect = 'sqlite' | 'duckdb' | 'opensearch_dsl';
type PluginSigmaDialect = 'splunk_spl' | 'sentinel_kql' | 'qradar_aql';

const PLUGIN_BY_DIALECT: Readonly<Record<PluginSigmaDialect, SigmaDialectPlugin>> = {
  splunk_spl: splunkSplDialectPlugin,
  sentinel_kql: kqlDialectPlugin,
  qradar_aql: qradarAqlDialectPlugin,
};

export interface CompiledAirlockSiemRule {
  readonly ruleId: string;
  readonly ruleName: string;
  readonly dialect: AirlockSiemDialect;
  readonly valid: boolean;
  readonly query: string | OpenSearchDslQuery;
  readonly paramCount: number;
  readonly referencedFields: readonly string[];
  readonly ocsfClassUid: number;
  readonly errors: readonly string[];
  readonly warnings: readonly RegexCompatibilityIssue[];
  readonly sourceSha256?: string | undefined;
  readonly level?: string | undefined;
  readonly tags?: readonly string[] | undefined;
  readonly schemaProfileId?: string | undefined;
}

export interface AirlockSiemDialectSummary {
  readonly dialect: AirlockSiemDialect;
  readonly total: number;
  readonly passed: number;
  readonly failed: number;
  readonly regexWarningCount: number;
  readonly rules: readonly CompiledAirlockSiemRule[];
}

export interface ExportAirlockSigmaPackOptions {
  readonly rules?: readonly AirlockSigmaRuleEntry[] | undefined;
  readonly dialects?: readonly AirlockSiemDialect[] | undefined;
  readonly tableName?: string | undefined;
  readonly indexName?: string | undefined;
  readonly strict?: boolean | undefined;
  readonly schemaRegistry?: SigmaSchemaRegistry | undefined;
}

export interface AirlockSiemExportPack {
  readonly schemaProfileId: string;
  readonly totalRules: number;
  readonly totalCompilations: number;
  readonly passedCompilations: number;
  readonly failedCompilations: number;
  readonly regexWarningCount: number;
  readonly dialects: readonly AirlockSiemDialect[];
  readonly packSha256: string;
  readonly entries: readonly CompiledAirlockSiemRule[];
  readonly byDialect: Readonly<Record<AirlockSiemDialect, AirlockSiemDialectSummary>>;
}

function compareAscii(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function isCoreDialect(dialect: AirlockSiemDialect): dialect is CoreSigmaDialect {
  return dialect === 'sqlite' || dialect === 'duckdb' || dialect === 'opensearch_dsl';
}

function extractSigmaProvenance(compiled: {
  readonly sourceSha256?: string | undefined;
  readonly level?: string | undefined;
  readonly tags?: readonly string[] | undefined;
  readonly schemaProfileId?: string | undefined;
}) {
  const sha = typeof compiled.sourceSha256 === 'string' && /^[0-9a-f]{64}$/.test(compiled.sourceSha256) ? compiled.sourceSha256 : undefined;
  return {
    ...(sha !== undefined ? { sourceSha256: sha } : {}),
    ...(typeof compiled.level === 'string' && compiled.level.length > 0 ? { level: compiled.level } : {}),
    ...(Array.isArray(compiled.tags) ? { tags: Object.freeze([...compiled.tags]) } : {}),
    ...(typeof compiled.schemaProfileId === 'string' && compiled.schemaProfileId.length > 0 ? { schemaProfileId: compiled.schemaProfileId } : {}),
  };
}

function compileRuleForDialect(
  rule: AirlockSigmaRuleEntry,
  dialect: AirlockSiemDialect,
  schemaRegistry: SigmaSchemaRegistry,
  tableName: string | undefined,
  indexName: string | undefined,
): CompiledAirlockSiemRule {
  if (isCoreDialect(dialect)) {
    const compiled = compileSigmaRule(rule.yaml, {
      dialect,
      strictRegexCompatibility: true,
      schemaRegistry,
      ...(tableName !== undefined ? { tableName } : {}),
    });
    const warnings = compiled.regexCompatibilityWarnings ?? [];
    const query: string | OpenSearchDslQuery =
      dialect === 'opensearch_dsl'
        ? compiled.valid
          ? (compiled.compiledQueryJson ?? { match_none: {} })
          : ''
        : compiled.sql;
    return Object.freeze({
      ruleId: compiled.ruleId || rule.id,
      ruleName: rule.name,
      dialect,
      valid: compiled.valid,
      query,
      paramCount: compiled.paramCount,
      referencedFields: Object.freeze([...(compiled.referencedFields ?? compiled.referencedColumns)]),
      ocsfClassUid: compiled.ocsfClassUid,
      errors: Object.freeze([...compiled.errors]),
      warnings: Object.freeze([...warnings]),
      ...extractSigmaProvenance(compiled),
    });
  }

  const plugin = PLUGIN_BY_DIALECT[dialect];
  const compiled = compileSigmaRuleWithPlugin(rule.yaml, plugin, {
    schemaRegistry,
    ...(tableName !== undefined ? { tableName } : {}),
    ...(indexName !== undefined ? { indexName } : {}),
  });
  return Object.freeze({
    ruleId: compiled.ruleId || rule.id,
    ruleName: rule.name,
    dialect,
    valid: compiled.valid,
    query: compiled.query,
    paramCount: compiled.paramCount,
    referencedFields: Object.freeze([...compiled.referencedFields]),
    ocsfClassUid: compiled.logsource.ocsfClassUid,
    errors: Object.freeze([...compiled.errors]),
    warnings: Object.freeze([]),
    ...extractSigmaProvenance(compiled),
  });
}

function computeSiemPackSha256(
  schemaProfileId: string,
  dialects: readonly AirlockSiemDialect[],
  entries: readonly CompiledAirlockSiemRule[],
): string {
  const sortedEntries = [...entries].sort(
    (a, b) =>
      compareAscii(a.dialect, b.dialect) ||
      compareAscii(a.ruleName, b.ruleName) ||
      compareAscii(a.ruleId, b.ruleId),
  );
  const canonical = canonicalizeJson({
    schemaProfileId,
    dialects: [...dialects].sort(compareAscii),
    entries: sortedEntries,
  });
  return createHash('sha256').update(canonical, 'utf8').digest('hex');
}

export function exportAirlockSigmaPack(options?: ExportAirlockSigmaPackOptions): AirlockSiemExportPack {
  const rules = options?.rules ?? ALL_AIRLOCK_SIGMA_RULES;
  const dialects = options?.dialects ?? AIRLOCK_SIEM_DIALECTS;
  const schemaRegistry = options?.schemaRegistry ?? createOcsfAgentSchemaRegistry();
  const schemaProfileId = schemaRegistry.getProfile().id;
  const strict = options?.strict !== false;

  const entries: CompiledAirlockSiemRule[] = [];
  const buckets = new Map<AirlockSiemDialect, CompiledAirlockSiemRule[]>();
  for (const d of AIRLOCK_SIEM_DIALECTS) {
    buckets.set(d, []);
  }

  let passedCompilations = 0;
  let failedCompilations = 0;
  let regexWarningCount = 0;

  for (const dialect of dialects) {
    const bucket = buckets.get(dialect) ?? [];
    for (const rule of rules) {
      const compiled = compileRuleForDialect(
        rule,
        dialect,
        schemaRegistry,
        options?.tableName,
        options?.indexName,
      );
      entries.push(compiled);
      bucket.push(compiled);
      if (compiled.valid) passedCompilations += 1;
      else failedCompilations += 1;
      regexWarningCount += compiled.warnings.length;
    }
    buckets.set(dialect, bucket);
  }

  const byDialectRecord = {} as Record<AirlockSiemDialect, AirlockSiemDialectSummary>;
  for (const d of AIRLOCK_SIEM_DIALECTS) {
    const list = buckets.get(d) ?? [];
    let passed = 0;
    let failed = 0;
    let warnCount = 0;
    for (const item of list) {
      if (item.valid) passed += 1;
      else failed += 1;
      warnCount += item.warnings.length;
    }
    byDialectRecord[d] = Object.freeze({
      dialect: d,
      total: list.length,
      passed,
      failed,
      regexWarningCount: warnCount,
      rules: Object.freeze(list),
    });
  }

  if (strict && (failedCompilations > 0 || regexWarningCount > 0)) {
    const failedExamples = entries
      .filter((e) => !e.valid || e.warnings.length > 0)
      .slice(0, 5)
      .map((e) => `${e.dialect}:${e.ruleName} (${e.errors.join('; ')})`);
    throw new AirlockError(
      AIRLOCK_ERROR_CODES.EXTERNAL_RUNTIME_FAILED,
      `SIEM export pack failed strict validation (${failedCompilations} failed, ${regexWarningCount} regex warnings): ${failedExamples.join(' | ')}`,
      {
        status: 500,
        details: {
          failedCompilations,
          regexWarningCount,
          failedExamples,
          wanEgressBytes: 0,
        },
      },
    );
  }

  const packSha256 = computeSiemPackSha256(schemaProfileId, dialects, entries);
  return Object.freeze({
    schemaProfileId,
    totalRules: rules.length,
    totalCompilations: entries.length,
    passedCompilations,
    failedCompilations,
    regexWarningCount,
    dialects: Object.freeze([...dialects]),
    packSha256,
    entries: Object.freeze(entries),
    byDialect: Object.freeze(byDialectRecord),
  });
}

const ExportSiemPackInputSchema = z.object({
  dialects: z.array(z.enum(AIRLOCK_SIEM_DIALECTS)).min(1).optional(),
  tableName: z.string().min(1).optional(),
  indexName: z.string().min(1).optional(),
  strict: z.boolean().optional(),
});

const CompiledRuleOutputSchema = z.object({
  ruleId: z.string(),
  ruleName: z.string(),
  dialect: z.enum(AIRLOCK_SIEM_DIALECTS),
  valid: z.boolean(),
  query: z.union([z.string(), z.record(z.string(), z.unknown())]),
  paramCount: z.number().int().nonnegative(),
  referencedFields: z.array(z.string()),
  ocsfClassUid: z.number().int(),
  errors: z.array(z.string()),
  warnings: z.array(z.unknown()),
  sourceSha256: z.string().regex(/^[0-9a-f]{64}$/).optional(),
  level: z.string().optional(),
  tags: z.array(z.string()).optional(),
  schemaProfileId: z.string().optional(),
});

const ExportSiemPackOutputSchema = z.object({
  schemaProfileId: z.string(),
  totalRules: z.number().int().nonnegative(),
  totalCompilations: z.number().int().nonnegative(),
  passedCompilations: z.number().int().nonnegative(),
  failedCompilations: z.number().int().nonnegative(),
  regexWarningCount: z.number().int().nonnegative(),
  dialects: z.array(z.enum(AIRLOCK_SIEM_DIALECTS)),
  packSha256: z.string().regex(/^[0-9a-f]{64}$/),
  entries: z.array(CompiledRuleOutputSchema),
  byDialect: z.record(z.string(), z.unknown()),
});

export type ExportSiemPackToolInput = z.infer<typeof ExportSiemPackInputSchema>;
export type ExportSiemPackToolOutput = z.infer<typeof ExportSiemPackOutputSchema>;

export function createExportSiemPackTool(): ToolDefinition<
  ExportSiemPackToolInput,
  ExportSiemPackToolOutput,
  Record<string, unknown>,
  'airlock.sigma.exportSiemPack'
> {
  return defineTool({
    id: 'airlock.sigma.exportSiemPack',
    version: '1.0.0',
    summary: 'Compile and export all 28 J-Airlock ocsf-agent-v1 Sigma rules across 6 SIEM and SQL dialects',
    summaryAr: 'تصدير قواعد سيغما الثماني والعشرين لملف الوكلاء عبر ست لهجات أمنية وقواعد بيانات',
    tags: ['airlock', 'sigma', 'siem', 'export', 'ocsf-agent-v1'],
    mutates: false,
    policy: { minRole: 'auditor', plane: 'plane-2' },
    input: ExportSiemPackInputSchema,
    output: ExportSiemPackOutputSchema,
    async execute(input, ctx: ToolContext<Record<string, unknown>>) {
      checkRbac(ctx.callerRole, { mutates: false, policy: { minRole: 'auditor' } });
      const pack = exportAirlockSigmaPack({
        ...(input.dialects !== undefined ? { dialects: input.dialects } : {}),
        ...(input.tableName !== undefined ? { tableName: input.tableName } : {}),
        ...(input.indexName !== undefined ? { indexName: input.indexName } : {}),
        ...(input.strict !== undefined ? { strict: input.strict } : {}),
      });
      return {
        data: {
          ...pack,
          dialects: [...pack.dialects],
          entries: pack.entries.map(({ tags, ...e }) => ({
            ...e,
            referencedFields: [...e.referencedFields],
            errors: [...e.errors],
            warnings: [...e.warnings],
            ...(tags !== undefined ? { tags: [...tags] } : {}),
          })),
          byDialect: { ...pack.byDialect },
        },
      };
    },
    goldenTests: [
      {
        name: 'export_all_28_rules_across_6_dialects',
        input: {},
        expectOutput: (out) =>
          out.schemaProfileId === 'ocsf-agent-v1' &&
          out.totalRules === 28 &&
          out.totalCompilations === 168 &&
          out.passedCompilations === 168 &&
          out.failedCompilations === 0 &&
          out.regexWarningCount === 0,
      },
    ],
  });
}
