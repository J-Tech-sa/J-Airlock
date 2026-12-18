// SPDX-License-Identifier: Apache-2.0
import {
  SqliteSigmaEngine,
  compileSigmaRule,
  type CompiledSigmaRule,
  type OcsfEventRecord,
  type SigmaSchemaRegistry,
} from '@j-tech-sa/sigma';
import type { DuckDbNodeApiModuleLike } from '@j-tech-sa/sigma/duckdb';
import {
  AIRLOCK_ERROR_CODES,
  AirlockError,
  createOcsfAgentSchemaRegistry,
  type AirlockSigmaRuleEntry,
} from '../schema/index.js';
import { ALL_AIRLOCK_SIGMA_RULES } from './jflight-ocsf-schema.js';
import { computeCanonicalMatchesSha256 } from './sigma-evaluator.js';

export interface DuckDbReplayOptions {
  readonly dbPath?: string | undefined;
  readonly tableName?: string | undefined;
  readonly memoryLimit?: string | undefined;
  readonly threads?: number | undefined;
  readonly rules?: readonly AirlockSigmaRuleEntry[] | undefined;
  readonly schemaRegistry?: SigmaSchemaRegistry | undefined;
  readonly moduleLoader?: (() => Promise<DuckDbNodeApiModuleLike>) | undefined;
}

export interface DuckDbReplayResult {
  readonly dialect: 'duckdb';
  readonly totalEvents: number;
  readonly totalRules: number;
  readonly loadElapsedMs: number;
  readonly evalElapsedMs: number;
  readonly totalElapsedMs: number;
  readonly eventsPerSec: number;
  readonly matchesByRuleId: Readonly<Record<string, readonly string[]>>;
  readonly matchesByRuleName: Readonly<Record<string, readonly string[]>>;
  readonly matchedRuleNames: readonly string[];
  readonly totalMatches: number;
  readonly resultSha256: string;
}

export interface SqliteDuckDbParityOptions {
  readonly tableName?: string | undefined;
  readonly memoryLimit?: string | undefined;
  readonly threads?: number | undefined;
  readonly rules?: readonly AirlockSigmaRuleEntry[] | undefined;
  readonly schemaRegistry?: SigmaSchemaRegistry | undefined;
  readonly moduleLoader?: (() => Promise<DuckDbNodeApiModuleLike>) | undefined;
}

export interface SqliteDuckDbParityResult {
  readonly totalEvents: number;
  readonly totalRules: number;
  readonly parity: boolean;
  readonly sqliteSha256: string;
  readonly duckdbSha256: string;
  readonly mismatchedRuleIds: readonly string[];
  readonly sqliteElapsedMs: number;
  readonly duckdbLoadElapsedMs: number;
  readonly duckdbEvalElapsedMs: number;
  readonly sqliteMatchesByRuleId: Readonly<Record<string, readonly string[]>>;
  readonly duckdbMatchesByRuleId: Readonly<Record<string, readonly string[]>>;
}

function compareAscii(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function compileRulesForDialect(
  rules: readonly AirlockSigmaRuleEntry[],
  dialect: 'sqlite' | 'duckdb',
  schemaRegistry: SigmaSchemaRegistry,
  tableName: string | undefined,
): {
  readonly compiledRules: readonly CompiledSigmaRule[];
  readonly ruleIdToName: ReadonlyMap<string, string>;
} {
  const compiledRules: CompiledSigmaRule[] = [];
  const ruleIdToName = new Map<string, string>();
  for (const entry of rules) {
    const compiled = compileSigmaRule(entry.yaml, {
      dialect,
      strictRegexCompatibility: true,
      schemaRegistry,
      ...(tableName !== undefined ? { tableName } : {}),
    });
    const warningCount = compiled.regexCompatibilityWarnings?.length ?? 0;
    if (!compiled.valid || warningCount > 0) {
      throw new AirlockError(
        AIRLOCK_ERROR_CODES.EXTERNAL_RUNTIME_FAILED,
        `Failed to compile ${dialect} Sigma rule "${entry.name}": ${compiled.errors.join('; ')}`,
        { status: 500, details: { dialect, ruleName: entry.name, warningCount, wanEgressBytes: 0 } },
      );
    }
    compiledRules.push(compiled);
    ruleIdToName.set(compiled.ruleId, entry.name);
  }
  return { compiledRules, ruleIdToName };
}

export async function runDuckDbReplay(
  events: readonly OcsfEventRecord[],
  options?: DuckDbReplayOptions,
): Promise<DuckDbReplayResult> {
  const schemaRegistry = options?.schemaRegistry ?? createOcsfAgentSchemaRegistry();
  const rules = options?.rules ?? ALL_AIRLOCK_SIGMA_RULES;
  const { compiledRules, ruleIdToName } = compileRulesForDialect(rules, 'duckdb', schemaRegistry, options?.tableName);

  const { DuckDbSigmaEngine } = await import('@j-tech-sa/sigma/duckdb');
  const engine = await DuckDbSigmaEngine.create({
    allowInMemory: options?.dbPath === undefined,
    ...(options?.dbPath !== undefined ? { dbPath: options.dbPath } : {}),
    memoryLimit: options?.memoryLimit ?? '256MB',
    ...(options?.threads !== undefined ? { threads: options.threads } : {}),
    ...(options?.tableName !== undefined ? { tableName: options.tableName } : {}),
    ...(options?.moduleLoader !== undefined ? { moduleLoader: options.moduleLoader } : {}),
    schemaRegistry,
  });

  try {
    const loadT0 = performance.now();
    await engine.loadEvents(events);
    const loadElapsedMs = Math.max(performance.now() - loadT0, 0.001);

    const evalT0 = performance.now();
    const batch = await engine.evaluateBatch([...compiledRules]);
    const evalElapsedMs = Math.max(performance.now() - evalT0, 0.001);

    const matchesByRuleName: Record<string, readonly string[]> = {};
    const matchedRuleNames: string[] = [];
    let totalMatches = 0;

    for (const [ruleId, ruleName] of ruleIdToName.entries()) {
      const uids = [...(batch.matchesByRuleId[ruleId] ?? [])].sort(compareAscii);
      matchesByRuleName[ruleName] = uids;
      if (uids.length > 0) matchedRuleNames.push(ruleName);
    }
    for (const uids of Object.values(batch.matchesByRuleId)) {
      totalMatches += uids.length;
    }
    matchedRuleNames.sort(compareAscii);

    const totalElapsedMs = loadElapsedMs + evalElapsedMs;
    return {
      dialect: 'duckdb',
      totalEvents: batch.totalEvents,
      totalRules: batch.totalRules,
      loadElapsedMs,
      evalElapsedMs,
      totalElapsedMs,
      eventsPerSec: batch.totalEvents > 0 ? batch.totalEvents / (evalElapsedMs / 1000) : 0,
      matchesByRuleId: batch.matchesByRuleId,
      matchesByRuleName: Object.freeze(matchesByRuleName),
      matchedRuleNames: Object.freeze(matchedRuleNames),
      totalMatches,
      resultSha256: computeCanonicalMatchesSha256(batch.matchesByRuleId),
    };
  } finally {
    engine.close();
  }
}

export async function verifySqliteDuckDbParity(
  events: readonly OcsfEventRecord[],
  options?: SqliteDuckDbParityOptions,
): Promise<SqliteDuckDbParityResult> {
  const schemaRegistry = options?.schemaRegistry ?? createOcsfAgentSchemaRegistry();
  const rules = options?.rules ?? ALL_AIRLOCK_SIGMA_RULES;
  const sqliteSet = compileRulesForDialect(rules, 'sqlite', schemaRegistry, options?.tableName);
  const duckdbSet = compileRulesForDialect(rules, 'duckdb', schemaRegistry, options?.tableName);

  const sqliteEngine = new SqliteSigmaEngine({
    allowInMemory: true,
    ...(options?.tableName !== undefined ? { tableName: options.tableName } : {}),
    schemaRegistry,
  });

  const { DuckDbSigmaEngine } = await import('@j-tech-sa/sigma/duckdb');
  let duckdbEngine: Awaited<ReturnType<typeof DuckDbSigmaEngine.create>> | undefined;

  try {
    duckdbEngine = await DuckDbSigmaEngine.create({
      allowInMemory: true,
      memoryLimit: options?.memoryLimit ?? '256MB',
      ...(options?.threads !== undefined ? { threads: options.threads } : {}),
      ...(options?.tableName !== undefined ? { tableName: options.tableName } : {}),
      ...(options?.moduleLoader !== undefined ? { moduleLoader: options.moduleLoader } : {}),
      schemaRegistry,
    });

    const sqT0 = performance.now();
    sqliteEngine.loadEvents(events);
    const sqliteBatch = sqliteEngine.evaluateBatch([...sqliteSet.compiledRules]);
    const sqliteElapsedMs = Math.max(performance.now() - sqT0, 0.001);

    const dkLoadT0 = performance.now();
    await duckdbEngine.loadEvents(events);
    const duckdbLoadElapsedMs = Math.max(performance.now() - dkLoadT0, 0.001);

    const dkEvalT0 = performance.now();
    const duckdbBatch = await duckdbEngine.evaluateBatch([...duckdbSet.compiledRules]);
    const duckdbEvalElapsedMs = Math.max(performance.now() - dkEvalT0, 0.001);

    const sqliteSha256 = computeCanonicalMatchesSha256(sqliteBatch.matchesByRuleId);
    const duckdbSha256 = computeCanonicalMatchesSha256(duckdbBatch.matchesByRuleId);

    const allRuleIds = new Set<string>([
      ...Object.keys(sqliteBatch.matchesByRuleId),
      ...Object.keys(duckdbBatch.matchesByRuleId),
    ]);
    const mismatchedRuleIds: string[] = [];
    for (const ruleId of [...allRuleIds].sort(compareAscii)) {
      const sqUids = [...(sqliteBatch.matchesByRuleId[ruleId] ?? [])].sort(compareAscii);
      const dkUids = [...(duckdbBatch.matchesByRuleId[ruleId] ?? [])].sort(compareAscii);
      if (sqUids.length !== dkUids.length || sqUids.some((u, i) => u !== dkUids[i])) {
        mismatchedRuleIds.push(ruleId);
      }
    }

    return {
      totalEvents: events.length,
      totalRules: rules.length,
      parity: sqliteSha256 === duckdbSha256 && mismatchedRuleIds.length === 0,
      sqliteSha256,
      duckdbSha256,
      mismatchedRuleIds: Object.freeze(mismatchedRuleIds),
      sqliteElapsedMs,
      duckdbLoadElapsedMs,
      duckdbEvalElapsedMs,
      sqliteMatchesByRuleId: sqliteBatch.matchesByRuleId,
      duckdbMatchesByRuleId: duckdbBatch.matchesByRuleId,
    };
  } finally {
    try {
      duckdbEngine?.close();
    } finally {
      sqliteEngine.close();
    }
  }
}
