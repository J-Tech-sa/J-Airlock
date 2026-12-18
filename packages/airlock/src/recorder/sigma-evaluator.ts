// SPDX-License-Identifier: Apache-2.0
import { createHash } from 'node:crypto';
import { canonicalizeJson } from '@j-tech-sa/taac';
import {
  SqliteSigmaEngine,
  compileSigmaRule,
  type BatchEvalResult,
  type CompiledSigmaRule,
  type OcsfEventRecord,
  type RuleEvalResult,
  type SigmaSchemaProfile,
  type SigmaSchemaRegistry,
  type SqliteSigmaEngineOptions,
} from '@j-tech-sa/sigma';
import {
  AIRLOCK_ERROR_CODES,
  AirlockError,
  createOcsfAgentSchemaRegistry,
  type AirlockSigmaRuleEntry,
  type AirlockTelemetryEventInput,
} from '../schema/index.js';
import { ALL_AIRLOCK_SIGMA_RULES } from './jflight-ocsf-schema.js';
import {
  InMemoryAirlockTelemetrySink,
  assertZeroRawPiiInRecord,
  type AirlockTelemetryListFilter,
  type AirlockTelemetrySink,
  type EmittedAirlockTelemetryEvent,
} from './telemetry-sink.js';

function compareAscii(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

export function computeCanonicalMatchesSha256(
  matchesByRuleId: Readonly<Record<string, readonly string[]>>,
): string {
  const sortedMap: Record<string, readonly string[]> = {};
  const ruleIds = Object.keys(matchesByRuleId).sort(compareAscii);
  for (const ruleId of ruleIds) {
    const uids = matchesByRuleId[ruleId] ?? [];
    sortedMap[ruleId] = [...uids].sort(compareAscii);
  }
  const canonical = canonicalizeJson(sortedMap);
  return createHash('sha256').update(canonical, 'utf8').digest('hex');
}

export interface AirlockSigmaEvaluatorOptions {
  readonly allowInMemory?: boolean | undefined;
  readonly dbPath?: string | undefined;
  readonly tableName?: string | undefined;
  readonly rules?: readonly AirlockSigmaRuleEntry[] | undefined;
  readonly maxEvents?: number | undefined;
}

export interface LoadRawOcsfEventsOptions {
  readonly skipSecretPatterns?: boolean | undefined;
}

export interface AirlockBatchEvalResult extends BatchEvalResult {
  readonly matchesByRuleName: Readonly<Record<string, readonly string[]>>;
  readonly matchedRuleNames: readonly string[];
  readonly totalMatches: number;
  readonly resultSha256: string;
}

function compileAirlockSqliteRules(
  rules: readonly AirlockSigmaRuleEntry[],
  schemaRegistry: SigmaSchemaRegistry,
  tableName: string | undefined,
): {
  readonly compiledRules: readonly CompiledSigmaRule[];
  readonly ruleNames: readonly string[];
  readonly compiledByName: ReadonlyMap<string, CompiledSigmaRule>;
  readonly ruleIdToName: ReadonlyMap<string, string>;
} {
  const compiledRules: CompiledSigmaRule[] = [];
  const ruleNames: string[] = [];
  const compiledByName = new Map<string, CompiledSigmaRule>();
  const ruleIdToName = new Map<string, string>();

  for (let i = 0; i < rules.length; i += 1) {
    const entry = rules[i];
    if (!entry) continue;
    const compiled = compileSigmaRule(entry.yaml, {
      dialect: 'sqlite',
      strictRegexCompatibility: true,
      schemaRegistry,
      ...(tableName !== undefined ? { tableName } : {}),
    });
    const warningCount = compiled.regexCompatibilityWarnings?.length ?? 0;
    if (!compiled.valid || warningCount > 0) {
      const reasons = [
        ...compiled.errors,
        ...(compiled.regexCompatibilityWarnings ?? []).map((w) => `${w.kind}: ${w.detail}`),
      ];
      throw new AirlockError(
        AIRLOCK_ERROR_CODES.EXTERNAL_RUNTIME_FAILED,
        `Failed to compile Sigma rule "${entry.name}" (#${i}): ${reasons.join('; ')}`,
        {
          status: 500,
          details: {
            ruleName: entry.name,
            ruleId: entry.id,
            errors: compiled.errors,
            warningCount,
            wanEgressBytes: 0,
          },
        },
      );
    }
    compiledRules.push(compiled);
    ruleNames.push(entry.name);
    compiledByName.set(entry.name, compiled);
    ruleIdToName.set(compiled.ruleId, entry.name);
  }

  return {
    compiledRules: Object.freeze(compiledRules),
    ruleNames: Object.freeze(ruleNames),
    compiledByName,
    ruleIdToName,
  };
}

export class AirlockSigmaEvaluator implements AirlockTelemetrySink {
  private readonly memorySink: InMemoryAirlockTelemetrySink;
  private readonly schemaRegistry: SigmaSchemaRegistry;
  private readonly engineOptions: SqliteSigmaEngineOptions;
  private readonly isPersistentDb: boolean;
  private readonly compiledRules: readonly CompiledSigmaRule[];
  private readonly ruleNames: readonly string[];
  private readonly compiledByName: ReadonlyMap<string, CompiledSigmaRule>;
  private readonly ruleIdToName: ReadonlyMap<string, string>;
  private engine: SqliteSigmaEngine;
  private closed = false;

  constructor(options?: AirlockSigmaEvaluatorOptions) {
    this.isPersistentDb = options?.dbPath !== undefined;
    this.memorySink = new InMemoryAirlockTelemetrySink(
      options?.maxEvents !== undefined ? { maxEvents: options.maxEvents } : undefined,
    );
    this.schemaRegistry = createOcsfAgentSchemaRegistry();
    this.engineOptions = {
      allowInMemory: options?.allowInMemory ?? (options?.dbPath === undefined),
      ...(options?.dbPath !== undefined ? { dbPath: options.dbPath } : {}),
      ...(options?.tableName !== undefined ? { tableName: options.tableName } : {}),
      schemaRegistry: this.schemaRegistry,
    };
    this.engine = new SqliteSigmaEngine(this.engineOptions);

    try {
      const compiledSet = compileAirlockSqliteRules(
        options?.rules ?? ALL_AIRLOCK_SIGMA_RULES,
        this.schemaRegistry,
        options?.tableName,
      );
      this.compiledRules = compiledSet.compiledRules;
      this.ruleNames = compiledSet.ruleNames;
      this.compiledByName = compiledSet.compiledByName;
      this.ruleIdToName = compiledSet.ruleIdToName;
    } catch (err) {
      try {
        this.engine.close();
      } catch {
        // Preserve original compilation failure
      }
      this.memorySink.close();
      this.closed = true;
      throw err;
    }
  }

  private assertOpen(): void {
    if (this.closed) {
      throw new AirlockError(
        AIRLOCK_ERROR_CODES.EXTERNAL_RUNTIME_FAILED,
        'Cannot invoke closed AirlockSigmaEvaluator',
        { status: 500, details: { wanEgressBytes: 0 } },
      );
    }
  }

  emit(input: AirlockTelemetryEventInput): EmittedAirlockTelemetryEvent {
    this.assertOpen();
    const emitted = this.memorySink.emit(input);
    this.engine.loadEvents([emitted.event]);
    return emitted;
  }

  loadRawOcsfEvents(events: readonly OcsfEventRecord[], options?: LoadRawOcsfEventsOptions): number {
    this.assertOpen();
    const piiOptions = {
      includeCorporateTin: true,
      ...(options?.skipSecretPatterns !== undefined ? { skipSecretPatterns: options.skipSecretPatterns } : {}),
    };
    for (const ev of events) {
      assertZeroRawPiiInRecord(ev, piiOptions);
    }
    return this.engine.loadEvents(events);
  }

  evaluateAll(): AirlockBatchEvalResult {
    this.assertOpen();
    const batch = this.engine.evaluateBatch([...this.compiledRules]);
    const matchesByRuleName: Record<string, readonly string[]> = {};
    const matchedRuleNames: string[] = [];
    let totalMatches = 0;

    for (const [ruleId, ruleName] of this.ruleIdToName.entries()) {
      const uids = [...(batch.matchesByRuleId[ruleId] ?? [])].sort(compareAscii);
      matchesByRuleName[ruleName] = uids;
      if (uids.length > 0) {
        matchedRuleNames.push(ruleName);
      }
    }
    for (const uids of Object.values(batch.matchesByRuleId)) {
      totalMatches += uids.length;
    }
    matchedRuleNames.sort(compareAscii);

    return {
      ...batch,
      matchesByRuleName: Object.freeze(matchesByRuleName),
      matchedRuleNames: Object.freeze(matchedRuleNames),
      totalMatches,
      resultSha256: computeCanonicalMatchesSha256(batch.matchesByRuleId),
    };
  }

  evaluateRuleByName(ruleName: string): RuleEvalResult {
    this.assertOpen();
    const compiled = this.compiledByName.get(ruleName);
    if (!compiled) {
      throw new AirlockError(
        AIRLOCK_ERROR_CODES.EXTERNAL_RUNTIME_FAILED,
        `Unknown Sigma rule "${ruleName}"`,
        { status: 404, details: { ruleName, wanEgressBytes: 0 } },
      );
    }
    return this.engine.evaluateRule(compiled);
  }

  listEvents(filter?: AirlockTelemetryListFilter): readonly EmittedAirlockTelemetryEvent[] {
    return this.memorySink.listEvents(filter);
  }

  countEvents(filter?: AirlockTelemetryListFilter): number {
    return this.memorySink.countEvents(filter);
  }

  countEngineEvents(): number {
    this.assertOpen();
    return this.engine.countEvents();
  }

  getRuleNames(): readonly string[] {
    return this.ruleNames;
  }

  getSchemaProfile(): SigmaSchemaProfile {
    return this.engine.getSchemaProfile();
  }

  clear(): void {
    this.assertOpen();
    if (this.isPersistentDb) {
      throw new AirlockError(
        AIRLOCK_ERROR_CODES.FORBIDDEN,
        'Cannot clear a persistent dbPath-backed AirlockSigmaEvaluator',
        { status: 400, details: { wanEgressBytes: 0 } },
      );
    }
    this.memorySink.clear();
    this.engine.close();
    this.engine = new SqliteSigmaEngine(this.engineOptions);
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.memorySink.close();
    this.engine.close();
  }
}

export function createSqliteAirlockTelemetrySink(options?: AirlockSigmaEvaluatorOptions): AirlockSigmaEvaluator {
  return new AirlockSigmaEvaluator(options);
}
