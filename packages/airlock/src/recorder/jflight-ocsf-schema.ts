// SPDX-License-Identifier: Apache-2.0
import { createHash } from 'node:crypto';
import { normalizeLogsource } from '@j-tech-sa/sigma';
import { parse as parseYaml } from 'yaml';
import {
  AIRLOCK_ERROR_CODES,
  AirlockError,
  type AirlockReversibilityReceiptInput,
  type AirlockSigmaRuleEntry,
  JFlightOcsfRecordSchema,
  OCSF_AGENT_LOGSOURCE_CATEGORIES,
  type OcsfAgentEvent,
  PdplUnmaskedPiiError,
  type JFlightOcsfRecord,
} from '../schema/index.js';
import { PACK_A_EGRESS_RULES } from './rules-pack-a.js';
import { PACK_B_MCP_RULES } from './rules-pack-b.js';
import { PACK_C_OPENAPI_BIZ_RULES } from './rules-pack-c.js';
import { PACK_D_POLICY_GATE_RULES } from './rules-pack-d.js';
import { assertZeroRawPiiInRecord } from './telemetry-sink.js';

export const ALL_AIRLOCK_SIGMA_RULES: readonly AirlockSigmaRuleEntry[] = Object.freeze([
  ...PACK_A_EGRESS_RULES,
  ...PACK_B_MCP_RULES,
  ...PACK_C_OPENAPI_BIZ_RULES,
  ...PACK_D_POLICY_GATE_RULES,
]);

export const ALL_AIRLOCK_SIGMA_RULE_YAMLS: readonly string[] = Object.freeze(
  ALL_AIRLOCK_SIGMA_RULES.map((rule) => rule.yaml),
);

const OCSF_AGENT_CATEGORY_SET = new Set<string>(OCSF_AGENT_LOGSOURCE_CATEGORIES);
const LEGACY_ALIAS_CATEGORIES = new Set<string>([
  'proxy',
  'webserver',
  'firewall',
  'logon',
  'file_access',
  'process_access',
]);

export function getAirlockSigmaRuleByName(name: string): AirlockSigmaRuleEntry | undefined {
  return ALL_AIRLOCK_SIGMA_RULES.find((rule) => rule.name === name);
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function assertNoLogsourceCategoryCollisions(
  rules: readonly AirlockSigmaRuleEntry[] = ALL_AIRLOCK_SIGMA_RULES,
): void {
  const seenIds = new Set<string>();
  const seenNames = new Set<string>();

  for (const rule of rules) {
    if (!rule.id || seenIds.has(rule.id)) {
      throw new AirlockError(
        AIRLOCK_ERROR_CODES.EXTERNAL_RUNTIME_FAILED,
        `Duplicate or empty Sigma rule id "${rule.id}"`,
        { status: 400, details: { ruleId: rule.id, ruleName: rule.name, wanEgressBytes: 0 } },
      );
    }
    if (!rule.name || seenNames.has(rule.name)) {
      throw new AirlockError(
        AIRLOCK_ERROR_CODES.EXTERNAL_RUNTIME_FAILED,
        `Duplicate or empty Sigma rule name "${rule.name}"`,
        { status: 400, details: { ruleId: rule.id, ruleName: rule.name, wanEgressBytes: 0 } },
      );
    }
    seenIds.add(rule.id);
    seenNames.add(rule.name);

    const parsed = parseYaml(rule.yaml);
    if (!isPlainRecord(parsed) || !isPlainRecord(parsed['logsource'])) {
      throw new AirlockError(
        AIRLOCK_ERROR_CODES.EXTERNAL_RUNTIME_FAILED,
        `Rule "${rule.name}" is missing a valid YAML logsource mapping`,
        { status: 400, details: { ruleName: rule.name, wanEgressBytes: 0 } },
      );
    }

    const logsource = parsed['logsource'];
    const product = typeof logsource['product'] === 'string' ? logsource['product'].trim() : '';
    const category = typeof logsource['category'] === 'string' ? logsource['category'].trim() : '';

    if (product !== 'j-airlock') {
      throw new AirlockError(
        AIRLOCK_ERROR_CODES.FORBIDDEN,
        `Rule "${rule.name}" must declare logsource.product "j-airlock" (got "${product}")`,
        { status: 403, details: { ruleName: rule.name, product, wanEgressBytes: 0 } },
      );
    }

    if (LEGACY_ALIAS_CATEGORIES.has(category) || !OCSF_AGENT_CATEGORY_SET.has(category)) {
      throw new AirlockError(
        AIRLOCK_ERROR_CODES.FORBIDDEN,
        `Rule "${rule.name}" uses disallowed or colliding logsource.category "${category}"`,
        { status: 403, details: { ruleName: rule.name, category, wanEgressBytes: 0 } },
      );
    }

    const normalized = normalizeLogsource({ product: 'j-airlock', category });
    if (normalized.category !== category || normalized.product !== 'j-airlock') {
      throw new AirlockError(
        AIRLOCK_ERROR_CODES.FORBIDDEN,
        `Rule "${rule.name}" logsource.category "${category}" collided via normalizeLogsource to "${String(normalized.category)}"`,
        {
          status: 403,
          details: { ruleName: rule.name, category, normalizedCategory: normalized.category, wanEgressBytes: 0 },
        },
      );
    }

    if (rule.category !== category) {
      throw new AirlockError(
        AIRLOCK_ERROR_CODES.EXTERNAL_RUNTIME_FAILED,
        `Rule "${rule.name}" metadata category "${rule.category}" mismatches YAML logsource.category "${category}"`,
        { status: 400, details: { ruleName: rule.name, ruleCategory: rule.category, category, wanEgressBytes: 0 } },
      );
    }
  }
}

function canonicalizeJsonValue(value: unknown): unknown {
  if (value === null || typeof value !== 'object') {
    return value === undefined ? null : value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => canonicalizeJsonValue(item));
  }
  const source = value as Record<string, unknown>;
  const sorted: Record<string, unknown> = {};
  for (const key of Object.keys(source).sort()) {
    const entry = source[key];
    if (entry !== undefined) {
      sorted[key] = canonicalizeJsonValue(entry);
    }
  }
  return sorted;
}

export type JFlightHashablePayload = Omit<
  JFlightOcsfRecord,
  'envelopeChainId' | 'envelopeSeq' | 'envelopeEntrySha256' | 'recordSha256'
>;

export function computeJFlightRecordSha256(payload: JFlightHashablePayload): string {
  const {
    envelopeChainId: _chainId,
    envelopeSeq: _seq,
    envelopeEntrySha256: _entrySha,
    recordSha256: _recordSha,
    ...hashable
  } = payload as Record<string, unknown>;
  const canonicalJson = JSON.stringify(canonicalizeJsonValue(hashable));
  return createHash('sha256').update(canonicalJson, 'utf8').digest('hex');
}

export interface BuildJFlightOcsfRecordInput {
  readonly flightRecordVersion?: 'jflight-v1' | undefined;
  readonly eventUid: string;
  readonly timestampIso?: string | undefined;
  readonly envelopeChainId: string;
  readonly envelopeSeq: number;
  readonly envelopeEntrySha256: string;
  readonly ocsfEvent: OcsfAgentEvent | Readonly<Record<string, unknown>>;
  readonly reversibilityReceipt: AirlockReversibilityReceiptInput;
  readonly privacyReceipt: JFlightOcsfRecord['privacyReceipt'];
  readonly riskGateReceipt?: JFlightOcsfRecord['riskGateReceipt'] | undefined;
  readonly ndmoGovernance?: JFlightOcsfRecord['ndmoGovernance'] | undefined;
}

export function buildJFlightOcsfRecord(input: BuildJFlightOcsfRecordInput): JFlightOcsfRecord {
  const rawEventTime = (input.ocsfEvent as Readonly<Record<string, unknown>>)['time'];
  const timestampIso =
    input.timestampIso ??
    (typeof rawEventTime === 'string' && rawEventTime.length > 0 ? rawEventTime : new Date().toISOString());

  const preliminary = JFlightOcsfRecordSchema.parse({
    flightRecordVersion: input.flightRecordVersion ?? 'jflight-v1',
    eventUid: input.eventUid,
    timestampIso,
    envelopeChainId: input.envelopeChainId,
    envelopeSeq: input.envelopeSeq,
    envelopeEntrySha256: input.envelopeEntrySha256,
    recordSha256: '0'.repeat(64),
    ocsfEvent: input.ocsfEvent as Record<string, unknown>,
    reversibilityReceipt: input.reversibilityReceipt,
    privacyReceipt: input.privacyReceipt,
    ...(input.riskGateReceipt !== undefined ? { riskGateReceipt: input.riskGateReceipt } : {}),
    ...(input.ndmoGovernance !== undefined ? { ndmoGovernance: input.ndmoGovernance } : {}),
  });

  const {
    envelopeChainId: _chainId,
    envelopeSeq: _seq,
    envelopeEntrySha256: _entrySha,
    recordSha256: _placeholderSha,
    ...hashablePayload
  } = preliminary;

  const recordSha256 = computeJFlightRecordSha256(hashablePayload);
  const record = JFlightOcsfRecordSchema.parse({
    ...preliminary,
    recordSha256,
  });

  assertZeroRawPiiInRecord(record, { includeCorporateTin: true });
  return record;
}

export type VerifyJFlightRecordBindingResult =
  | { readonly valid: true; readonly record: JFlightOcsfRecord }
  | { readonly valid: false; readonly reason: string };

export function verifyJFlightRecordBinding(record: unknown): VerifyJFlightRecordBindingResult {
  const parsedResult = JFlightOcsfRecordSchema.safeParse(record);
  if (!parsedResult.success) {
    const firstIssue = parsedResult.error.issues[0]?.message ?? 'Invalid JFlightOcsfRecord schema';
    return { valid: false, reason: firstIssue };
  }

  const parsed = parsedResult.data;
  if (
    parsed.reversibilityReceipt.tier === 'tier_a_mcp' &&
    !parsed.reversibilityReceipt.compensateRegistered &&
    parsed.reversibilityReceipt.reversible
  ) {
    return {
      valid: false,
      reason: 'Tier A opaque MCP tools without a registered compensate() hook must keep reversible: false',
    };
  }

  const {
    envelopeChainId: _chainId,
    envelopeSeq: _seq,
    envelopeEntrySha256: _entrySha,
    recordSha256: _recordSha,
    ...hashablePayload
  } = parsed;

  const expectedSha256 = computeJFlightRecordSha256(hashablePayload);
  if (parsed.recordSha256 !== expectedSha256) {
    return {
      valid: false,
      reason: 'recordSha256 mismatch: JFlightOcsfRecord payload binding tampered',
    };
  }

  try {
    assertZeroRawPiiInRecord(parsed, { includeCorporateTin: true });
  } catch (err: unknown) {
    if (err instanceof PdplUnmaskedPiiError) {
      return {
        valid: false,
        reason: `${err.code}: ${err.message}`,
      };
    }
    return {
      valid: false,
      reason: err instanceof Error ? err.message : 'ERR_PDPL_UNMASKED_PII: Unmasked PII detected',
    };
  }

  return { valid: true, record: parsed };
}
