// SPDX-License-Identifier: Apache-2.0
import { toAsciiDigits } from '@j-tech-sa/taac';
import { detectUnmaskedPii, type PdplPiiCategory } from '@j-tech-sa/decision-taac';
import { isBenignIdentifierLuhnMatch, mintCleanUuid } from './benign-id-guard.js';
import {
  AIRLOCK_DOOR_TO_LOGSOURCE_CATEGORY,
  AIRLOCK_ERROR_CODES,
  type AirlockDoorKind,
  type AirlockReversibilityReceiptInput,
  type AirlockTelemetryEventInput,
  AirlockError,
  NdmoDataClassificationSchema,
  NdmoRetentionDaysSchema,
  NonTransactionalReceiptSchema,
  OCSF_AGENT_UNMAPPED_FIELDS,
  type OcsfAgentEvent,
  type OcsfAgentLogsourceCategory,
  PdplUnmaskedPiiError,
  ROLE_RANKS,
  TierAReversibilityReceiptSchema,
  TierBReversibilityReceiptSchema,
} from '../schema/index.js';

const ALLOWLISTED_UNMAPPED_KEYS = new Set<string>(OCSF_AGENT_UNMAPPED_FIELDS);
const SNAKE_CASE_KEY_RE = /^[a-z][a-z0-9_]*$/;
const BANNED_PROP_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const EPOCH_MS_VALUE_RE = /^1[4-9][0-9]{11}$/;
const EPOCH_MS_KEY_PREFIX_RE =
  /(?:["']?(?:[A-Za-z0-9_]*(?:AtUnixMs|AtMs|UnixMs|TimestampMs|_at_unix_ms|_at_ms|_unix_ms|_timestamp_ms)|timestamp|ts)["']?\s*[:=]\s*)$/;

const SECRET_LEAF_PATTERNS: ReadonlyArray<{ readonly category: string; readonly regex: RegExp }> = [
  { category: 'aws_access_key', regex: /(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16,}/ },
  { category: 'jwt_bearer', regex: /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}(?:\.[A-Za-z0-9_-]+)?/ },
  { category: 'private_key', regex: /BEGIN [A-Z ]*PRIVATE KEY/ },
  { category: 'sk_api_key', regex: /\bsk-[A-Za-z0-9_-]{16,}\b/ },
  { category: 'bearer_token', regex: /\bBearer\s+[A-Za-z0-9._-]{20,}\b/i },
];

export interface AssertZeroRawPiiOptions {
  readonly includeCorporateTin?: boolean | undefined;
  readonly skipSecretPatterns?: boolean | undefined;
  readonly knownCanaries?: readonly string[] | undefined;
}

function isEpochTimestampFieldMatch(text: string, category: string, start: number, end: number): boolean {
  if (category !== 'credit_card') return false;
  const before = start > 0 ? text[start - 1] : '';
  const after = end < text.length ? text[end] : '';
  if (before === '"' || before === "'" || after === '"' || after === "'") return false;
  if (!EPOCH_MS_VALUE_RE.test(toAsciiDigits(text.slice(start, end)))) return false;
  return EPOCH_MS_KEY_PREFIX_RE.test(text.slice(Math.max(0, start - 64), start));
}

function inspectLeafForPii(
  leaf: string,
  fieldPath: string,
  includeCorporateTin: boolean | undefined,
  skipSecretPatterns: boolean | undefined,
  knownCanaries: readonly string[] | undefined,
): void {
  const categories = new Set<string>();
  const asciiLeaf = toAsciiDigits(leaf);
  const variants = asciiLeaf !== leaf ? [leaf, asciiLeaf] : [leaf];

  for (const candidate of variants) {
    const piiMatches = detectUnmaskedPii(
      candidate,
      includeCorporateTin !== undefined ? { includeCorporateTin } : undefined,
    );
    for (const m of piiMatches) {
      if (isEpochTimestampFieldMatch(candidate, m.category, m.start, m.end)) continue;
      if (isBenignIdentifierLuhnMatch(candidate, m)) continue;
      categories.add(m.category);
    }
    if (skipSecretPatterns !== true) {
      for (const pat of SECRET_LEAF_PATTERNS) {
        if (pat.regex.test(candidate)) {
          categories.add(pat.category);
        }
      }
    }
  }
  if (knownCanaries && knownCanaries.length > 0) {
    for (const rawCanary of knownCanaries) {
      if (typeof rawCanary !== 'string' || rawCanary.length < 6) continue;
      const asciiCanary = toAsciiDigits(rawCanary);
      if (leaf.includes(rawCanary) || asciiLeaf.includes(rawCanary) || asciiLeaf.includes(asciiCanary)) {
        categories.add('canary_pii_leak');
      }
    }
  }
  if (categories.size > 0) {
    const list = [...categories].sort();
    throw new PdplUnmaskedPiiError(fieldPath, list as unknown as PdplPiiCategory[]);
  }
}

function walkRecordLeaves(
  value: unknown,
  fieldPath: string,
  includeCorporateTin: boolean | undefined,
  skipSecretPatterns: boolean | undefined,
  knownCanaries: readonly string[] | undefined,
  seen: WeakSet<object>,
): void {
  if (typeof value === 'string') {
    inspectLeafForPii(value, fieldPath, includeCorporateTin, skipSecretPatterns, knownCanaries);
    return;
  }
  if (value === null || typeof value !== 'object' || seen.has(value)) return;
  seen.add(value);

  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      walkRecordLeaves(value[i], `${fieldPath}[${i}]`, includeCorporateTin, skipSecretPatterns, knownCanaries, seen);
    }
    return;
  }
  if (value instanceof Set) {
    let idx = 0;
    for (const item of value) {
      walkRecordLeaves(item, `${fieldPath}[${idx}]`, includeCorporateTin, skipSecretPatterns, knownCanaries, seen);
      idx += 1;
    }
    return;
  }
  if (value instanceof Map) {
    for (const [k, v] of value.entries()) {
      walkRecordLeaves(k, `${fieldPath}.key`, includeCorporateTin, skipSecretPatterns, knownCanaries, seen);
      walkRecordLeaves(v, `${fieldPath}.${String(k)}`, includeCorporateTin, skipSecretPatterns, knownCanaries, seen);
    }
    return;
  }
  for (const k of Object.getOwnPropertyNames(value)) {
    if (BANNED_PROP_KEYS.has(k)) continue;
    walkRecordLeaves(
      (value as Record<string, unknown>)[k],
      `${fieldPath}.${k}`,
      includeCorporateTin,
      skipSecretPatterns,
      knownCanaries,
      seen,
    );
  }
}

export function assertZeroRawPiiInRecord(
  record: unknown,
  options?: AssertZeroRawPiiOptions,
  fieldPath = 'record',
): void {
  walkRecordLeaves(
    record,
    fieldPath,
    options?.includeCorporateTin,
    options?.skipSecretPatterns,
    options?.knownCanaries,
    new WeakSet<object>(),
  );
}

function validateAndCopyUnmapped(
  rawUnmapped: Readonly<Record<string, string>>,
): Readonly<Record<string, string>> {
  const out: Record<string, string> = {};
  for (const key of Object.getOwnPropertyNames(rawUnmapped)) {
    if (BANNED_PROP_KEYS.has(key) || !SNAKE_CASE_KEY_RE.test(key)) {
      throw new AirlockError(
        AIRLOCK_ERROR_CODES.FORBIDDEN,
        `ERR_SIGMA_DISALLOWED_FIELD: Disallowed unmapped field key "${key}"`,
        { status: 400, details: { field: key, wanEgressBytes: 0 } },
      );
    }
    if (!ALLOWLISTED_UNMAPPED_KEYS.has(key)) {
      throw new AirlockError(
        AIRLOCK_ERROR_CODES.EXTERNAL_RUNTIME_FAILED,
        `ERR_SIGMA_UNMAPPED_FIELD: Unmapped field "${key}" is not allowlisted in ocsf-agent-v1`,
        { status: 400, details: { field: key, wanEgressBytes: 0 } },
      );
    }
    const val = rawUnmapped[key];
    if (typeof val !== 'string') {
      throw new AirlockError(
        AIRLOCK_ERROR_CODES.EXTERNAL_RUNTIME_FAILED,
        `ERR_SIGMA_DISALLOWED_FIELD: Unmapped field "${key}" must be a string`,
        { status: 400, details: { field: key, wanEgressBytes: 0 } },
      );
    }
    out[key] = val;
  }
  return Object.freeze(out);
}

function resolveCleanUnmapped(input: AirlockTelemetryEventInput): Readonly<Record<string, string>> | undefined {
  if (input.unmapped === undefined && input.ndmoClassification === undefined && input.retentionDays === undefined) {
    return undefined;
  }
  const merged: Record<string, string> =
    input.unmapped !== undefined ? { ...validateAndCopyUnmapped(input.unmapped) } : {};
  if (input.ndmoClassification !== undefined) {
    merged['ndmo_classification'] = NdmoDataClassificationSchema.parse(input.ndmoClassification);
  }
  if (input.retentionDays !== undefined) {
    merged['ndmo_retention_days'] = String(NdmoRetentionDaysSchema.parse(input.retentionDays));
  }
  return Object.freeze(merged);
}

function validateReversibilityReceipt(
  receipt: AirlockReversibilityReceiptInput,
): AirlockReversibilityReceiptInput {
  if (receipt.tier === 'tier_a_mcp') return TierAReversibilityReceiptSchema.parse(receipt);
  if (receipt.tier === 'tier_b_openapi') return TierBReversibilityReceiptSchema.parse(receipt);
  return NonTransactionalReceiptSchema.parse(receipt);
}

function getOcsfClassInfo(door: AirlockDoorKind): {
  readonly logsourceCategory: OcsfAgentLogsourceCategory;
  readonly classUid: number;
  readonly categoryUid: number;
} {
  const logsourceCategory = AIRLOCK_DOOR_TO_LOGSOURCE_CATEGORY[door];
  if (door === 'policy_gate') return { logsourceCategory, classUid: 3001, categoryUid: 3 };
  if (door === 'door1_egress') return { logsourceCategory, classUid: 4002, categoryUid: 4 };
  return { logsourceCategory, classUid: 6003, categoryUid: 6 };
}

function buildOcsfAgentEventRecord(input: AirlockTelemetryEventInput): {
  readonly eventUid: string;
  readonly logsourceCategory: OcsfAgentLogsourceCategory;
  readonly event: OcsfAgentEvent;
} {
  const eventUid = input.eventUid ?? mintCleanUuid();
  const door: AirlockDoorKind = input.airlockDoor ?? 'door1_egress';
  const classInfo = getOcsfClassInfo(door);
  const now = input.time ? new Date(input.time) : new Date();
  const riyadhHour = input.riyadhHourLocal ?? (now.getUTCHours() + 3) % 24;
  const actorRank =
    input.actorRole === 'anonymous'
      ? 0
      : input.actorRole !== undefined && Object.hasOwn(ROLE_RANKS, input.actorRole)
        ? ROLE_RANKS[input.actorRole]
        : null;
  const cleanUnmapped = resolveCleanUnmapped(input);

  const event: OcsfAgentEvent = Object.freeze({
    event_uid: eventUid,
    time: input.time ?? now.toISOString(),
    logsource_product: 'j-airlock',
    logsource_category: classInfo.logsourceCategory,
    class_uid: classInfo.classUid,
    category_uid: classInfo.categoryUid,
    severity_id: input.severityId ?? (input.errorCode ? 4 : 1),
    session_id: input.sessionId,
    tenant_id: input.tenantId ?? 'default',
    actor_role: input.actorRole ?? null,
    actor_role_rank: actorRank,
    airlock_door: door,
    airlock_profile: input.airlockProfile ?? 'saudi-sme',
    tool_id: input.toolId ?? null,
    tool_arguments_scrubbed: input.toolArgumentsScrubbed ?? null,
    external_runtime: input.externalRuntime ?? null,
    model_id: input.modelId ?? null,
    error_code: input.errorCode ?? null,
    http_method: input.httpMethod ?? null,
    http_uri: input.httpUri ?? null,
    http_status: input.httpStatus ?? null,
    http_host: input.httpHost ?? null,
    dst_ip: input.dstIp ?? null,
    process_name: input.processName ?? null,
    process_cmd_line: input.processCmdLine ?? null,
    file_path: input.filePath ?? null,
    action: input.action ?? null,
    status: input.status ?? null,
    amount_sar_halalas: input.amountSarHalalas ?? null,
    session_spend_sar_halalas: input.sessionSpendSarHalalas ?? null,
    session_tokens_total: input.sessionTokensTotal ?? null,
    pii_tokens_minted: input.piiTokensMinted ?? null,
    pii_raw_blocked_count: input.piiRawBlockedCount ?? null,
    loop_repeat_count: input.loopRepeatCount ?? null,
    riyadh_hour_local: riyadhHour,
    session_mutation_count: input.sessionMutationCount ?? null,
    wan_egress_bytes: input.wanEgressBytes ?? null,
    raw_message: input.rawMessage ?? null,
    event_data: input.eventData ?? null,
    ...(cleanUnmapped !== undefined ? { unmapped: cleanUnmapped } : {}),
  });

  return { eventUid, logsourceCategory: classInfo.logsourceCategory, event };
}

export interface EmittedAirlockTelemetryEvent {
  readonly eventUid: string;
  readonly logsourceCategory: OcsfAgentLogsourceCategory;
  readonly event: OcsfAgentEvent;
  readonly reversibilityReceipt?: AirlockReversibilityReceiptInput | undefined;
}

export interface AirlockTelemetryListFilter {
  readonly logsourceCategory?: OcsfAgentLogsourceCategory | undefined;
  readonly airlockDoor?: AirlockDoorKind | undefined;
  readonly sessionId?: string | undefined;
}

export interface AirlockTelemetrySink {
  emit(input: AirlockTelemetryEventInput): EmittedAirlockTelemetryEvent;
  listEvents(filter?: AirlockTelemetryListFilter): readonly EmittedAirlockTelemetryEvent[];
  countEvents(filter?: AirlockTelemetryListFilter): number;
  clear(): void;
  close(): void;
}

export interface InMemoryAirlockTelemetrySinkOptions {
  readonly maxEvents?: number | undefined;
}

export class InMemoryAirlockTelemetrySink implements AirlockTelemetrySink {
  private readonly records: EmittedAirlockTelemetryEvent[] = [];
  private readonly maxEvents: number;
  private closed = false;

  constructor(options?: InMemoryAirlockTelemetrySinkOptions) {
    this.maxEvents = options?.maxEvents ?? 10_000;
  }

  emit(input: AirlockTelemetryEventInput): EmittedAirlockTelemetryEvent {
    if (this.closed) {
      throw new AirlockError(
        AIRLOCK_ERROR_CODES.EXTERNAL_RUNTIME_FAILED,
        'Cannot emit telemetry to a closed AirlockTelemetrySink',
        { status: 500, details: { wanEgressBytes: 0 } },
      );
    }

    const door: AirlockDoorKind = input.airlockDoor ?? 'door1_egress';
    const includeCorporateTin = door === 'door1_egress';

    assertZeroRawPiiInRecord(input, { includeCorporateTin });
    const receipt =
      input.reversibilityReceipt !== undefined
        ? validateReversibilityReceipt(input.reversibilityReceipt)
        : undefined;
    const { eventUid, logsourceCategory, event } = buildOcsfAgentEventRecord(input);
    assertZeroRawPiiInRecord(event, { includeCorporateTin });

    const emitted: EmittedAirlockTelemetryEvent = Object.freeze({
      eventUid,
      logsourceCategory,
      event,
      ...(receipt !== undefined ? { reversibilityReceipt: receipt } : {}),
    });

    if (this.records.length >= this.maxEvents) {
      this.records.shift();
    }
    this.records.push(emitted);
    return emitted;
  }

  private matchesFilter(item: EmittedAirlockTelemetryEvent, filter?: AirlockTelemetryListFilter): boolean {
    if (!filter) return true;
    if (filter.logsourceCategory !== undefined && item.logsourceCategory !== filter.logsourceCategory) return false;
    if (filter.airlockDoor !== undefined && item.event.airlock_door !== filter.airlockDoor) return false;
    if (filter.sessionId !== undefined && item.event.session_id !== filter.sessionId) return false;
    return true;
  }

  listEvents(filter?: AirlockTelemetryListFilter): readonly EmittedAirlockTelemetryEvent[] {
    if (!filter) return [...this.records];
    return this.records.filter((item) => this.matchesFilter(item, filter));
  }

  countEvents(filter?: AirlockTelemetryListFilter): number {
    if (!filter) return this.records.length;
    let count = 0;
    for (const item of this.records) {
      if (this.matchesFilter(item, filter)) count += 1;
    }
    return count;
  }

  clear(): void {
    this.records.length = 0;
  }

  close(): void {
    this.closed = true;
  }
}
