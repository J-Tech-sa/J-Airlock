// SPDX-License-Identifier: Apache-2.0
import { randomBytes } from 'node:crypto';
import {
  PiiSessionVault,
  scrubForLedger,
  scrubFreeTextPii,
  toAsciiDigits,
  type RecipientSurface,
} from '@j-tech-sa/taac';
import {
  detectUnmaskedPii,
  type PdplPiiCategory,
} from '@j-tech-sa/decision-taac';
import { PdplUnmaskedPiiError } from '../schema/index.js';
import { isBenignIdentifierLuhnMatch, scrubPreservingBenignIds } from './benign-id-guard.js';
import { assertZeroRawPiiInRecord } from './telemetry-sink.js';

const BANNED_PROP_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const EPOCH_MS_VALUE_RE = /^1[4-9][0-9]{11}$/;
const EPOCH_MS_KEY_PREFIX_RE =
  /(?:["']?(?:[A-Za-z0-9_]*(?:AtUnixMs|AtMs|UnixMs|TimestampMs|_at_unix_ms|_at_ms|_unix_ms|_timestamp_ms)|timestamp|ts)["']?\s*[:=]\s*)$/;
const ARABIC_INDIC_DIGIT_RE = /[\u0660-\u0669\u06F0-\u06F9]/;
const ARABIC_IBAN_RE =
  /(?<![A-Za-z0-9\u0660-\u0669\u06F0-\u06F9])(?:S[\s-]?A|س[\s-]*[اٱ])(?:[0-9A-Za-z\u0660-\u0669\u06F0-\u06F9][\s-]?){22}(?![A-Za-z0-9\u0660-\u0669\u06F0-\u06F9])/giu;

const SECRET_PATTERNS: ReadonlyArray<{ readonly category: string; readonly regex: RegExp }> = [
  { category: 'aws_access_key', regex: /(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16,}/g },
  { category: 'jwt_bearer', regex: /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}(?:\.[A-Za-z0-9_-]+)?/g },
  { category: 'private_key', regex: /-----?BEGIN [A-Z ]*PRIVATE KEY-----?/g },
  { category: 'sk_api_key', regex: /\bsk-[A-Za-z0-9_-]{16,}\b/g },
  { category: 'bearer_token', regex: /\bBearer\s+[A-Za-z0-9._-]{20,}\b/gi },
];

export interface ZeroPiiAssertOptions {
  readonly includeCorporateTin?: boolean | undefined;
  readonly knownCanaries?: readonly string[] | undefined;
}

export interface ZeroPiiPipelineOptions extends ZeroPiiAssertOptions {
  readonly vault?: PiiSessionVault | undefined;
  readonly tenantId?: string | undefined;
  readonly recipient?: RecipientSurface | undefined;
  readonly includeCyberIndicators?: boolean | undefined;
  readonly extraSecrets?: readonly string[] | undefined;
  readonly schema?: unknown;
}

export interface ZeroPiiPipeline {
  readonly vault: PiiSessionVault;
  scrubText(text: string, fieldPath?: string): string;
  scrubRecord<T>(record: T, fieldPath?: string): T;
  assertCleanText(text: string, fieldPath?: string): void;
  assertCleanRecord(record: unknown, fieldPath?: string): void;
  destroy(): void;
}

function isEpochTimestampFieldMatch(text: string, category: string, start: number, end: number): boolean {
  if (category !== 'credit_card') return false;
  const before = start > 0 ? text[start - 1] : '';
  const after = end < text.length ? text[end] : '';
  if (before === '"' || before === "'" || after === '"' || after === "'") return false;
  if (!EPOCH_MS_VALUE_RE.test(toAsciiDigits(text.slice(start, end)))) return false;
  return EPOCH_MS_KEY_PREFIX_RE.test(text.slice(Math.max(0, start - 64), start));
}

function collectCategoriesInText(
  text: string,
  includeCorporateTin: boolean,
  knownCanaries?: readonly string[],
): string[] {
  const categories = new Set<string>();
  const asciiText = toAsciiDigits(text);
  const variants = asciiText !== text ? [text, asciiText] : [text];

  for (const candidate of variants) {
    for (const m of detectUnmaskedPii(candidate, { includeCorporateTin })) {
      if (isEpochTimestampFieldMatch(candidate, m.category, m.start, m.end)) continue;
      if (isBenignIdentifierLuhnMatch(candidate, m)) continue;
      categories.add(m.category);
    }
    for (const pat of SECRET_PATTERNS) {
      const re = new RegExp(pat.regex.source, pat.regex.flags);
      if (re.test(candidate)) categories.add(pat.category);
    }
  }

  if (knownCanaries && knownCanaries.length > 0) {
    for (const rawCanary of knownCanaries) {
      if (typeof rawCanary !== 'string' || rawCanary.length < 6) continue;
      const asciiCanary = toAsciiDigits(rawCanary);
      if (text.includes(rawCanary) || asciiText.includes(rawCanary) || asciiText.includes(asciiCanary)) {
        categories.add('canary_pii_leak');
      }
    }
  }
  return [...categories].sort();
}

export function assertZeroRawPiiInText(
  text: string,
  fieldPath = 'text',
  options?: ZeroPiiAssertOptions,
): void {
  const includeCorporateTin = options?.includeCorporateTin ?? true;
  const found = collectCategoriesInText(text, includeCorporateTin, options?.knownCanaries);
  if (found.length > 0) {
    throw new PdplUnmaskedPiiError(fieldPath, found as unknown as PdplPiiCategory[]);
  }
}

function tokenizeRemainingPiiSpans(
  text: string,
  vault: PiiSessionVault,
  recipient: RecipientSurface,
  tenantId: string | undefined,
  includeCorporateTin: boolean,
): string {
  const matches = detectUnmaskedPii(text, { includeCorporateTin }).filter(
    (m) => !isEpochTimestampFieldMatch(text, m.category, m.start, m.end) && !isBenignIdentifierLuhnMatch(text, m),
  );
  if (matches.length === 0) return text;

  let out = '';
  let cursor = 0;
  for (const m of matches) {
    if (m.start < cursor) continue;
    out += text.slice(cursor, m.start);
    const rawSlice = text.slice(m.start, m.end);
    const replacement =
      recipient === 'human'
        ? vault.mask(rawSlice, m.category)
        : vault.tokenize(rawSlice, m.category, tenantId);
    out += replacement;
    cursor = m.end;
  }
  out += text.slice(cursor);
  return out;
}

function scrubSecretsStage2(text: string, extraSecrets?: readonly string[]): string {
  let current = text;
  if (extraSecrets) {
    for (const secret of extraSecrets) {
      if (secret.length >= 4 && current.includes(secret)) {
        current = current.replaceAll(secret, '[REDACTED_SECRET]');
      }
    }
  }
  for (const pat of SECRET_PATTERNS) {
    const re = new RegExp(pat.regex.source, pat.regex.flags);
    current = current.replace(re, '[REDACTED_SECRET]');
  }
  return current;
}

function isAsciiLetter(c: number): boolean {
  return (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
}

function isDomainCharOrIndic(c: number): boolean {
  return (c >= 48 && c <= 57) || c === 45 || (c >= 0x0660 && c <= 0x0669) || (c >= 0x06f0 && c <= 0x06f9);
}

function isArabicEmailLocalChar(c: number): boolean {
  return isAsciiLetter(c) || isDomainCharOrIndic(c) || c === 46 || c === 95 || c === 37 || c === 43;
}

function normalizeArabicEmails(text: string): string {
  if (!text.includes('@')) return text;
  let out = '';
  let lastCopied = 0;
  let searchFrom = 0;
  while (searchFrom < text.length) {
    const atIdx = text.indexOf('@', searchFrom);
    if (atIdx < 0) break;
    let localStart = atIdx;
    while (localStart > lastCopied && isArabicEmailLocalChar(text.charCodeAt(localStart - 1))) localStart -= 1;
    if (localStart === atIdx) { searchFrom = atIdx + 1; continue; }
    let pos = atIdx + 1;
    let labelLen = 0;
    let asciiOnlyLen = 0;
    let dotCount = 0;
    let bestEnd = -1;
    while (pos < text.length) {
      const c = text.charCodeAt(pos);
      if (c === 46) {
        if (labelLen === 0) break;
        dotCount += 1; labelLen = 0; asciiOnlyLen = 0;
      } else if (isAsciiLetter(c)) {
        labelLen += 1;
        if (asciiOnlyLen >= 0) asciiOnlyLen += 1;
        if (dotCount >= 1 && asciiOnlyLen >= 2) bestEnd = pos + 1;
      } else if (isDomainCharOrIndic(c)) {
        labelLen += 1; asciiOnlyLen = -1;
      } else {
        break;
      }
      pos += 1;
    }
    if (bestEnd > atIdx + 1) {
      const slice = text.slice(localStart, bestEnd);
      if (ARABIC_INDIC_DIGIT_RE.test(slice)) {
        out += text.slice(lastCopied, localStart) + toAsciiDigits(slice);
        lastCopied = bestEnd;
      }
      searchFrom = bestEnd;
    } else {
      searchFrom = atIdx + 1;
    }
  }
  return lastCopied === 0 ? text : out + text.slice(lastCopied);
}

function normalizeArabicPiiBeforeVault(input: string): string {
  if (!ARABIC_INDIC_DIGIT_RE.test(input) && !input.includes('س')) return input;
  let out = normalizeArabicEmails(input);
  out = out.replace(ARABIC_IBAN_RE, (m) =>
    toAsciiDigits(m)
      .replace(/^س[\s-]*[اٱ]/u, 'SA')
      .replace(/[\s-]+/g, '')
      .toUpperCase(),
  );
  return out;
}

function scrubStringThreeStages(
  text: string,
  vault: PiiSessionVault,
  recipient: RecipientSurface,
  tenantId: string | undefined,
  includeCorporateTin: boolean,
  includeCyberIndicators: boolean,
  extraSecrets: readonly string[] | undefined,
  knownCanaries: readonly string[] | undefined,
  fieldPath: string,
): string {
  const normalized = normalizeArabicPiiBeforeVault(text);
  const stage1Base = scrubPreservingBenignIds(normalized, (chunk) =>
    scrubFreeTextPii(chunk, vault, recipient, tenantId, { includeCyberIndicators }),
  );
  const stage1Complete = tokenizeRemainingPiiSpans(
    stage1Base,
    vault,
    recipient,
    tenantId,
    includeCorporateTin,
  );
  const stage2 = scrubSecretsStage2(stage1Complete, extraSecrets);
  assertZeroRawPiiInText(stage2, fieldPath, { includeCorporateTin, knownCanaries });
  return stage2;
}

function scrubNodeRecursive(
  node: unknown,
  fieldPath: string,
  ctx: {
    readonly vault: PiiSessionVault;
    readonly recipient: RecipientSurface;
    readonly tenantId: string | undefined;
    readonly includeCorporateTin: boolean;
    readonly includeCyberIndicators: boolean;
    readonly extraSecrets: readonly string[] | undefined;
    readonly knownCanaries: readonly string[] | undefined;
  },
  seen: WeakSet<object>,
): unknown {
  if (node === null || node === undefined) return node;
  if (typeof node === 'string') {
    return scrubStringThreeStages(
      node,
      ctx.vault,
      ctx.recipient,
      ctx.tenantId,
      ctx.includeCorporateTin,
      ctx.includeCyberIndicators,
      ctx.extraSecrets,
      ctx.knownCanaries,
      fieldPath,
    );
  }
  if (typeof node !== 'object') return node;
  if (seen.has(node)) return '[Circular]';
  seen.add(node);
  if (Array.isArray(node)) {
    return node.map((item, idx) => scrubNodeRecursive(item, `${fieldPath}[${idx}]`, ctx, seen));
  }
  const proto = Object.getPrototypeOf(node);
  if (proto !== Object.prototype && proto !== null) return node;
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(node)) {
    if (BANNED_PROP_KEYS.has(k)) continue;
    out[k] = scrubNodeRecursive(v, `${fieldPath}.${k}`, ctx, seen);
  }
  return out;
}

export function createZeroPiiPipeline(options?: ZeroPiiPipelineOptions): ZeroPiiPipeline {
  const ownsVault = options?.vault === undefined;
  const sessionSecret = ownsVault ? new Uint8Array(randomBytes(32)) : undefined;
  const vault = options?.vault ?? new PiiSessionVault({ sessionSecret });
  const tenantId = options?.tenantId;
  const recipient: RecipientSurface = options?.recipient ?? 'ai';
  const includeCorporateTin = options?.includeCorporateTin ?? true;
  const includeCyberIndicators = options?.includeCyberIndicators ?? false;
  const extraSecrets = options?.extraSecrets;
  const knownCanaries = options?.knownCanaries;
  const schema = options?.schema;

  return {
    vault,
    scrubText(text: string, fieldPath = 'text'): string {
      return scrubStringThreeStages(
        text,
        vault,
        recipient,
        tenantId,
        includeCorporateTin,
        includeCyberIndicators,
        extraSecrets,
        knownCanaries,
        fieldPath,
      );
    },
    scrubRecord<T>(record: T, fieldPath = 'record'): T {
      const ledgerBase = scrubForLedger(record, vault, schema, tenantId);
      const scrubbed = scrubNodeRecursive(
        ledgerBase,
        fieldPath,
        {
          vault,
          recipient,
          tenantId,
          includeCorporateTin,
          includeCyberIndicators,
          extraSecrets,
          knownCanaries,
        },
        new WeakSet<object>(),
      ) as T;
      assertZeroRawPiiInRecord(scrubbed, { includeCorporateTin, knownCanaries }, fieldPath);
      return scrubbed;
    },
    assertCleanText(text: string, fieldPath = 'text'): void {
      assertZeroRawPiiInText(text, fieldPath, { includeCorporateTin, knownCanaries });
    },
    assertCleanRecord(record: unknown, fieldPath = 'record'): void {
      assertZeroRawPiiInRecord(record, { includeCorporateTin, knownCanaries }, fieldPath);
    },
    destroy(): void {
      if (ownsVault) {
        vault.clear();
        sessionSecret?.fill(0);
      }
    },
  };
}

export function scrubTextWithZeroPiiPipeline(
  text: string,
  options?: ZeroPiiPipelineOptions & { readonly fieldPath?: string | undefined },
): string {
  const pipeline = createZeroPiiPipeline(options);
  try {
    return pipeline.scrubText(text, options?.fieldPath ?? 'text');
  } finally {
    pipeline.destroy();
  }
}

export function scrubRecordWithZeroPiiPipeline<T>(
  record: T,
  options?: ZeroPiiPipelineOptions & { readonly fieldPath?: string | undefined },
): T {
  const pipeline = createZeroPiiPipeline(options);
  try {
    return pipeline.scrubRecord(record, options?.fieldPath ?? 'record');
  } finally {
    pipeline.destroy();
  }
}
