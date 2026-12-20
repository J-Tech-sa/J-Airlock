// SPDX-License-Identifier: Apache-2.0
import { PiiSessionVault, scrubFreeTextPii, toAsciiDigits } from '@j-tech-sa/taac';
import {
  AIRLOCK_ERROR_CODES,
  AirlockError,
  PiiHandleCorruptedError,
  type BoundaryContext,
  type OutboundPrivacyPort,
  type PiiSpanDetection,
  type PrivacyScrubMode,
} from '../schema/index.js';
import { CANONICAL_PII_REF_GLOBAL_RE } from './alias-table.js';

const ARABIC_INDIC_CHAR_RE = /[\u0660-\u0669\u06F0-\u06F9]/;
const ARABIC_IBAN_RE =
  /(?<![A-Za-z0-9\u0660-\u0669\u06F0-\u06F9])S[\s-]?A[\s-]?(?:[0-9A-Za-z\u0660-\u0669\u06F0-\u06F9][\s-]?){22}(?![A-Za-z0-9\u0660-\u0669\u06F0-\u06F9])/gi;
const ARABIC_NUM_RUN_RE =
  /(?:\+|00|٠٠)?[0-9\u0660-\u0669\u06F0-\u06F9](?:[\s-]?[0-9\u0660-\u0669\u06F0-\u06F9]){8,18}/g;

const SECRET_SPAN_CATEGORIES = new Set([
  'secret',
  'api_secret',
  'jwt_token',
  'jwt_bearer',
  'aws_access_key',
  'private_key',
  'password',
  'credential',
  'bearer_token',
]);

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
      if (ARABIC_INDIC_CHAR_RE.test(slice)) {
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

export function normalizeArabicIndicPdplRuns(text: string): string {
  if (!text || !ARABIC_INDIC_CHAR_RE.test(text)) {
    return text.replace(
      /(?<![0-9A-Za-z])3(?:[\s-]?[0-9]){13}[\s-]?3(?![0-9A-Za-z])/g,
      (m) => m.replace(/[\s-]+/g, ''),
    );
  }

  let out = normalizeArabicEmails(text);
  out = out.replace(ARABIC_IBAN_RE, (m) =>
    ARABIC_INDIC_CHAR_RE.test(m) ? toAsciiDigits(m).replace(/[\s-]+/g, '').toUpperCase() : m,
  );
  out = out.replace(ARABIC_NUM_RUN_RE, (m) => {
    if (!ARABIC_INDIC_CHAR_RE.test(m)) return m;
    const ascii = toAsciiDigits(m);
    const digitsOnly = ascii.replace(/[\s-+]+/g, '');
    if (
      (digitsOnly.length === 10 && (digitsOnly.startsWith('1') || digitsOnly.startsWith('2'))) ||
      (digitsOnly.length === 15 && digitsOnly.startsWith('3') && digitsOnly.endsWith('3'))
    ) {
      return digitsOnly;
    }
    return ascii;
  });
  return out;
}

export function extractCanonicalHandlesInOrder(text: string): string[] {
  const handles: string[] = [];
  if (!text.includes('pii_ref:')) return handles;
  const re = new RegExp(CANONICAL_PII_REF_GLOBAL_RE.source, 'g');
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    handles.push(m[0]);
  }
  return handles;
}

export function assertExactPlaceholderMultisetAndOrder(
  expected: readonly string[],
  actual: readonly string[],
  scrubbedText: string,
): void {
  if (expected.length !== actual.length) {
    throw new PiiHandleCorruptedError(
      `External scrubber altered vault placeholder count (${expected.length} -> ${actual.length})`,
      { expectedCount: expected.length, actualCount: actual.length, integrity: 'corrupted' },
    );
  }
  for (let i = 0; i < expected.length; i++) {
    if (expected[i] !== actual[i]) {
      throw new PiiHandleCorruptedError(
        `External scrubber mutated or reordered vault placeholder at index ${i}`,
        { index: i, integrity: 'corrupted' },
      );
    }
  }
  const malformedMatch = scrubbedText.match(/pii_ref:(?![a-f0-9]{16}(?![a-f0-9]))[A-Za-z0-9_-]*/);
  if (malformedMatch) {
    throw new PiiHandleCorruptedError(
      `External scrubber emitted corrupted placeholder fragment '${malformedMatch[0]}'`,
      { integrity: 'corrupted' },
    );
  }
}

export function scrubStringPass1(
  text: string,
  vault: PiiSessionVault,
  tenantId: string | undefined,
  includeCyberIndicators: boolean,
  extraSecrets: readonly string[],
): { text: string; blockedSecrets: number } {
  let current = text;
  let blockedSecrets = 0;
  for (const secret of extraSecrets) {
    if (secret.length >= 4 && current.includes(secret)) {
      current = current.replaceAll(secret, '[REDACTED_SECRET]');
      blockedSecrets += 1;
    }
  }
  let scrubbed = scrubFreeTextPii(current, vault, 'ai', tenantId, { includeCyberIndicators });
  const normalized = normalizeArabicIndicPdplRuns(scrubbed);
  if (normalized !== scrubbed) {
    scrubbed = scrubFreeTextPii(normalized, vault, 'ai', tenantId, { includeCyberIndicators });
  }
  return { text: scrubbed, blockedSecrets };
}

export function applyMode2SpansToSegment(
  segment: string,
  spans: readonly PiiSpanDetection[],
  vault: PiiSessionVault,
  tenantId: string | undefined,
  sessionPinId: string,
  categoriesDetected: Set<string>,
  blockOnSecretSpan: boolean,
): { text: string; blockedCount: number } {
  const valid = spans
    .filter(
      (s) =>
        Number.isInteger(s.start) &&
        Number.isInteger(s.end) &&
        s.start >= 0 &&
        s.end > s.start &&
        s.end <= segment.length,
    )
    .sort((a, b) => b.start - a.start || b.end - a.end);

  let out = segment;
  let lastAppliedStart = segment.length + 1;
  let blockedCount = 0;

  for (const span of valid) {
    if (span.end > lastAppliedStart) continue;
    lastAppliedStart = span.start;
    const normCat = span.category.trim().toLowerCase();
    categoriesDetected.add(span.category);

    if (SECRET_SPAN_CATEGORIES.has(normCat)) {
      blockedCount += 1;
      if (blockOnSecretSpan) {
        throw new AirlockError(
          AIRLOCK_ERROR_CODES.PDPL_UNMASKED_PII,
          `Blocked secret span of category '${span.category}' on outbound egress`,
          { status: 403, details: { category: span.category, wanEgressBytes: 0 } },
        );
      }
      out = `${out.slice(0, span.start)}[REDACTED_SECRET]${out.slice(span.end)}`;
      continue;
    }

    if (span.reversible === false) {
      blockedCount += 1;
      out = `${out.slice(0, span.start)}[REDACTED]${out.slice(span.end)}`;
      continue;
    }

    const rawText = span.originalText || segment.slice(span.start, span.end);
    const handle = vault.tokenize(rawText, span.category, tenantId);
    vault.pinHandles([handle], sessionPinId);
    out = `${out.slice(0, span.start)}${handle}${out.slice(span.end)}`;
  }

  return { text: out, blockedCount };
}

export async function applyPass2ToString(
  canonicalStr: string,
  externalPort: OutboundPrivacyPort,
  stackingMode: 'mode1' | 'mode2',
  vault: PiiSessionVault,
  tenantId: string | undefined,
  sessionPinId: string,
  scrubOptions: {
    readonly mode: PrivacyScrubMode;
    readonly preserveCorporateZatcaVat: boolean;
    readonly boundaryContext: BoundaryContext;
    readonly tenantId?: string | undefined;
    readonly includeCyberIndicators: boolean;
  },
  categoriesDetected: Set<string>,
  blockOnSecretSpan: boolean,
): Promise<{ text: string; blockedCount: number }> {
  if (stackingMode === 'mode2' && typeof externalPort.detectSpans === 'function') {
    const parts = canonicalStr.split(/(pii_ref:[a-f0-9]{16})/g);
    let rebuilt = '';
    let blockedCount = 0;
    for (let i = 0; i < parts.length; i++) {
      const part = parts[i] ?? '';
      if (!part) continue;
      if (i % 2 === 1) {
        rebuilt += part;
        continue;
      }
      const spans = externalPort.detectSpans(part, scrubOptions);
      const applied = applyMode2SpansToSegment(
        part,
        spans,
        vault,
        tenantId,
        sessionPinId,
        categoriesDetected,
        blockOnSecretSpan,
      );
      rebuilt += applied.text;
      blockedCount += applied.blockedCount;
    }
    return { text: rebuilt, blockedCount };
  }

  const beforeTokens = extractCanonicalHandlesInOrder(canonicalStr);
  const res = await externalPort.scrubForOutbound(canonicalStr, scrubOptions);
  const scrubbedText = res.scrubbedText;
  const afterTokens = extractCanonicalHandlesInOrder(scrubbedText);
  assertExactPlaceholderMultisetAndOrder(beforeTokens, afterTokens, scrubbedText);
  return { text: scrubbedText, blockedCount: res.totalRedactions };
}
