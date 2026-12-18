// SPDX-License-Identifier: Apache-2.0
import { randomBytes, randomUUID } from 'node:crypto';
import { detectUnmaskedPii } from '@j-tech-sa/decision-taac';

export interface BenignPiiMatchLike {
  readonly category: string;
  readonly start: number;
  readonly end: number;
}

const UUID_TOKEN_RE =
  /(?<![0-9A-Za-z_-])(?:evt_)?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?![0-9A-Za-z_-])/gi;
const HANDLE_TOKEN_RE =
  /(?<![0-9A-Za-z_:-])(?:undo_[0-9a-f]{16,64}|(?:grp_undo|undo|idem_tx)_[A-Za-z0-9._-]{1,64}_[0-9a-f]{12,64}|tx_[0-9a-z]{6,16}_[0-9a-f]{16,64}|tok_[0-9a-f]{16,64}|pii_(?:ref|hash):(?:v[1-9]\d*:)?[0-9a-f]{16,64})(?![0-9A-Za-z_-])/gi;
const PRESERVED_ID_RE =
  /(?<![0-9A-Za-z_:-])(?:(?:evt_)?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|undo_[0-9a-f]{16,64}|(?:grp_undo|undo|idem_tx)_[A-Za-z0-9._-]{1,64}_[0-9a-f]{12,64}|tx_[0-9a-z]{6,16}_[0-9a-f]{16,64}|tok_[0-9a-f]{16,64})(?![0-9A-Za-z_-])/gi;
const CARD_CTX_RE =
  /(?:^|[^A-Za-z0-9])(?:credit[\s_-]*card(?:[\s_-]*(?:number|no\.?|pan))?|card[\s_-]*(?:number|no\.?|pan)|card|pan|cc)["']?\s*(?:[:=#_-]|is|هو)?\s*["']?\s*$/iu;
const CARD_CTX_DELIMITED_RE =
  /(?:^|[^A-Za-z0-9])(?:credit[\s_-]*card(?:[\s_-]*(?:number|no\.?|pan))?|card[\s_-]*(?:number|no\.?|pan)|card|pan|cc)["']?\s*(?:[:=#_-]|\s+(?:is|هو))\s*["']?\s*$/iu;
const PHONE_CTX_RE =
  /(?:^|[^\p{L}0-9])(?:phone(?:[\s_-]*(?:number|no\.?))?|tel(?:ephone)?|mob(?:ile)?|whatsapp|cell|رقم[\s_-]*(?:الجوال|الهاتف)|جوال|هاتف)["']?\s*(?:[:=#_-]|is|هو)?\s*["']?\s*$/iu;
const PHONE_CTX_DELIMITED_RE =
  /(?:^|[^\p{L}0-9])(?:phone(?:[\s_-]*(?:number|no\.?))?|tel(?:ephone)?|mob(?:ile)?|whatsapp|cell|رقم[\s_-]*(?:الجوال|الهاتف)|جوال|هاتف)["']?\s*(?:[:=#_-]|\s+(?:is|هو))\s*["']?\s*$/iu;

const LEFT_BOUNDARY_RE = /[0-9A-Za-z_-]/;
const HANDLE_LEFT_BOUNDARY_RE = /[0-9A-Za-z_:-]/;
const RIGHT_BOUNDARY_RE = /[0-9A-Za-z_-]/;
const MAX_MINT_ATTEMPTS = 16;

function findEnclosingBenignToken(
  text: string,
  matchStart: number,
  matchEnd: number,
): { readonly start: number; readonly end: number; readonly kind: 'uuid' | 'handle' } | undefined {
  const winStart = Math.max(0, matchStart - 128);
  const winEnd = Math.min(text.length, matchEnd + 64);
  const windowText = text.slice(winStart, winEnd);

  const searchers: ReadonlyArray<{ readonly kind: 'uuid' | 'handle'; readonly re: RegExp; readonly leftBoundary: RegExp }> = [
    { kind: 'uuid', re: new RegExp(UUID_TOKEN_RE.source, UUID_TOKEN_RE.flags), leftBoundary: LEFT_BOUNDARY_RE },
    { kind: 'handle', re: new RegExp(HANDLE_TOKEN_RE.source, HANDLE_TOKEN_RE.flags), leftBoundary: HANDLE_LEFT_BOUNDARY_RE },
  ];

  for (const { kind, re, leftBoundary } of searchers) {
    for (const hit of windowText.matchAll(re)) {
      const absStart = winStart + (hit.index ?? 0);
      const absEnd = absStart + hit[0].length;
      if (absStart > matchStart || absEnd < matchEnd) continue;
      if (absStart > 0 && leftBoundary.test(text[absStart - 1] ?? '')) continue;
      if (absEnd < text.length && RIGHT_BOUNDARY_RE.test(text[absEnd] ?? '')) continue;
      return { start: absStart, end: absEnd, kind };
    }
  }
  return undefined;
}

export function isBenignIdentifierLuhnMatch(text: string, match: BenignPiiMatchLike): boolean {
  if (match.category !== 'credit_card' && match.category !== 'phone') return false;
  if (match.start < 0 || match.end > text.length || match.start >= match.end) return false;

  const enclosing = findEnclosingBenignToken(text, match.start, match.end);
  if (!enclosing) return false;

  const prefixBeforeToken = text.slice(Math.max(0, enclosing.start - 64), enclosing.start);
  if (match.category === 'phone') {
    if (enclosing.kind !== 'uuid') return false;
    return !PHONE_CTX_RE.test(prefixBeforeToken);
  }

  if (CARD_CTX_RE.test(prefixBeforeToken)) return false;
  if (enclosing.kind === 'handle' && match.start > enclosing.start) {
    const innerPrefix = text.slice(enclosing.start, match.start);
    if (CARD_CTX_DELIMITED_RE.test(innerPrefix)) return false;
  }
  return true;
}

export function filterBenignIdentifierPiiMatches<T extends BenignPiiMatchLike>(
  text: string,
  matches: readonly T[],
): T[] {
  return matches.filter((m) => !isBenignIdentifierLuhnMatch(text, m));
}

export function scrubPreservingBenignIds(text: string, scrubChunk: (chunk: string) => string): string {
  const re = new RegExp(PRESERVED_ID_RE.source, PRESERVED_ID_RE.flags);
  let cursor = 0;
  let out = '';
  let preservedAny = false;
  for (const hit of text.matchAll(re)) {
    const token = hit[0];
    const start = hit.index ?? 0;
    const prefixBeforeToken = text.slice(Math.max(0, start - 64), start);
    const lastUnderscore = token.lastIndexOf('_');
    const innerPrefix = lastUnderscore >= 0 ? token.slice(0, lastUnderscore + 1) : '';
    if (
      CARD_CTX_RE.test(prefixBeforeToken) ||
      PHONE_CTX_RE.test(prefixBeforeToken) ||
      (innerPrefix && (CARD_CTX_DELIMITED_RE.test(innerPrefix) || PHONE_CTX_DELIMITED_RE.test(innerPrefix)))
    ) {
      continue;
    }
    preservedAny = true;
    if (start > cursor) out += scrubChunk(text.slice(cursor, start));
    out += token;
    cursor = start + token.length;
  }
  if (!preservedAny) return scrubChunk(text);
  if (cursor < text.length) out += scrubChunk(text.slice(cursor));
  return out;
}

export function mintCleanUuid(prefix = '', uuidFn: () => string = randomUUID): string {
  for (let attempt = 0; attempt < MAX_MINT_ATTEMPTS; attempt += 1) {
    const candidate = prefix ? `${prefix}${uuidFn()}` : uuidFn();
    if (detectUnmaskedPii(candidate, { includeCorporateTin: true }).length === 0) return candidate;
  }
  const raw = uuidFn();
  const safeUuid = `${raw.slice(0, 9)}a${raw.slice(10, 19)}a${raw.slice(20, 28)}f${raw.slice(29)}`;
  return prefix ? `${prefix}${safeUuid}` : safeUuid;
}

export function mintCleanHexToken(
  prefix: string,
  hexChars = 16,
  hexFn: (chars: number) => string = (n) => randomBytes(Math.ceil(n / 2)).toString('hex').slice(0, n),
): string {
  for (let attempt = 0; attempt < MAX_MINT_ATTEMPTS; attempt += 1) {
    const candidate = `${prefix}${hexFn(hexChars)}`;
    if (detectUnmaskedPii(candidate, { includeCorporateTin: true }).length === 0) return candidate;
  }
  const chars = [...hexFn(hexChars).slice(0, hexChars)];
  for (let i = 4; i < chars.length; i += 8) chars[i] = 'a';
  return `${prefix}${chars.join('')}`;
}
