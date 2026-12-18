// SPDX-License-Identifier: Apache-2.0
import type { PiiSessionVault } from '@j-tech-sa/taac';
import { PiiHandleCorruptedError, type WireAliasFormat } from '../schema/index.js';

export const CANONICAL_PII_REF_EXACT_RE = /^pii_ref:[a-f0-9]{16}$/;
export const CANONICAL_PII_REF_GLOBAL_RE = /pii_ref:[a-f0-9]{16}/g;
const MALFORMED_PII_REF_RE = /pii_ref:(?![a-f0-9]{16}(?![a-f0-9]))[A-Za-z0-9_-]*/g;

const CROCKFORD_BASE32 = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
const SHORT_CHECKSUMMED_EXACT_RE = /^@([A-Z0-9]{3})_([0-9A-HJKMNP-TV-Z]+)_([0-9A-HJKMNP-TV-Z]{2})$/;
const SHORT_UNCHECKSUMMED_EXACT_RE = /^@([A-Z0-9]{3})_([0-9]{2,})$/;

const CANDIDATE_UPPER_ALIAS_RE = /(?<![A-Za-z0-9._%+-])@[A-Z0-9]{3}_[A-Za-z0-9_]*/g;
const CANDIDATE_LOWER_KNOWN_CAT_RE =
  /(?<![A-Za-z0-9._%+-])@(?:nid|iqm|ibn|phn|eml|tin|crd|nam|adr|ip4|mac|aws|jwt|sec|pii)_[A-Za-z0-9_]*/gi;

const CATEGORY_TO_CAT3: Readonly<Record<string, string>> = Object.freeze({
  national_id: 'NID',
  saudi_national_id: 'NID',
  iqama: 'IQM',
  iban: 'IBN',
  saudi_iban: 'IBN',
  phone: 'PHN',
  email: 'EML',
  zatca_tin: 'TIN',
  credit_card: 'CRD',
  name: 'NAM',
  address: 'ADR',
  ipv4_public: 'IP4',
  mac_address: 'MAC',
  aws_access_key: 'AWS',
  jwt_bearer: 'JWT',
  secret: 'SEC',
  custom: 'PII',
});

const FORBIDDEN_PROTO_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export function resolveCategoryPrefix3(category?: string): string {
  if (!category) return 'PII';
  const normalized = category.trim().toLowerCase();
  const mapped = CATEGORY_TO_CAT3[normalized];
  if (mapped) return mapped;
  const alnum = normalized.replace(/[^a-z0-9]/g, '').toUpperCase();
  if (alnum.length >= 3) return alnum.slice(0, 3);
  if (alnum.length > 0) return alnum.padEnd(3, 'X');
  return 'PII';
}

export function encodeCrockfordBase32(value: number): string {
  if (!Number.isInteger(value) || value < 0) {
    throw new RangeError(`encodeCrockfordBase32 requires a non-negative integer, got ${value}`);
  }
  if (value === 0) return '0';
  let remaining = value;
  let out = '';
  while (remaining > 0) {
    const digit = remaining & 31;
    out = CROCKFORD_BASE32.charAt(digit) + out;
    remaining = Math.floor(remaining / 32);
  }
  return out;
}

export function computeCrockfordCheck2(cat3: string, seq32: string): string {
  const input = `${cat3}:${seq32}`;
  let h1 = 17;
  let h2 = 29;
  for (let i = 0; i < input.length; i++) {
    const c = input.charCodeAt(i);
    const mixed = c ^ (c >>> 5);
    h1 = (h1 * 19 + mixed * (2 * i + 3)) & 31;
    h2 = (h2 * 23 + (c + i) * (2 * i + 5) + h1) & 31;
  }
  return `${CROCKFORD_BASE32.charAt(h1)}${CROCKFORD_BASE32.charAt(h2)}`;
}

export function verifyShortChecksummedSyntax(alias: string): boolean {
  const m = SHORT_CHECKSUMMED_EXACT_RE.exec(alias);
  if (!m || !m[1] || !m[2] || !m[3]) return false;
  return computeCrockfordCheck2(m[1], m[2]) === m[3];
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  if (typeof v !== 'object' || v === null || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
}

export interface SessionHandleAliasTableOptions {
  readonly format?: WireAliasFormat | undefined;
  readonly vault?: PiiSessionVault | undefined;
  readonly categoryResolver?: ((canonicalHandle: string) => string | undefined) | undefined;
}

export class SessionHandleAliasTable {
  private readonly format: WireAliasFormat;
  private readonly vault: PiiSessionVault | undefined;
  private readonly categoryResolver: ((canonicalHandle: string) => string | undefined) | undefined;
  private readonly canonicalToAlias = new Map<string, string>();
  private readonly aliasToCanonical = new Map<string, string>();
  private readonly categoryCounters = new Map<string, number>();

  constructor(options?: SessionHandleAliasTableOptions) {
    this.format = options?.format ?? 'short_checksummed';
    this.vault = options?.vault;
    this.categoryResolver = options?.categoryResolver;
  }

  getFormat(): WireAliasFormat {
    return this.format;
  }

  size(): number {
    return this.canonicalToAlias.size;
  }

  hasCanonical(handle: string): boolean {
    return this.canonicalToAlias.has(handle);
  }

  hasAlias(alias: string): boolean {
    if (this.format === 'canonical') {
      return CANONICAL_PII_REF_EXACT_RE.test(alias) && this.canonicalToAlias.has(alias);
    }
    return this.aliasToCanonical.has(alias);
  }

  getWireAliases(): readonly string[] {
    return Array.from(this.aliasToCanonical.keys());
  }

  getCanonicalHandles(): readonly string[] {
    return Array.from(this.canonicalToAlias.keys());
  }

  toWireHandle(canonicalHandle: string, explicitCategory?: string): string {
    if (!CANONICAL_PII_REF_EXACT_RE.test(canonicalHandle)) {
      throw new PiiHandleCorruptedError(`Invalid canonical PII reference handle '${canonicalHandle}'`, {
        handle: canonicalHandle,
      });
    }
    const cached = this.canonicalToAlias.get(canonicalHandle);
    if (cached !== undefined) return cached;

    if (this.format === 'canonical') {
      this.canonicalToAlias.set(canonicalHandle, canonicalHandle);
      this.aliasToCanonical.set(canonicalHandle, canonicalHandle);
      return canonicalHandle;
    }

    const category =
      explicitCategory ??
      this.categoryResolver?.(canonicalHandle) ??
      this.vault?.detokenizeWithCategory(canonicalHandle)?.category ??
      'custom';
    const cat3 = resolveCategoryPrefix3(category);
    const nextSeq = (this.categoryCounters.get(cat3) ?? 0) + 1;
    this.categoryCounters.set(cat3, nextSeq);

    const alias =
      this.format === 'short_unchecksummed'
        ? `@${cat3}_${String(nextSeq).padStart(2, '0')}`
        : (() => {
            const seq32 = encodeCrockfordBase32(nextSeq);
            const chk2 = computeCrockfordCheck2(cat3, seq32);
            return `@${cat3}_${seq32}_${chk2}`;
          })();

    this.canonicalToAlias.set(canonicalHandle, alias);
    this.aliasToCanonical.set(alias, canonicalHandle);
    return alias;
  }

  toCanonicalHandle(wireAlias: string, options?: { readonly strict?: boolean | undefined }): string {
    const strict = options?.strict ?? true;

    if (this.format === 'canonical') {
      if (CANONICAL_PII_REF_EXACT_RE.test(wireAlias)) {
        return wireAlias;
      }
      if (strict) {
        throw new PiiHandleCorruptedError(`Malformed canonical PII handle '${wireAlias}'`, {
          wireAlias,
          format: this.format,
        });
      }
      return wireAlias;
    }

    if (this.format === 'short_checksummed') {
      const m = SHORT_CHECKSUMMED_EXACT_RE.exec(wireAlias);
      if (!m || !m[1] || !m[2] || !m[3]) {
        throw new PiiHandleCorruptedError(`Malformed short-checksummed PII alias '${wireAlias}'`, {
          wireAlias,
          reason: 'invalid_syntax',
        });
      }
      const expectedCheck = computeCrockfordCheck2(m[1], m[2]);
      if (expectedCheck !== m[3]) {
        throw new PiiHandleCorruptedError(
          `Checksum mismatch for short-checksummed PII alias '${wireAlias}'`,
          {
            wireAlias,
            reason: 'checksum_mismatch',
          },
        );
      }
      const canonical = this.aliasToCanonical.get(wireAlias);
      if (canonical === undefined) {
        throw new PiiHandleCorruptedError(
          `Unknown or wiped short-checksummed PII alias '${wireAlias}'`,
          {
            wireAlias,
            reason: 'unknown_alias',
          },
        );
      }
      return canonical;
    }

    const m = SHORT_UNCHECKSUMMED_EXACT_RE.exec(wireAlias);
    if (!m) {
      if (strict) {
        throw new PiiHandleCorruptedError(`Malformed short-unchecksummed PII alias '${wireAlias}'`, {
          wireAlias,
          reason: 'invalid_syntax',
        });
      }
      return wireAlias;
    }
    const canonical = this.aliasToCanonical.get(wireAlias);
    if (canonical === undefined) {
      if (strict) {
        throw new PiiHandleCorruptedError(`Unknown short-unchecksummed PII alias '${wireAlias}'`, {
          wireAlias,
          reason: 'unknown_alias',
        });
      }
      return wireAlias;
    }
    return canonical;
  }

  toWireString(text: string): string {
    if (!text || !text.includes('pii_ref:')) return text;
    return text.replace(new RegExp(CANONICAL_PII_REF_GLOBAL_RE.source, 'g'), (match) =>
      this.toWireHandle(match),
    );
  }

  toCanonicalString(text: string, options?: { readonly strict?: boolean | undefined }): string {
    const strict = options?.strict ?? true;
    if (!text) return text;

    if (strict && text.includes('pii_ref:')) {
      const malformed = text.match(new RegExp(MALFORMED_PII_REF_RE.source, 'g'));
      if (malformed && malformed.length > 0) {
        throw new PiiHandleCorruptedError(`Malformed PII handle '${malformed[0]}'`, {
          wireAlias: malformed[0],
          reason: 'malformed_canonical_handle',
        });
      }
    }

    if (this.format === 'canonical') {
      return text;
    }

    if (!text.includes('@')) return text;

    const replaceCandidate = (candidate: string): string =>
      this.toCanonicalHandle(candidate, { strict });

    let out = text.replace(new RegExp(CANDIDATE_UPPER_ALIAS_RE.source, 'g'), replaceCandidate);
    if (strict) {
      out = out.replace(new RegExp(CANDIDATE_LOWER_KNOWN_CAT_RE.source, 'gi'), (candidate) => {
        if (CANDIDATE_UPPER_ALIAS_RE.test(candidate)) {
          CANDIDATE_UPPER_ALIAS_RE.lastIndex = 0;
          return candidate;
        }
        CANDIDATE_UPPER_ALIAS_RE.lastIndex = 0;
        return this.toCanonicalHandle(candidate, { strict: true });
      });
    }
    return out;
  }

  toWireValue<T>(value: T): T {
    return this.walkTransform(value, (s) => this.toWireString(s)) as T;
  }

  toCanonicalValue<T>(value: T, options?: { readonly strict?: boolean | undefined }): T {
    return this.walkTransform(value, (s) => this.toCanonicalString(s, options)) as T;
  }

  private walkTransform(
    node: unknown,
    fn: (s: string) => string,
    visited = new WeakSet<object>(),
  ): unknown {
    if (node === null || node === undefined) return node;
    if (typeof node === 'string') return fn(node);
    if (typeof node !== 'object') return node;
    if (visited.has(node)) return '[Circular]';
    visited.add(node);
    try {
      if (Array.isArray(node)) {
        return node.map((item) => this.walkTransform(item, fn, visited));
      }
      if (!isPlainObject(node)) return node;
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(node)) {
        if (FORBIDDEN_PROTO_KEYS.has(k)) continue;
        out[k] = this.walkTransform(v, fn, visited);
      }
      return out;
    } finally {
      visited.delete(node);
    }
  }

  zero(): void {
    this.canonicalToAlias.clear();
    this.aliasToCanonical.clear();
    this.categoryCounters.clear();
  }
}
