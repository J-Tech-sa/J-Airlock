// SPDX-License-Identifier: Apache-2.0
import { readFile } from 'node:fs/promises';
import { toAsciiDigits } from '@j-tech-sa/taac';
import {
  PdplUnmaskedPiiError,
  detectUnmaskedPii,
  type PdplPiiCategory,
} from '@j-tech-sa/decision-taac';
import { isBenignIdentifierLuhnMatch } from './benign-id-guard.js';

export const SEVEN_PII_SURFACES = ['db', 'db_wal', 'jsonl', 'json', 'stdout', 'stderr', 'error'] as const;
export type SevenPiiSurfaceKind = (typeof SEVEN_PII_SURFACES)[number];

export interface PiiSurfaceFinding {
  readonly surface: SevenPiiSurfaceKind;
  readonly location: string;
  readonly category: string;
  readonly matchCount: number;
}

export interface PiiSurfaceSweepResult {
  readonly surface: SevenPiiSurfaceKind;
  readonly bytesScanned: number;
  readonly findingCount: number;
  readonly categories: readonly string[];
  readonly findings: readonly PiiSurfaceFinding[];
}

export interface SevenSurfacePiiSweepReport {
  readonly clean: boolean;
  readonly totalBytesScanned: number;
  readonly totalFindings: number;
  readonly surfaces: Readonly<Record<SevenPiiSurfaceKind, PiiSurfaceSweepResult>>;
}

export interface SweepTextOptions {
  readonly includeCorporateTin?: boolean | undefined;
  readonly knownCanaries?: readonly string[] | undefined;
}

export interface SweepSevenSurfacesInput {
  readonly dbPaths: readonly string[];
  readonly dbWalPaths: readonly string[];
  readonly jsonlPaths: readonly string[];
  readonly jsonPaths: readonly string[];
  readonly stdoutChunks: readonly string[];
  readonly stderrChunks: readonly string[];
  readonly errors: readonly unknown[];
  readonly knownCanaries?: readonly string[] | undefined;
  readonly includeCorporateTin?: boolean | undefined;
}

const MIN_CANARY_LENGTH = 6;
const BINARY_CONTROL_CHARS_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g;
const EPOCH_MS_VALUE_RE = /^1[4-9][0-9]{11}$/;
const EPOCH_MS_KEY_PREFIX_RE =
  /(?:["']?(?:[A-Za-z0-9_]*(?:AtUnixMs|AtMs|UnixMs|TimestampMs|_at_unix_ms|_at_ms|_unix_ms|_timestamp_ms)|timestamp|ts)["']?\s*[:=]\s*)$/;
const SAFE_PROP_KEY_RE = /^[A-Za-z_][A-Za-z0-9_]{0,31}$/;
const BANNED_PROP_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const EXPLICIT_ERROR_KEYS = ['name', 'message', 'code', 'details', 'cause', 'errors'] as const;

const SECRET_PATTERNS: ReadonlyArray<{ readonly category: string; readonly regex: RegExp }> = [
  { category: 'aws_access_key', regex: /(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16,}/g },
  { category: 'jwt_bearer', regex: /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g },
  { category: 'private_key', regex: /BEGIN [A-Z ]*PRIVATE KEY/g },
  { category: 'sk_api_key', regex: /\bsk-[A-Za-z0-9_-]{16,}\b/g },
  { category: 'bearer_token', regex: /\bBearer\s+[A-Za-z0-9._-]{20,}\b/gi },
];

function isEpochTimestampFieldMatch(text: string, category: string, start: number, end: number): boolean {
  if (category !== 'credit_card') return false;
  const before = start > 0 ? text[start - 1] : '';
  const after = end < text.length ? text[end] : '';
  if (before === '"' || before === "'" || after === '"' || after === "'") return false;
  if (!EPOCH_MS_VALUE_RE.test(toAsciiDigits(text.slice(start, end)))) return false;
  return EPOCH_MS_KEY_PREFIX_RE.test(text.slice(Math.max(0, start - 64), start));
}

function recordCount(counts: Map<string, number>, category: string, delta = 1): void {
  counts.set(category, (counts.get(category) ?? 0) + delta);
}

function scanStructuredAndSecrets(
  rawText: string,
  asciiText: string,
  includeCorporateTin: boolean,
  counts: Map<string, number>,
): void {
  const seenPii = new Set<string>();
  const seenSecrets = new Set<string>();
  const variants = asciiText !== rawText ? [rawText, asciiText] : [rawText];

  for (const candidate of variants) {
    for (const m of detectUnmaskedPii(candidate, { includeCorporateTin })) {
      if (isEpochTimestampFieldMatch(candidate, m.category, m.start, m.end)) continue;
      if (isBenignIdentifierLuhnMatch(candidate, m)) continue;
      const key = `${m.category}:${m.start}:${m.end}`;
      if (!seenPii.has(key)) {
        seenPii.add(key);
        recordCount(counts, m.category);
      }
    }
    for (const pat of SECRET_PATTERNS) {
      const re = new RegExp(pat.regex.source, pat.regex.flags);
      for (const hit of candidate.matchAll(re)) {
        const start = hit.index ?? 0;
        const key = `${pat.category}:${start}:${start + hit[0].length}`;
        if (!seenSecrets.has(key)) {
          seenSecrets.add(key);
          recordCount(counts, pat.category);
        }
      }
    }
  }
}

function scanCanaryNeedles(
  rawText: string,
  asciiText: string,
  canaries: readonly string[] | undefined,
  counts: Map<string, number>,
): void {
  if (!canaries || canaries.length === 0) return;
  const seenSpans = new Set<string>();
  const findAll = (haystack: string, needle: string): void => {
    let cursor = 0;
    while (cursor <= haystack.length - needle.length) {
      const idx = haystack.indexOf(needle, cursor);
      if (idx === -1) break;
      const spanKey = `${idx}:${idx + needle.length}`;
      if (!seenSpans.has(spanKey)) {
        seenSpans.add(spanKey);
        recordCount(counts, 'canary_pii_leak');
      }
      cursor = idx + needle.length;
    }
  };
  for (const rawCanary of canaries) {
    if (typeof rawCanary !== 'string' || rawCanary.length < MIN_CANARY_LENGTH) continue;
    findAll(rawText, rawCanary);
    const asciiCanary = toAsciiDigits(rawCanary);
    if (asciiCanary.length >= MIN_CANARY_LENGTH) findAll(asciiText, asciiCanary);
  }
}

function scanTextWithByteCount(
  text: string,
  surface: SevenPiiSurfaceKind,
  location: string,
  bytesScanned: number,
  options?: SweepTextOptions,
): PiiSurfaceSweepResult {
  const counts = new Map<string, number>();
  const includeCorporateTin = options?.includeCorporateTin ?? true;
  const asciiText = toAsciiDigits(text);
  scanStructuredAndSecrets(text, asciiText, includeCorporateTin, counts);
  scanCanaryNeedles(text, asciiText, options?.knownCanaries, counts);

  const categories = [...counts.keys()].sort();
  const findings: PiiSurfaceFinding[] = [];
  let findingCount = 0;
  for (const category of categories) {
    const matchCount = counts.get(category) ?? 0;
    if (matchCount <= 0) continue;
    findingCount += matchCount;
    findings.push({ surface, location, category, matchCount });
  }
  return { surface, bytesScanned, findingCount, categories, findings };
}

export function sweepTextForPii(
  text: string,
  surface: SevenPiiSurfaceKind,
  location: string,
  options?: SweepTextOptions,
): PiiSurfaceSweepResult {
  return scanTextWithByteCount(text, surface, location, Buffer.byteLength(text, 'utf8'), options);
}

export async function sweepFileForPii(
  filePath: string,
  surface: 'db' | 'db_wal' | 'jsonl' | 'json',
  options?: SweepTextOptions,
): Promise<PiiSurfaceSweepResult> {
  const buf = await readFile(filePath);
  const rawUtf8 = buf.toString('utf8');
  const text = surface === 'db' || surface === 'db_wal' ? rawUtf8.replace(BINARY_CONTROL_CHARS_RE, ' ') : rawUtf8;
  return scanTextWithByteCount(text, surface, filePath, buf.byteLength, options);
}

function sanitizeSafeSegment(key: string, idx: number): string {
  return SAFE_PROP_KEY_RE.test(key) && !/[0-9]{6,}/.test(key) ? key : `prop_${idx}`;
}

function walkErrorNode(
  value: unknown,
  location: string,
  options: SweepTextOptions | undefined,
  seen: WeakSet<object>,
  results: PiiSurfaceSweepResult[],
): void {
  if (typeof value === 'string') {
    results.push(sweepTextForPii(value, 'error', location, options));
    return;
  }
  if (value === null || typeof value !== 'object' || seen.has(value)) return;
  seen.add(value);

  if (ArrayBuffer.isView(value)) {
    const decoded = Buffer.from(value.buffer, value.byteOffset, value.byteLength).toString('utf8');
    results.push(sweepTextForPii(decoded, 'error', location, options));
    return;
  }
  if (value instanceof URL) {
    results.push(sweepTextForPii(value.href, 'error', location, options));
    return;
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) walkErrorNode(value[i], `${location}[${i}]`, options, seen, results);
    return;
  }
  if (value instanceof Set) {
    let idx = 0;
    for (const item of value) {
      walkErrorNode(item, `${location}[${idx}]`, options, seen, results);
      idx += 1;
    }
    return;
  }
  if (value instanceof Map) {
    let idx = 0;
    for (const [k, v] of value.entries()) {
      walkErrorNode(k, `${location}.key[${idx}]`, options, seen, results);
      walkErrorNode(v, `${location}.val[${idx}]`, options, seen, results);
      idx += 1;
    }
    return;
  }

  const record = value as Record<string, unknown>;
  const visitedKeys = new Set<string>(['stack']);
  if (value instanceof Error) {
    for (const key of EXPLICIT_ERROR_KEYS) {
      visitedKeys.add(key);
      if (key in value && record[key] !== undefined) {
        walkErrorNode(record[key], `${location}.${key}`, options, seen, results);
      }
    }
  }
  let propIdx = 0;
  for (const key of Object.getOwnPropertyNames(value)) {
    if (BANNED_PROP_KEYS.has(key) || visitedKeys.has(key)) continue;
    const desc = Object.getOwnPropertyDescriptor(value, key);
    if (!desc || !('value' in desc)) continue;
    const seg = sanitizeSafeSegment(key, propIdx);
    if (seg !== key) results.push(sweepTextForPii(key, 'error', `${location}.__key[${propIdx}]`, options));
    walkErrorNode(desc.value, `${location}.${seg}`, options, seen, results);
    propIdx += 1;
  }
}

function mergeSurfaceResults(
  surface: SevenPiiSurfaceKind,
  parts: readonly PiiSurfaceSweepResult[],
): PiiSurfaceSweepResult {
  let bytesScanned = 0;
  let findingCount = 0;
  const categorySet = new Set<string>();
  const findings: PiiSurfaceFinding[] = [];
  for (const part of parts) {
    bytesScanned += part.bytesScanned;
    findingCount += part.findingCount;
    for (const cat of part.categories) categorySet.add(cat);
    for (const finding of part.findings) findings.push(finding);
  }
  return { surface, bytesScanned, findingCount, categories: [...categorySet].sort(), findings };
}

export function sweepErrorObjectForPii(errors: readonly unknown[], options?: SweepTextOptions): PiiSurfaceSweepResult {
  const results: PiiSurfaceSweepResult[] = [];
  for (let i = 0; i < errors.length; i += 1) {
    walkErrorNode(errors[i], `error[${i}]`, options, new WeakSet<object>(), results);
  }
  return mergeSurfaceResults('error', results);
}

function sweepChunkList(
  chunks: readonly string[],
  surface: 'stdout' | 'stderr',
  options: SweepTextOptions,
): PiiSurfaceSweepResult {
  const chunkResults: PiiSurfaceSweepResult[] = [];
  const seenCounts = new Map<string, number>();
  for (let i = 0; i < chunks.length; i += 1) {
    const chunk = chunks[i];
    if (chunk === undefined) continue;
    const res = sweepTextForPii(chunk, surface, `${surface}[${i}]`, options);
    chunkResults.push(res);
    for (const f of res.findings) recordCount(seenCounts, f.category, f.matchCount);
  }
  if (chunks.length > 1) {
    const streamRes = scanTextWithByteCount(chunks.join(''), surface, `${surface}[stream]`, 0, options);
    for (const f of streamRes.findings) {
      const delta = f.matchCount - (seenCounts.get(f.category) ?? 0);
      if (delta > 0) {
        chunkResults.push({
          surface,
          bytesScanned: 0,
          findingCount: delta,
          categories: [f.category],
          findings: [{ surface, location: `${surface}[stream]`, category: f.category, matchCount: delta }],
        });
      }
    }
  }
  return mergeSurfaceResults(surface, chunkResults);
}

export async function sweepSevenSurfaces(
  input: SweepSevenSurfacesInput,
): Promise<SevenSurfacePiiSweepReport> {
  const options: SweepTextOptions = {
    includeCorporateTin: input.includeCorporateTin ?? true,
    ...(input.knownCanaries !== undefined ? { knownCanaries: input.knownCanaries } : {}),
  };
  const [dbParts, walParts, jsonlParts, jsonParts] = await Promise.all([
    Promise.all(input.dbPaths.map((p) => sweepFileForPii(p, 'db', options))),
    Promise.all(input.dbWalPaths.map((p) => sweepFileForPii(p, 'db_wal', options))),
    Promise.all(input.jsonlPaths.map((p) => sweepFileForPii(p, 'jsonl', options))),
    Promise.all(input.jsonPaths.map((p) => sweepFileForPii(p, 'json', options))),
  ]);
  const surfaces: Record<SevenPiiSurfaceKind, PiiSurfaceSweepResult> = {
    db: mergeSurfaceResults('db', dbParts),
    db_wal: mergeSurfaceResults('db_wal', walParts),
    jsonl: mergeSurfaceResults('jsonl', jsonlParts),
    json: mergeSurfaceResults('json', jsonParts),
    stdout: sweepChunkList(input.stdoutChunks, 'stdout', options),
    stderr: sweepChunkList(input.stderrChunks, 'stderr', options),
    error: sweepErrorObjectForPii(input.errors, options),
  };
  let totalBytesScanned = 0;
  let totalFindings = 0;
  for (const surface of SEVEN_PII_SURFACES) {
    totalBytesScanned += surfaces[surface].bytesScanned;
    totalFindings += surfaces[surface].findingCount;
  }
  return { clean: totalFindings === 0, totalBytesScanned, totalFindings, surfaces: Object.freeze(surfaces) };
}

export function assertZeroPiiSevenSurfaces(
  report: SevenSurfacePiiSweepReport,
  options?: { readonly requireNonEmptySurfaces?: boolean | undefined },
): void {
  if (report.totalFindings > 0) {
    const dirtyNames: SevenPiiSurfaceKind[] = [];
    const categorySet = new Set<string>();
    for (const surface of SEVEN_PII_SURFACES) {
      const res = report.surfaces[surface];
      if (res.findingCount > 0) {
        dirtyNames.push(surface);
        for (const cat of res.categories) categorySet.add(cat);
      }
    }
    const err = new PdplUnmaskedPiiError(
      `7-surface[${dirtyNames.join(', ')}]`,
      [...categorySet].sort() as unknown as PdplPiiCategory[],
    );
    throw err;
  }
  if (options?.requireNonEmptySurfaces === true) {
    const emptySurfaces = SEVEN_PII_SURFACES.filter((s) => report.surfaces[s].bytesScanned === 0);
    if (emptySurfaces.length > 0) {
      const err = new Error(
        `ERR_EXTERNAL_RUNTIME_FAILED: 7-surface zero-PII sweep requires non-empty surfaces (0 bytes scanned on: ${emptySurfaces.join(', ')})`,
      ) as Error & { code: string };
      err.code = 'ERR_EXTERNAL_RUNTIME_FAILED';
      throw err;
    }
  }
}
