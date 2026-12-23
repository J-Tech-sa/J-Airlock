// SPDX-License-Identifier: Apache-2.0
import { createPublicKey } from 'node:crypto';
import { access, readdir, readFile, stat } from 'node:fs/promises';
import path from 'node:path';
import {
  verifyVerdictReceiptSha256,
  type DecisionEvaluationResult,
} from '@j-tech-sa/decision';
import {
  ML_DSA_65_PUBLIC_KEY_BYTES,
  verifyAuditLogLines,
  verifyGateReceiptSha256,
  verifyMlDsa65,
  type AuditAnchorManifest,
  type RiskGateDecision,
} from '@j-tech-sa/decision-taac';
import { sweepTextForPii } from '../recorder/pii-sweep.js';
import { verifySummaryNdmoMetadata } from './ndmo-proof-pack.js';

export type AuditVerifyExitCode = 0 | 1 | 2;

export interface AuditVerifyCheckIssue {
  readonly code: string;
  readonly message: string;
  readonly target?: string | undefined;
}

export interface AuditVerifyResult {
  readonly ok: boolean;
  readonly exitCode: AuditVerifyExitCode;
  readonly packDir: string;
  readonly entriesVerified: number;
  readonly gateReceiptsVerified: number;
  readonly piiFindings: number;
  readonly issues: readonly AuditVerifyCheckIssue[];
}

export interface GateReceiptBundleEntry {
  readonly questionId: string;
  readonly domain: string;
  readonly verdict: DecisionEvaluationResult;
  readonly gateDecision: RiskGateDecision;
}

export interface GateReceiptBundleFile {
  readonly schemaVersion: 1;
  readonly generatedAtIso: string;
  readonly profileId: string;
  readonly receipts: readonly GateReceiptBundleEntry[];
}

const REQUIRED_PACK_FILES = [
  '.jflight/audit.jsonl',
  '.jflight/anchor-manifest.json',
  '.jflight/gate-receipts.json',
  '.jflight/keys/ed25519.pub.pem',
  '.jflight/keys/ml-dsa-65.pub.b64',
  'summary.json',
  'summary.md',
  'proof-pack.en.html',
  'proof-pack.ar.html',
] as const;

const BANNED_STATUTE_RE = new RegExp('\\bArt(?:icle|\\.)\\s*3' + '3\\b|المادة\\s*(?:3' + '3|٣' + '٣)', 'i');
const CANONICAL_B64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const PRIVATE_KEY_RE = /BEGIN [A-Z ]*PRIVATE KEY/i;

async function pathIsFile(targetPath: string): Promise<boolean> {
  try {
    const st = await stat(targetPath);
    return st.isFile();
  } catch {
    return false;
  }
}

function failResult(
  packDir: string,
  exitCode: 1 | 2,
  issues: readonly AuditVerifyCheckIssue[],
  counts?: { readonly entriesVerified?: number; readonly gateReceiptsVerified?: number; readonly piiFindings?: number },
): AuditVerifyResult {
  return {
    ok: false,
    exitCode,
    packDir,
    entriesVerified: counts?.entriesVerified ?? 0,
    gateReceiptsVerified: counts?.gateReceiptsVerified ?? 0,
    piiFindings: counts?.piiFindings ?? 0,
    issues,
  };
}

function decodeMlDsa65PublicKey(rawBase64: string): Uint8Array | null {
  const trimmed = rawBase64.trim();
  if (trimmed.length === 0 || trimmed.length % 4 !== 0 || !CANONICAL_B64_RE.test(trimmed)) return null;
  const buf = Buffer.from(trimmed, 'base64');
  if (buf.toString('base64') !== trimmed || buf.byteLength !== ML_DSA_65_PUBLIC_KEY_BYTES) return null;
  return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
}

async function checkNoPrivateKeysInJflight(jflightDir: string, issues: AuditVerifyCheckIssue[]): Promise<void> {
  const stack = [jflightDir];
  while (stack.length > 0) {
    const current = stack.pop()!;
    const entries = await readdir(current, { withFileTypes: true });
    for (const entry of entries) {
      const full = path.join(current, entry.name);
      if (entry.isDirectory()) {
        stack.push(full);
        continue;
      }
      if (!entry.isFile()) continue;
      if (/priv|secret|\.sk\b/i.test(entry.name)) {
        issues.push({ code: 'ERR_PRIVATE_KEY_STORED', message: 'Forbidden private key file inside .jflight/', target: entry.name });
      }
      const body = await readFile(full, 'utf8');
      if (PRIVATE_KEY_RE.test(body)) {
        issues.push({ code: 'ERR_PRIVATE_KEY_CONTENT', message: 'Private key material detected inside .jflight/', target: entry.name });
      }
    }
  }
}

function verifyEnvelopePolicies(
  auditRaw: string,
  anchorManifest: AuditAnchorManifest,
  issues: AuditVerifyCheckIssue[],
): string[] {
  const keyIds = new Set<string>();
  if (anchorManifest.tipSigAlg !== 'ed25519+ml-dsa-65') {
    issues.push({
      code: 'ERR_SIGALG_DOWNGRADE',
      message: `Anchor manifest tipSigAlg must be ed25519+ml-dsa-65 (got ${String(anchorManifest.tipSigAlg)})`,
      target: '.jflight/anchor-manifest.json',
    });
  }
  const lines = auditRaw.split(/\r?\n/);
  let nonEmpty = 0;
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (!line || line.trim().length === 0) continue;
    nonEmpty += 1;
    try {
      const parsed = JSON.parse(line) as { sigAlg?: unknown; keyId?: unknown; schemaVersion?: unknown };
      if (parsed.schemaVersion !== 2) {
        issues.push({ code: 'ERR_SCHEMA_VERSION', message: `Line ${i + 1} is not schemaVersion 2`, target: '.jflight/audit.jsonl' });
      }
      if (parsed.sigAlg !== 'ed25519+ml-dsa-65') {
        issues.push({
          code: 'ERR_SIGALG_DOWNGRADE',
          message: `Algorithm downgrade rejected at line ${i + 1}: expected ed25519+ml-dsa-65, got ${String(parsed.sigAlg)}`,
          target: '.jflight/audit.jsonl',
        });
      }
      if (typeof parsed.keyId === 'string' && parsed.keyId.length > 0) keyIds.add(parsed.keyId);
    } catch {
      issues.push({ code: 'ERR_JSONL_PARSE', message: `Corrupt JSONL at line ${i + 1}`, target: '.jflight/audit.jsonl' });
    }
  }
  if (nonEmpty === 0) {
    issues.push({ code: 'ERR_EMPTY_AUDIT_LOG', message: '.jflight/audit.jsonl is empty', target: '.jflight/audit.jsonl' });
  }
  if (typeof anchorManifest.tipKeyId === 'string' && anchorManifest.tipKeyId.length > 0) {
    keyIds.add(anchorManifest.tipKeyId);
  }
  return [...keyIds];
}

function verifyReceiptsBundle(
  bundle: GateReceiptBundleFile,
  issues: AuditVerifyCheckIssue[],
): number {
  if (!bundle || !Array.isArray(bundle.receipts)) {
    issues.push({ code: 'ERR_GATE_RECEIPTS_SCHEMA', message: 'Invalid gate-receipts.json structure', target: '.jflight/gate-receipts.json' });
    return 0;
  }
  let verified = 0;
  for (let i = 0; i < bundle.receipts.length; i += 1) {
    const item = bundle.receipts[i];
    if (!item || !verifyVerdictReceiptSha256(item.verdict)) {
      issues.push({ code: 'ERR_VERDICT_SHA256_MISMATCH', message: `Verdict receipt SHA-256 mismatch at index ${i}`, target: '.jflight/gate-receipts.json' });
      continue;
    }
    if (!verifyGateReceiptSha256(item.gateDecision)) {
      issues.push({ code: 'ERR_GATE_RECEIPT_SHA256_MISMATCH', message: `Gate receipt SHA-256 mismatch at index ${i}`, target: '.jflight/gate-receipts.json' });
      continue;
    }
    if (item.gateDecision.receipt.receiptSha256 !== item.verdict.receipt.receiptSha256) {
      issues.push({ code: 'ERR_RECEIPT_BINDING_MISMATCH', message: `Gate receiptSha256 unbound at index ${i}`, target: '.jflight/gate-receipts.json' });
      continue;
    }
    verified += 1;
  }
  return verified;
}

function checkCleanSurfaces(
  texts: ReadonlyArray<{ readonly target: string; readonly content: string; readonly surface: 'jsonl' | 'json'; readonly banStatute?: boolean }>,
  issues: AuditVerifyCheckIssue[],
): number {
  let piiFindings = 0;
  for (const item of texts) {
    const res = sweepTextForPii(item.content, item.surface, item.target, { includeCorporateTin: true });
    if (res.findingCount > 0) {
      piiFindings += res.findingCount;
      issues.push({
        code: 'ERR_PDPL_UNMASKED_PII',
        message: `Detected ${res.findingCount} unmasked PII/secret finding(s) [${res.categories.join(', ')}] in ${item.target}`,
        target: item.target,
      });
    }
    if (item.banStatute && BANNED_STATUTE_RE.test(item.content)) {
      issues.push({
        code: 'ERR_BANNED_STATUTE_REF',
        message: `Forbidden statutory article reference detected in ${item.target}`,
        target: item.target,
      });
    }
  }
  return piiFindings;
}

export async function verifySovereignProofPack(packDir: string): Promise<AuditVerifyResult> {
  if (typeof packDir !== 'string' || packDir.trim().length === 0) {
    return failResult('', 2, [{ code: 'ERR_USAGE', message: 'packDir must be a non-empty directory path' }]);
  }
  try {
    await access(packDir);
    const st = await stat(packDir);
    if (!st.isDirectory()) return failResult(packDir, 2, [{ code: 'ERR_NOT_DIRECTORY', message: 'packDir is not a directory' }]);
  } catch {
    return failResult(packDir, 2, [{ code: 'ERR_MISSING_PACK_DIR', message: `Proof pack directory not found: ${packDir}` }]);
  }

  const missing: AuditVerifyCheckIssue[] = [];
  for (const rel of REQUIRED_PACK_FILES) {
    if (!(await pathIsFile(path.join(packDir, rel)))) {
      missing.push({ code: 'ERR_MISSING_FILE', message: `Missing required proof pack file: ${rel}`, target: rel });
    }
  }
  if (missing.length > 0) return failResult(packDir, 2, missing);

  const issues: AuditVerifyCheckIssue[] = [];
  const [auditRaw, anchorRaw, receiptsRaw, edPem, mlPubB64, summaryJsonRaw, summaryMd, enHtml, arHtml] = await Promise.all([
    readFile(path.join(packDir, '.jflight/audit.jsonl'), 'utf8'),
    readFile(path.join(packDir, '.jflight/anchor-manifest.json'), 'utf8'),
    readFile(path.join(packDir, '.jflight/gate-receipts.json'), 'utf8'),
    readFile(path.join(packDir, '.jflight/keys/ed25519.pub.pem'), 'utf8'),
    readFile(path.join(packDir, '.jflight/keys/ml-dsa-65.pub.b64'), 'utf8'),
    readFile(path.join(packDir, 'summary.json'), 'utf8'),
    readFile(path.join(packDir, 'summary.md'), 'utf8'),
    readFile(path.join(packDir, 'proof-pack.en.html'), 'utf8'),
    readFile(path.join(packDir, 'proof-pack.ar.html'), 'utf8'),
  ]);

  await checkNoPrivateKeysInJflight(path.join(packDir, '.jflight'), issues);

  let edPubKeyObj;
  try {
    edPubKeyObj = createPublicKey(edPem);
    if (edPubKeyObj.asymmetricKeyType !== 'ed25519') {
      issues.push({ code: 'ERR_INVALID_ED25519_KEY', message: 'Public key is not ed25519', target: '.jflight/keys/ed25519.pub.pem' });
    }
  } catch {
    issues.push({ code: 'ERR_INVALID_ED25519_KEY', message: 'Invalid Ed25519 public key PEM', target: '.jflight/keys/ed25519.pub.pem' });
  }

  const mlPubBytes = decodeMlDsa65PublicKey(mlPubB64);
  if (mlPubBytes === null) {
    issues.push({
      code: 'ERR_INVALID_MLDSA65_PK',
      message: `ML-DSA-65 public key must decode to exact ${ML_DSA_65_PUBLIC_KEY_BYTES} bytes`,
      target: '.jflight/keys/ml-dsa-65.pub.b64',
    });
  }

  let anchorManifest: AuditAnchorManifest | undefined;
  try {
    anchorManifest = JSON.parse(anchorRaw) as AuditAnchorManifest;
  } catch {
    issues.push({ code: 'ERR_INVALID_ANCHOR_MANIFEST', message: 'Corrupt anchor-manifest.json', target: '.jflight/anchor-manifest.json' });
  }

  let entriesVerified = 0;
  if (anchorManifest) {
    const keyIds = verifyEnvelopePolicies(auditRaw, anchorManifest, issues);
    if (edPubKeyObj && mlPubBytes) {
      const edMap: Record<string, typeof edPubKeyObj> = {};
      const mlMap: Record<string, Uint8Array> = {};
      for (const kid of keyIds) {
        edMap[kid] = edPubKeyObj;
        mlMap[kid] = mlPubBytes;
      }
      const logRes = verifyAuditLogLines([{ source: '.jflight/audit.jsonl', content: auditRaw }], {
        ed25519PublicKeys: edMap,
        mlDsa65PublicKeys: mlMap,
        mlDsa65Verify: (msg, sig, pk) => verifyMlDsa65(pk, msg, sig),
        anchorManifest,
        verifyPiiClean: true,
        strictMonotonicTime: true,
      });
      entriesVerified = logRes.totalEntries;
      for (const iss of logRes.issues) {
        issues.push({ code: iss.code, message: iss.message, target: iss.source ?? '.jflight/audit.jsonl' });
      }
    }
  }

  let gateReceiptsVerified = 0;
  try {
    const bundle = JSON.parse(receiptsRaw) as GateReceiptBundleFile;
    gateReceiptsVerified = verifyReceiptsBundle(bundle, issues);
  } catch {
    issues.push({ code: 'ERR_INVALID_GATE_RECEIPTS', message: 'Corrupt gate-receipts.json', target: '.jflight/gate-receipts.json' });
  }

  try {
    const summaryObj = JSON.parse(summaryJsonRaw) as { anchorManifest?: AuditAnchorManifest; publicKeyBytes?: number; signatureBytes?: number };
    if (anchorManifest && summaryObj.anchorManifest?.tipEntrySha256 !== anchorManifest.tipEntrySha256) {
      issues.push({ code: 'ERR_SUMMARY_DIGEST_MISMATCH', message: 'summary.json tipEntrySha256 mismatches anchor manifest', target: 'summary.json' });
    }
    verifySummaryNdmoMetadata(summaryObj as Readonly<Record<string, unknown>>, issues);
  } catch {
    issues.push({ code: 'ERR_INVALID_SUMMARY_JSON', message: 'Corrupt summary.json', target: 'summary.json' });
  }

  const piiFindings = checkCleanSurfaces(
    [
      { target: '.jflight/audit.jsonl', content: auditRaw, surface: 'jsonl' },
      { target: '.jflight/gate-receipts.json', content: receiptsRaw, surface: 'json' },
      { target: 'summary.json', content: summaryJsonRaw, surface: 'json' },
      { target: 'summary.md', content: summaryMd, surface: 'json', banStatute: true },
      { target: 'proof-pack.en.html', content: enHtml, surface: 'json', banStatute: true },
      { target: 'proof-pack.ar.html', content: arHtml, surface: 'json', banStatute: true },
    ],
    issues,
  );

  if (issues.length > 0) {
    return failResult(packDir, 1, issues, { entriesVerified, gateReceiptsVerified, piiFindings });
  }
  return { ok: true, exitCode: 0, packDir, entriesVerified, gateReceiptsVerified, piiFindings: 0, issues: [] };
}
