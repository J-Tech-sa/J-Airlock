// SPDX-License-Identifier: Apache-2.0
import { cp, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { verifySovereignProofPack, type AuditVerifyExitCode } from './audit-verify.js';

export type TamperVectorId =
  | 'one_bit_audit_jsonl'
  | 'one_bit_mldsa65_sig'
  | 'one_bit_mldsa65_pk'
  | 'truncated_key_and_sig'
  | 'deleted_first_and_last_envelope'
  | 'downgrade_ed25519_only';

export interface TamperVectorOutcome {
  readonly id: TamperVectorId;
  readonly exitCode: AuditVerifyExitCode;
  readonly rejected: boolean;
  readonly details: string;
}

export interface TamperSelfTestReport {
  readonly ok: boolean;
  readonly totalVectors: 6;
  readonly passedVectors: number;
  readonly vectors: readonly TamperVectorOutcome[];
}

async function withPackClone<T>(packDir: string, fn: (cloneDir: string) => Promise<T>): Promise<T> {
  const tmpBase = await mkdtemp(path.join(os.tmpdir(), 'j-airlock-tamper-'));
  const cloneDir = path.join(tmpBase, 'pack');
  try {
    await cp(packDir, cloneDir, { recursive: true });
    return await fn(cloneDir);
  } finally {
    await rm(tmpBase, { recursive: true, force: true });
  }
}

function flipFirstByteBase64(b64: string): string {
  const buf = Buffer.from(b64.trim(), 'base64');
  buf[0] = (buf[0] ?? 0) ^ 0x01;
  return buf.toString('base64');
}

function getAuditLines(raw: string): string[] {
  return raw.split(/\r?\n/).filter((l) => l.trim().length > 0);
}

async function testOneBitAuditJsonl(packDir: string): Promise<TamperVectorOutcome> {
  return withPackClone(packDir, async (clone) => {
    const auditPath = path.join(clone, '.jflight/audit.jsonl');
    const lines = getAuditLines(await readFile(auditPath, 'utf8'));
    const env = JSON.parse(lines[0]!) as { payload: { domain: string } };
    const origDomain = env.payload.domain;
    const chCode = origDomain.charCodeAt(0) ^ 0x01;
    env.payload.domain = String.fromCharCode(chCode) + origDomain.slice(1);
    lines[0] = JSON.stringify(env);
    await writeFile(auditPath, `${lines.join('\n')}\n`, 'utf8');
    const res = await verifySovereignProofPack(clone);
    return {
      id: 'one_bit_audit_jsonl',
      exitCode: res.exitCode,
      rejected: res.exitCode === 1,
      details: res.issues.map((i) => i.code).join(','),
    };
  });
}

async function testOneBitMlDsaSig(packDir: string): Promise<TamperVectorOutcome> {
  return withPackClone(packDir, async (clone) => {
    const auditPath = path.join(clone, '.jflight/audit.jsonl');
    const lines = getAuditLines(await readFile(auditPath, 'utf8'));
    const env = JSON.parse(lines[0]!) as { signature: string };
    const parts = env.signature.split('.');
    if (parts.length !== 4 || parts[2] !== 'mldsa65') {
      throw new Error('Expected ed25519.<sig>.mldsa65.<sig> hybrid wire signature');
    }
    parts[3] = flipFirstByteBase64(parts[3]!);
    env.signature = parts.join('.');
    lines[0] = JSON.stringify(env);
    await writeFile(auditPath, `${lines.join('\n')}\n`, 'utf8');
    const res = await verifySovereignProofPack(clone);
    return {
      id: 'one_bit_mldsa65_sig',
      exitCode: res.exitCode,
      rejected: res.exitCode === 1,
      details: res.issues.map((i) => i.code).join(','),
    };
  });
}

async function testOneBitMlDsaPk(packDir: string): Promise<TamperVectorOutcome> {
  return withPackClone(packDir, async (clone) => {
    const pkPath = path.join(clone, '.jflight/keys/ml-dsa-65.pub.b64');
    const raw = await readFile(pkPath, 'utf8');
    await writeFile(pkPath, `${flipFirstByteBase64(raw)}\n`, 'utf8');
    const res = await verifySovereignProofPack(clone);
    return {
      id: 'one_bit_mldsa65_pk',
      exitCode: res.exitCode,
      rejected: res.exitCode === 1,
      details: res.issues.map((i) => i.code).join(','),
    };
  });
}

async function testTruncatedKeyAndSig(packDir: string): Promise<TamperVectorOutcome> {
  const keyRes = await withPackClone(packDir, async (clone) => {
    const pkPath = path.join(clone, '.jflight/keys/ml-dsa-65.pub.b64');
    const raw = (await readFile(pkPath, 'utf8')).trim();
    const buf = Buffer.from(raw, 'base64').subarray(0, 1024);
    await writeFile(pkPath, `${buf.toString('base64')}\n`, 'utf8');
    return verifySovereignProofPack(clone);
  });

  const sigRes = await withPackClone(packDir, async (clone) => {
    const auditPath = path.join(clone, '.jflight/audit.jsonl');
    const lines = getAuditLines(await readFile(auditPath, 'utf8'));
    const env = JSON.parse(lines[0]!) as { signature: string };
    const parts = env.signature.split('.');
    const sigBuf = Buffer.from(parts[3]!, 'base64').subarray(0, 1600);
    parts[3] = sigBuf.toString('base64');
    env.signature = parts.join('.');
    lines[0] = JSON.stringify(env);
    await writeFile(auditPath, `${lines.join('\n')}\n`, 'utf8');
    return verifySovereignProofPack(clone);
  });

  const rejected = keyRes.exitCode === 1 && sigRes.exitCode === 1;
  return {
    id: 'truncated_key_and_sig',
    exitCode: rejected ? 1 : 0,
    rejected,
    details: `key=${keyRes.exitCode}:${keyRes.issues.map((i) => i.code).join(',')}|sig=${sigRes.exitCode}:${sigRes.issues.map((i) => i.code).join(',')}`,
  };
}

async function testDeletedEnvelopes(packDir: string): Promise<TamperVectorOutcome> {
  const delFirst = await withPackClone(packDir, async (clone) => {
    const auditPath = path.join(clone, '.jflight/audit.jsonl');
    const lines = getAuditLines(await readFile(auditPath, 'utf8'));
    await writeFile(auditPath, `${lines.slice(1).join('\n')}\n`, 'utf8');
    return verifySovereignProofPack(clone);
  });

  const delLast = await withPackClone(packDir, async (clone) => {
    const auditPath = path.join(clone, '.jflight/audit.jsonl');
    const lines = getAuditLines(await readFile(auditPath, 'utf8'));
    await writeFile(auditPath, `${lines.slice(0, -1).join('\n')}\n`, 'utf8');
    return verifySovereignProofPack(clone);
  });

  const rejected = delFirst.exitCode === 1 && delLast.exitCode === 1;
  return {
    id: 'deleted_first_and_last_envelope',
    exitCode: rejected ? 1 : 0,
    rejected,
    details: `first=${delFirst.exitCode}:${delFirst.issues.map((i) => i.code).join(',')}|last=${delLast.exitCode}:${delLast.issues.map((i) => i.code).join(',')}`,
  };
}

async function testDowngradeEd25519Only(packDir: string): Promise<TamperVectorOutcome> {
  return withPackClone(packDir, async (clone) => {
    const auditPath = path.join(clone, '.jflight/audit.jsonl');
    const lines = getAuditLines(await readFile(auditPath, 'utf8'));
    const env = JSON.parse(lines[0]!) as { sigAlg: string; signature: string };
    const parts = env.signature.split('.');
    env.sigAlg = 'ed25519';
    env.signature = parts[1] ?? env.signature;
    lines[0] = JSON.stringify(env);
    await writeFile(auditPath, `${lines.join('\n')}\n`, 'utf8');
    const res = await verifySovereignProofPack(clone);
    return {
      id: 'downgrade_ed25519_only',
      exitCode: res.exitCode,
      rejected: res.exitCode === 1,
      details: res.issues.map((i) => i.code).join(','),
    };
  });
}

export async function runOneBitTamperSelfTest(packDir: string): Promise<TamperSelfTestReport> {
  const baseline = await verifySovereignProofPack(packDir);
  if (baseline.exitCode !== 0) {
    throw new Error(`ERR_TAMPER_SELFTEST_BASELINE: Proof pack baseline failed verification (exitCode=${baseline.exitCode})`);
  }
  const vectors = await Promise.all([
    testOneBitAuditJsonl(packDir),
    testOneBitMlDsaSig(packDir),
    testOneBitMlDsaPk(packDir),
    testTruncatedKeyAndSig(packDir),
    testDeletedEnvelopes(packDir),
    testDowngradeEd25519Only(packDir),
  ]);
  const passedVectors = vectors.filter((v) => v.rejected).length;
  return {
    ok: passedVectors === 6,
    totalVectors: 6,
    passedVectors,
    vectors,
  };
}
