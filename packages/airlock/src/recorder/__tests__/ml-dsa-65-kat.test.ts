// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, it } from 'node:test';
import {
  ShadowOverrideLogger,
  computeAuditEnvelopeEntrySha256,
  mlDsa65VerifyFromMu,
  mlDsa65VerifyInternal,
  signAuditEnvelopePreimage,
  signAuditEnvelopePreimageAsync,
  verifyAuditEnvelopeSignature,
  verifyAuditLogLines,
  verifyMlDsa65,
  type AuditAnchorManifest,
  type ShadowOverrideEntry,
  type SignedAuditEnvelopeV2,
} from '@j-tech-sa/decision-taac';
import {
  ML_DSA_65_MAX_CONTEXT_BYTES,
  ML_DSA_65_MU_BYTES,
  ML_DSA_65_PUBLIC_KEY_BYTES,
  ML_DSA_65_RND_BYTES,
  ML_DSA_65_SECRET_KEY_BYTES,
  ML_DSA_65_SEED_BYTES,
  ML_DSA_65_SIGNATURE_BYTES,
  ML_DSA_65_TR_BYTES,
  buildPureDomainMessage,
  createMlDsa65SignerAdapter,
  deriveMlDsa65PublicKey,
  generateMlDsa65KeyPair,
  generateMlDsa65KeyPairFromSeed,
  mlDsa65Sign,
  mlDsa65SignFromMu,
  mlDsa65SignInternal,
  type MlDsa65KeyGenOptions,
  type MlDsa65KeyPair,
  type MlDsa65SignOptions,
  type MlDsa65SignerAdapter,
  type MlDsa65SignerAdapterOptions,
} from '../index.js';

interface AcvpKeyGenTest {
  readonly tcId: number;
  readonly seed: string;
  readonly pk: string;
  readonly sk: string;
}

interface AcvpKeyGenGroup {
  readonly tgId: number;
  readonly testType: string;
  readonly parameterSet: string;
  readonly tests: readonly AcvpKeyGenTest[];
}

interface AcvpSigGenTest {
  readonly tcId: number;
  readonly message?: string;
  readonly mu?: string;
  readonly context?: string;
  readonly rnd?: string;
  readonly sk: string;
  readonly signature: string;
}

interface AcvpSigGenGroup {
  readonly tgId: number;
  readonly testType: string;
  readonly parameterSet: string;
  readonly deterministic: boolean;
  readonly signatureInterface: 'external' | 'internal';
  readonly preHash?: 'pure' | 'preHash';
  readonly externalMu?: boolean;
  readonly tests: readonly AcvpSigGenTest[];
}

interface AcvpSigVerTest {
  readonly tcId: number;
  readonly pk: string;
  readonly message?: string;
  readonly mu?: string;
  readonly context?: string;
  readonly signature: string;
  readonly testPassed: boolean;
}

interface AcvpSigVerGroup {
  readonly tgId: number;
  readonly testType: string;
  readonly parameterSet: string;
  readonly signatureInterface: 'external' | 'internal';
  readonly preHash?: 'pure' | 'preHash';
  readonly externalMu?: boolean;
  readonly tests: readonly AcvpSigVerTest[];
}

interface AcvpKatBundle {
  readonly schemaVersion: number;
  readonly source: string;
  readonly acvpRevision: string;
  readonly acvpCommit: string;
  readonly parameterSet: string;
  readonly publicKeyBytes: number;
  readonly secretKeyBytes: number;
  readonly signatureBytes: number;
  readonly counts: {
    readonly keyGen: number;
    readonly sigGen: number;
    readonly sigVer: number;
    readonly total: number;
  };
  readonly keyGen: readonly AcvpKeyGenGroup[];
  readonly sigGen: readonly AcvpSigGenGroup[];
  readonly sigVer: readonly AcvpSigVerGroup[];
}

interface WanGuardApi {
  readonly active: boolean;
  readonly getWanEgressBytes: () => number;
  readonly getBlockedAttempts: () => number;
}

function hexToBytes(hex: string): Uint8Array {
  const buf = Buffer.from(hex, 'hex');
  return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
}

function bytesEqualHex(actual: Uint8Array, expectedHex: string): boolean {
  return Buffer.from(actual.buffer, actual.byteOffset, actual.byteLength).equals(
    Buffer.from(expectedHex, 'hex'),
  );
}

function flipBit(bytes: Uint8Array, byteOffset: number, mask = 0x01): Uint8Array {
  const copy = new Uint8Array(bytes);
  copy[byteOffset] = (copy[byteOffset] ?? 0) ^ mask;
  return copy;
}

function flipHexChar(hex: string, index: number): string {
  const ch = hex[index] ?? '0';
  const replacement = ch.toLowerCase() === 'a' ? 'b' : 'a';
  return `${hex.slice(0, index)}${replacement}${hex.slice(index + 1)}`;
}

async function resolveAcvpKatPath(): Promise<string> {
  let cursor = import.meta.dirname;
  for (let depth = 0; depth < 8; depth += 1) {
    const candidate = path.join(cursor, 'tests', 'fixtures', 'acvp-fips204-ml-dsa-65-kat.json');
    try {
      await fs.access(candidate);
      return candidate;
    } catch {
      const parent = path.dirname(cursor);
      if (parent === cursor) break;
      cursor = parent;
    }
  }
  throw new Error('ERR_ACVP_KAT_NOT_FOUND: Could not locate tests/fixtures/acvp-fips204-ml-dsa-65-kat.json');
}

async function loadAcvpKatBundle(): Promise<AcvpKatBundle> {
  const katPath = await resolveAcvpKatPath();
  const raw = await fs.readFile(katPath, 'utf8');
  return JSON.parse(raw) as AcvpKatBundle;
}

const katBundlePromise = loadAcvpKatBundle();

describe('NIST FIPS 204 ACVP ML-DSA-65 KAT & Tamper/Downgrade Suite', () => {
  const tempDirs: string[] = [];

  afterEach(async () => {
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop()!;
      await fs.rm(dir, { recursive: true, force: true });
    }
  });

  it('Suite 1: Official NIST FIPS 204 ACVP KeyGen KATs (25/25) & secret-key integrity checks', async () => {
    const kat = await katBundlePromise;
    assert.equal(kat.schemaVersion, 1);
    assert.equal(kat.acvpRevision, 'FIPS204');
    assert.equal(kat.acvpCommit, 'c719d09');
    assert.equal(kat.parameterSet, 'ML-DSA-65');
    assert.equal(kat.publicKeyBytes, ML_DSA_65_PUBLIC_KEY_BYTES);
    assert.equal(kat.secretKeyBytes, ML_DSA_65_SECRET_KEY_BYTES);
    assert.equal(kat.signatureBytes, ML_DSA_65_SIGNATURE_BYTES);
    assert.deepEqual(kat.counts, { keyGen: 25, sigGen: 90, sigVer: 45, total: 160 });

    assert.equal(ML_DSA_65_PUBLIC_KEY_BYTES, 1952);
    assert.equal(ML_DSA_65_SECRET_KEY_BYTES, 4032);
    assert.equal(ML_DSA_65_SIGNATURE_BYTES, 3309);
    assert.equal(ML_DSA_65_SEED_BYTES, 32);
    assert.equal(ML_DSA_65_RND_BYTES, 32);
    assert.equal(ML_DSA_65_TR_BYTES, 64);
    assert.equal(ML_DSA_65_MU_BYTES, 64);
    assert.equal(ML_DSA_65_MAX_CONTEXT_BYTES, 255);

    let keyGenCount = 0;
    for (const group of kat.keyGen) {
      assert.equal(group.tgId, 2);
      for (const vec of group.tests) {
        keyGenCount += 1;
        const seed = hexToBytes(vec.seed);
        const kp: MlDsa65KeyPair = generateMlDsa65KeyPairFromSeed(seed);
        assert.equal(kp.publicKey.length, ML_DSA_65_PUBLIC_KEY_BYTES);
        assert.equal(kp.secretKey.length, ML_DSA_65_SECRET_KEY_BYTES);
        assert.equal(
          bytesEqualHex(kp.publicKey, vec.pk),
          true,
          `KeyGen pk mismatch at tcId=${vec.tcId}`,
        );
        assert.equal(
          bytesEqualHex(kp.secretKey, vec.sk),
          true,
          `KeyGen sk mismatch at tcId=${vec.tcId}`,
        );

        const derivedPk = deriveMlDsa65PublicKey(kp.secretKey);
        assert.equal(
          bytesEqualHex(derivedPk, vec.pk),
          true,
          `deriveMlDsa65PublicKey mismatch at tcId=${vec.tcId}`,
        );
      }
    }
    assert.equal(keyGenCount, 25);

    const sampleVec = kat.keyGen[0]?.tests[0];
    assert.ok(sampleVec !== undefined);
    const sampleKp = generateMlDsa65KeyPairFromSeed(hexToBytes(sampleVec.seed));

    // Flip 1 bit in tr (bytes 64..127) and in s1/s2/rho -> must fail ERR_MLDSA65_INVALID_SECRET_KEY
    const flippedTrSk = flipBit(sampleKp.secretKey, 64);
    assert.throws(() => deriveMlDsa65PublicKey(flippedTrSk), /ERR_MLDSA65_INVALID_SECRET_KEY/);

    const flippedRhoSk = flipBit(sampleKp.secretKey, 0);
    assert.throws(() => deriveMlDsa65PublicKey(flippedRhoSk), /ERR_MLDSA65_INVALID_SECRET_KEY/);

    const badNibbleSk = new Uint8Array(sampleKp.secretKey);
    badNibbleSk[128] = 0x99;
    assert.throws(() => deriveMlDsa65PublicKey(badNibbleSk), /ERR_MLDSA65_INVALID_SECRET_KEY/);

    assert.throws(
      () => generateMlDsa65KeyPairFromSeed(new Uint8Array(31)),
      /ERR_MLDSA65_INVALID_SEED_LENGTH/,
    );
    assert.throws(
      () => generateMlDsa65KeyPairFromSeed(new Uint8Array(33)),
      /ERR_MLDSA65_INVALID_SEED_LENGTH/,
    );
    assert.throws(
      () => deriveMlDsa65PublicKey(new Uint8Array(4031)),
      /ERR_MLDSA65_INVALID_SK_LENGTH/,
    );
    assert.throws(
      () => deriveMlDsa65PublicKey(new Uint8Array(4033)),
      /ERR_MLDSA65_INVALID_SK_LENGTH/,
    );

    const keyGenOpts: MlDsa65KeyGenOptions = {};
    const randomKp: MlDsa65KeyPair = generateMlDsa65KeyPair(keyGenOpts);
    assert.equal(randomKp.publicKey.length, ML_DSA_65_PUBLIC_KEY_BYTES);
    assert.equal(randomKp.secretKey.length, ML_DSA_65_SECRET_KEY_BYTES);
    assert.deepEqual(deriveMlDsa65PublicKey(randomKp.secretKey), randomKp.publicKey);
  });

  it('Suite 2: Official NIST FIPS 204 ACVP SigGen KATs (90/90 across all 6 non-prehash groups)', async () => {
    const kat = await katBundlePromise;
    const seenGroups = new Set<number>();
    let sigGenCount = 0;
    let sawZeroCtx = false;
    let sawMaxCtx = false;

    for (const group of kat.sigGen) {
      seenGroups.add(group.tgId);
      for (const vec of group.tests) {
        sigGenCount += 1;
        const sk = hexToBytes(vec.sk);
        let actualSig: Uint8Array;

        if (group.signatureInterface === 'external') {
          assert.equal(group.preHash, 'pure');
          assert.ok(vec.message !== undefined && vec.context !== undefined);
          const msg = hexToBytes(vec.message);
          const ctx = hexToBytes(vec.context);
          if (ctx.length === 0) sawZeroCtx = true;
          if (ctx.length === ML_DSA_65_MAX_CONTEXT_BYTES) sawMaxCtx = true;

          if (group.deterministic) {
            const signOpts: MlDsa65SignOptions = { context: ctx, deterministic: true };
            actualSig = mlDsa65Sign(sk, msg, signOpts);
          } else {
            assert.ok(vec.rnd !== undefined);
            actualSig = mlDsa65Sign(sk, msg, {
              context: ctx,
              deterministic: false,
              rnd: hexToBytes(vec.rnd),
            });
          }
        } else if (group.externalMu === true) {
          assert.ok(vec.mu !== undefined);
          const mu = hexToBytes(vec.mu);
          const rnd = group.deterministic
            ? new Uint8Array(ML_DSA_65_RND_BYTES)
            : hexToBytes(vec.rnd ?? '');
          assert.equal(rnd.length, ML_DSA_65_RND_BYTES);
          actualSig = mlDsa65SignFromMu(sk, mu, rnd);
        } else {
          assert.ok(vec.message !== undefined);
          const mPrime = hexToBytes(vec.message);
          const rnd = group.deterministic
            ? new Uint8Array(ML_DSA_65_RND_BYTES)
            : hexToBytes(vec.rnd ?? '');
          assert.equal(rnd.length, ML_DSA_65_RND_BYTES);
          actualSig = mlDsa65SignInternal(sk, mPrime, rnd);
        }

        assert.equal(actualSig.length, ML_DSA_65_SIGNATURE_BYTES);
        assert.equal(
          bytesEqualHex(actualSig, vec.signature),
          true,
          `SigGen mismatch at tgId=${group.tgId} tcId=${vec.tcId}`,
        );
      }
    }

    assert.equal(sigGenCount, 90);
    assert.deepEqual([...seenGroups].sort((a, b) => a - b), [3, 9, 10, 15, 21, 22]);
    assert.equal(sawZeroCtx, true);
    assert.equal(sawMaxCtx, true);
  });

  it('Suite 3: Official NIST FIPS 204 ACVP SigVer KATs (45/45 = 9 pass + 36 fail) against J-Decision verifiers', async () => {
    const kat = await katBundlePromise;
    const seenGroups = new Set<number>();
    let sigVerCount = 0;
    let passCount = 0;
    let failCount = 0;

    for (const group of kat.sigVer) {
      seenGroups.add(group.tgId);
      for (const vec of group.tests) {
        sigVerCount += 1;
        const pk = hexToBytes(vec.pk);
        const sig = hexToBytes(vec.signature);
        let verified: boolean;

        if (group.signatureInterface === 'external') {
          assert.equal(group.preHash, 'pure');
          assert.ok(vec.message !== undefined && vec.context !== undefined);
          verified = verifyMlDsa65(pk, hexToBytes(vec.message), sig, {
            context: hexToBytes(vec.context),
          });
        } else if (group.externalMu === true) {
          assert.ok(vec.mu !== undefined);
          verified = mlDsa65VerifyFromMu(pk, hexToBytes(vec.mu), sig);
        } else {
          assert.ok(vec.message !== undefined);
          verified = mlDsa65VerifyInternal(pk, hexToBytes(vec.message), sig);
        }

        assert.equal(
          verified,
          vec.testPassed,
          `SigVer parity mismatch at tgId=${group.tgId} tcId=${vec.tcId}`,
        );
        if (verified) passCount += 1;
        else failCount += 1;
      }
    }

    assert.equal(sigVerCount, 45);
    assert.equal(passCount, 9);
    assert.equal(failCount, 36);
    assert.deepEqual([...seenGroups].sort((a, b) => a - b), [3, 9, 10]);
  });

  it('Suite 4: createMlDsa65SignerAdapter(), J-Decision v1.1.0 sync/async parity, context separation, customSignFn, destroy() & WAN guard', async () => {
    const seed = new Uint8Array(32).map((_, idx) => (idx * 7 + 3) & 0xff);
    const msg = new TextEncoder().encode('j-airlock-phase-a3-ml-dsa-65-adapter-check');

    // 1. Hedged default generates two distinct valid 3,309 B signatures
    const adapterOpts: MlDsa65SignerAdapterOptions = { seed };
    const hedged: MlDsa65SignerAdapter = createMlDsa65SignerAdapter(adapterOpts);
    assert.equal(hedged.algorithm, 'ML-DSA-65');
    assert.equal(hedged.provider, 'pure-ts-fips204');
    assert.equal(hedged.publicKeyBytes, ML_DSA_65_PUBLIC_KEY_BYTES);
    assert.equal(hedged.signatureBytes, ML_DSA_65_SIGNATURE_BYTES);

    const pkCopy = hedged.publicKey;
    assert.equal(pkCopy.length, ML_DSA_65_PUBLIC_KEY_BYTES);
    pkCopy[0] = (pkCopy[0] ?? 0) ^ 0xff;
    assert.notEqual(hedged.publicKey[0], pkCopy[0]);

    const hSig1 = hedged.sign(msg) as Uint8Array;
    const hSig2 = hedged.sign(msg) as Uint8Array;
    assert.equal(hSig1.length, ML_DSA_65_SIGNATURE_BYTES);
    assert.equal(hSig2.length, ML_DSA_65_SIGNATURE_BYTES);
    assert.equal(Buffer.from(hSig1).equals(Buffer.from(hSig2)), false);
    assert.equal(verifyMlDsa65(hedged.publicKey, msg, hSig1), true);
    assert.equal(verifyMlDsa65(hedged.publicKey, msg, hSig2), true);

    // 2. Deterministic { seed, deterministic: true } sync === async parity over J-Decision v1.1.0
    const det = createMlDsa65SignerAdapter({ seed, deterministic: true });
    const edKp = generateKeyPairSync('ed25519');
    const edPrivPem = edKp.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    const edPubPem = edKp.publicKey.export({ type: 'spki', format: 'pem' }).toString();

    const payload = {
      timestampIso: '2026-12-17T12:00:00.000Z',
      requestSha256: 'a'.repeat(64),
      questionId: 'q_adapter_parity',
      modelTopOption: 'deny',
      humanSelectedOption: 'deny',
      language: 'en' as const,
      domain: 'operations',
      contextSnippet: 'Deterministic hybrid signing parity verification',
      eventKind: 'verdict_audit' as const,
    };
    const entrySha256 = computeAuditEnvelopeEntrySha256({
      schemaVersion: 2,
      chainId: 'airlock-adapter-parity',
      seq: 1,
      prevEntryHash: '0'.repeat(64),
      keyId: 'pq-det-1',
      sigAlg: 'ed25519+ml-dsa-65',
      payload,
    });
    const signingConfig = {
      keyId: 'pq-det-1',
      sigAlg: 'ed25519+ml-dsa-65' as const,
      key: edPrivPem,
      mlDsa65Sign: det.sign,
    };
    const syncSig = signAuditEnvelopePreimage(
      { chainId: 'airlock-adapter-parity', seq: 1, entrySha256 },
      signingConfig,
    );
    const asyncSig = await signAuditEnvelopePreimageAsync(
      { chainId: 'airlock-adapter-parity', seq: 1, entrySha256 },
      signingConfig,
    );
    assert.equal(syncSig, asyncSig);

    const envelope: SignedAuditEnvelopeV2 = {
      schemaVersion: 2,
      chainId: 'airlock-adapter-parity',
      seq: 1,
      prevEntryHash: '0'.repeat(64),
      entrySha256,
      keyId: 'pq-det-1',
      sigAlg: 'ed25519+ml-dsa-65',
      signature: syncSig,
      payload,
    };
    assert.equal(
      verifyAuditEnvelopeSignature(envelope, {
        ed25519PublicKey: edPubPem,
        mlDsa65PublicKey: det.publicKey,
      }),
      true,
    );

    // 3. Context separation + pure domain prefix + 256-byte context rejection
    const emptyDom = buildPureDomainMessage(new Uint8Array([0xaa, 0xbb]));
    assert.deepEqual(emptyDom, new Uint8Array([0x00, 0x00, 0xaa, 0xbb]));
    const ctxDom = buildPureDomainMessage(new Uint8Array([0xaa]), 'ab');
    assert.deepEqual(ctxDom, new Uint8Array([0x00, 0x02, 0x61, 0x62, 0xaa]));

    const ctxAdapter = createMlDsa65SignerAdapter({ seed, context: 'airlock-proof-v1' });
    const ctxSig = ctxAdapter.sign(msg) as Uint8Array;
    assert.equal(ctxAdapter.verify(msg, ctxSig), true);
    assert.equal(
      verifyMlDsa65(ctxAdapter.publicKey, msg, ctxSig, { context: 'airlock-proof-v1' }),
      true,
    );
    assert.equal(verifyMlDsa65(ctxAdapter.publicKey, msg, ctxSig), false);
    assert.equal(
      verifyMlDsa65(ctxAdapter.publicKey, msg, ctxSig, { context: 'wrong-context' }),
      false,
    );

    const oversizedCtx = new Uint8Array(256).fill(0x41);
    assert.throws(() => buildPureDomainMessage(msg, oversizedCtx), /ERR_MLDSA65_CONTEXT_TOO_LONG/);
    assert.throws(
      () => mlDsa65Sign(generateMlDsa65KeyPairFromSeed(seed).secretKey, msg, { context: oversizedCtx }),
      /ERR_MLDSA65_CONTEXT_TOO_LONG/,
    );
    assert.throws(() => {
      const badCtxAdapter = createMlDsa65SignerAdapter({ seed, context: oversizedCtx });
      badCtxAdapter.sign(msg);
    }, /ERR_MLDSA65_CONTEXT_TOO_LONG/);

    // 4. Mismatched keypair rejected
    const baseKp = generateMlDsa65KeyPairFromSeed(seed);
    assert.throws(
      () =>
        createMlDsa65SignerAdapter({
          secretKey: baseKp.secretKey,
          publicKey: flipBit(baseKp.publicKey, 10),
        }),
      /ERR_MLDSA65_KEYPAIR_MISMATCH/,
    );

    // 5. Pluggable customSignFn validation (3,309 B succeeds, wrong length fails)
    const customOk = createMlDsa65SignerAdapter({
      provider: 'custom',
      publicKey: baseKp.publicKey,
      customSignFn: (m) => mlDsa65Sign(baseKp.secretKey, m, { deterministic: true }),
    });
    assert.equal(customOk.provider, 'custom');
    const customSig = customOk.sign(msg) as Uint8Array;
    assert.equal(customSig.length, ML_DSA_65_SIGNATURE_BYTES);
    assert.equal(customOk.verify(msg, customSig), true);

    const customShort = createMlDsa65SignerAdapter({
      provider: 'custom',
      publicKey: baseKp.publicKey,
      customSignFn: () => new Uint8Array(3308),
    });
    assert.throws(() => customShort.sign(msg), /ERR_MLDSA65_INVALID_SIGNATURE_LENGTH/);

    const customLong = createMlDsa65SignerAdapter({
      provider: 'custom',
      publicKey: baseKp.publicKey,
      customSignFn: () => new Uint8Array(3310),
    });
    assert.throws(() => customLong.sign(msg), /ERR_MLDSA65_INVALID_SIGNATURE_LENGTH/);

    // 6. destroy() zeroizes secret key and disables subsequent sign() calls
    hedged.destroy();
    assert.throws(() => hedged.sign(msg), /ERR_MLDSA65_SIGNER_DESTROYED/);

    // 7. WAN egress guard verification
    const wanGuard = (globalThis as { __JAIRLOCK_WAN_GUARD__?: WanGuardApi })
      .__JAIRLOCK_WAN_GUARD__;
    assert.ok(wanGuard !== undefined, 'Expected wan-egress-guard to be active');
    assert.equal(wanGuard.active, true);
    assert.equal(wanGuard.getWanEgressBytes(), 0);
    assert.equal(wanGuard.getBlockedAttempts(), 0);
  });

  it('Suite 5: 1-bit tamper, truncation, prefix/suffix deletion, key rotation & sigAlg downgrade rejection over ShadowOverrideLogger', async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'j-airlock-a3-pq-'));
    tempDirs.push(dir);

    const edKp = generateKeyPairSync('ed25519');
    const edPrivPem = edKp.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    const edPubPem = edKp.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const seed = new Uint8Array(32).map((_, idx) => (idx + 17) & 0xff);
    const signer = createMlDsa65SignerAdapter({ seed, deterministic: true });

    const logPath = path.join(dir, 'audit.jsonl');
    const logger = new ShadowOverrideLogger({
      filePath: logPath,
      mode: 'reject',
      hashSalt: 'v1:airlock-a3-tamper-test-salt-0123456789abcdef',
      chainId: 'airlock-pq-chain',
      signingKey: {
        keyId: 'hyb1',
        sigAlg: 'ed25519+ml-dsa-65',
        key: edPrivPem,
        mlDsa65Sign: signer.sign,
      },
      podName: 'airlock-test-pod',
    });

    for (let i = 1; i <= 3; i += 1) {
      await logger.append({
        timestampIso: `2026-12-17T10:00:0${i}.000Z`,
        requestSha256: String(i).repeat(64),
        questionId: `q_gate_${i}`,
        modelTopOption: 'stepUp',
        humanSelectedOption: 'deny',
        language: 'en',
        domain: 'operations',
        contextSnippet: `Authorized pii_ref:0123456789abcdef decision trace ${i}`,
        eventKind: 'verdict_audit',
      });
    }

    const anchor: AuditAnchorManifest | undefined = logger.getAnchorManifest();
    assert.ok(anchor !== undefined);
    assert.equal(anchor.startSeq, 1);
    assert.equal(anchor.endSeq, 3);
    assert.equal(anchor.tipSigAlg, 'ed25519+ml-dsa-65');

    const logContent = await fs.readFile(logPath, 'utf8');
    const lines = logContent.trimEnd().split('\n');
    assert.equal(lines.length, 3);

    // 1. Verify valid chain with Uint8Array, base64, and hex ML-DSA-65 public keys
    const pkBytes = signer.publicKey;
    const pkBase64 = Buffer.from(pkBytes).toString('base64');
    const pkHex = Buffer.from(pkBytes).toString('hex');
    for (const mlKeyRepr of [pkBytes, pkBase64, pkHex]) {
      const okRes = verifyAuditLogLines([{ source: 'audit.jsonl', content: logContent }], {
        ed25519PublicKeys: { hyb1: edPubPem },
        mlDsa65PublicKeys: { hyb1: mlKeyRepr },
        anchorManifest: anchor,
        verifyPiiClean: true,
        strictMonotonicTime: true,
      });
      assert.equal(okRes.ok, true);
      assert.equal(okRes.totalEntries, 3);
      assert.equal(okRes.issues.length, 0);
    }

    // 2. Flip 1 bit in audit.jsonl payload & entrySha256 -> 100% rejected
    const parsedEnvs = lines.map((line) => JSON.parse(line) as SignedAuditEnvelopeV2);
    const payloadTamperedEnv: SignedAuditEnvelopeV2 = {
      ...parsedEnvs[1]!,
      payload: {
        ...(parsedEnvs[1]!.payload as ShadowOverrideEntry),
        contextSnippet: 'Authorized pii_ref:0123456789abcdef decision trace 9',
      },
    };
    const payloadTamperLines = [lines[0]!, JSON.stringify(payloadTamperedEnv), lines[2]!];
    const payloadTamperRes = verifyAuditLogLines(
      [{ source: 'audit.jsonl', content: `${payloadTamperLines.join('\n')}\n` }],
      {
        ed25519PublicKeys: { hyb1: edPubPem },
        mlDsa65PublicKeys: { hyb1: pkBytes },
        anchorManifest: anchor,
      },
    );
    assert.equal(payloadTamperRes.ok, false);
    assert.ok(payloadTamperRes.issues.some((iss) => iss.code === 'ENTRY_HASH_MISMATCH'));

    const hashTamperedEnv: SignedAuditEnvelopeV2 = {
      ...parsedEnvs[0]!,
      entrySha256: flipHexChar(parsedEnvs[0]!.entrySha256, 0),
    };
    const hashTamperLines = [JSON.stringify(hashTamperedEnv), lines[1]!, lines[2]!];
    const hashTamperRes = verifyAuditLogLines(
      [{ source: 'audit.jsonl', content: `${hashTamperLines.join('\n')}\n` }],
      {
        ed25519PublicKeys: { hyb1: edPubPem },
        mlDsa65PublicKeys: { hyb1: pkBytes },
        anchorManifest: anchor,
      },
    );
    assert.equal(hashTamperRes.ok, false);

    // 3. Flip 1 bit in 3,309 B ML-DSA-65 signature at offsets [0, 47, 48, 1500, 3248, 3308]
    const directMsg = new TextEncoder().encode('ml-dsa-65-signature-bit-flip-target');
    const directSig = signer.sign(directMsg) as Uint8Array;
    const wireParts = parsedEnvs[0]!.signature.split('.');
    assert.equal(wireParts.length, 4);
    const baseMlSig = new Uint8Array(Buffer.from(wireParts[3]!, 'base64'));
    assert.equal(baseMlSig.length, ML_DSA_65_SIGNATURE_BYTES);

    for (const sigOffset of [0, 47, 48, 1500, 3248, 3308]) {
      assert.equal(
        verifyMlDsa65(pkBytes, directMsg, flipBit(directSig, sigOffset)),
        false,
        `verifyMlDsa65 must reject 1-bit signature flip at offset ${sigOffset}`,
      );

      const badMlSig = flipBit(baseMlSig, sigOffset);
      const tamperedWire = `ed25519.${wireParts[1]!}.mldsa65.${Buffer.from(badMlSig).toString('base64')}`;
      const sigTamperedEnv: SignedAuditEnvelopeV2 = {
        ...parsedEnvs[0]!,
        signature: tamperedWire,
      };
      const sigTamperRes = verifyAuditLogLines(
        [
          {
            source: 'audit.jsonl',
            content: `${[JSON.stringify(sigTamperedEnv), lines[1]!, lines[2]!].join('\n')}\n`,
          },
        ],
        {
          ed25519PublicKeys: { hyb1: edPubPem },
          mlDsa65PublicKeys: { hyb1: pkBytes },
          anchorManifest: anchor,
        },
      );
      assert.equal(
        sigTamperRes.ok,
        false,
        `verifyAuditLogLines must reject 1-bit signature flip at offset ${sigOffset}`,
      );
      assert.ok(sigTamperRes.issues.some((iss) => iss.code === 'INVALID_SIGNATURE'));
    }

    // 4. Flip 1 bit in 1,952 B ML-DSA-65 public key at offsets [0, 31, 32, 1000, 1951]
    for (const pkOffset of [0, 31, 32, 1000, 1951]) {
      const badPk = flipBit(pkBytes, pkOffset);
      assert.equal(
        verifyMlDsa65(badPk, directMsg, directSig),
        false,
        `verifyMlDsa65 must reject 1-bit pk flip at offset ${pkOffset}`,
      );
      const pkTamperRes = verifyAuditLogLines([{ source: 'audit.jsonl', content: logContent }], {
        ed25519PublicKeys: { hyb1: edPubPem },
        mlDsa65PublicKeys: { hyb1: badPk },
        anchorManifest: anchor,
      });
      assert.equal(
        pkTamperRes.ok,
        false,
        `verifyAuditLogLines must reject 1-bit pk flip at offset ${pkOffset}`,
      );
      assert.ok(pkTamperRes.issues.some((iss) => iss.code === 'INVALID_SIGNATURE'));
    }

    // 5. Truncated/extended keys (0 B, 1951 B, 1953 B) and signatures (0 B, 3308 B, 3310 B)
    const directMu = new Uint8Array(ML_DSA_65_MU_BYTES);
    const directMPrime = buildPureDomainMessage(directMsg);
    for (const badKeyLen of [0, 1951, 1953]) {
      const badPk = new Uint8Array(badKeyLen);
      assert.equal(verifyMlDsa65(badPk, directMsg, directSig), false);
      assert.equal(mlDsa65VerifyFromMu(badPk, directMu, directSig), false);
      assert.equal(mlDsa65VerifyInternal(badPk, directMPrime, directSig), false);

      const badLenPkRes = verifyAuditLogLines([{ source: 'audit.jsonl', content: logContent }], {
        ed25519PublicKeys: { hyb1: edPubPem },
        mlDsa65PublicKeys: { hyb1: badPk },
        anchorManifest: anchor,
      });
      assert.equal(badLenPkRes.ok, false);
    }

    for (const badSigLen of [0, 3308, 3310]) {
      const badSig = new Uint8Array(badSigLen);
      assert.equal(verifyMlDsa65(pkBytes, directMsg, badSig), false);
      assert.equal(mlDsa65VerifyFromMu(pkBytes, directMu, badSig), false);
      assert.equal(mlDsa65VerifyInternal(pkBytes, directMPrime, badSig), false);

      const badWire = `ed25519.${wireParts[1]!}.mldsa65.${Buffer.from(badSig).toString('base64')}`;
      const badSigEnv: SignedAuditEnvelopeV2 = {
        ...parsedEnvs[0]!,
        signature: badWire,
      };
      const badLenSigRes = verifyAuditLogLines(
        [
          {
            source: 'audit.jsonl',
            content: `${[JSON.stringify(badSigEnv), lines[1]!, lines[2]!].join('\n')}\n`,
          },
        ],
        {
          ed25519PublicKeys: { hyb1: edPubPem },
          mlDsa65PublicKeys: { hyb1: pkBytes },
          anchorManifest: anchor,
        },
      );
      assert.equal(badLenSigRes.ok, false);
    }

    // 6. Prefix truncation (deleted first envelope) & suffix truncation (deleted last envelope)
    const prefixTruncRes = verifyAuditLogLines(
      [{ source: 'audit.jsonl', content: `${lines.slice(1).join('\n')}\n` }],
      {
        ed25519PublicKeys: { hyb1: edPubPem },
        mlDsa65PublicKeys: { hyb1: pkBytes },
        anchorManifest: anchor,
      },
    );
    assert.equal(prefixTruncRes.ok, false);
    assert.ok(prefixTruncRes.issues.some((iss) => iss.code === 'PREFIX_TRUNCATION'));

    const suffixTruncRes = verifyAuditLogLines(
      [{ source: 'audit.jsonl', content: `${lines.slice(0, 2).join('\n')}\n` }],
      {
        ed25519PublicKeys: { hyb1: edPubPem },
        mlDsa65PublicKeys: { hyb1: pkBytes },
        anchorManifest: anchor,
      },
    );
    assert.equal(suffixTruncRes.ok, false);
    assert.ok(suffixTruncRes.issues.some((iss) => iss.code === 'SUFFIX_TRUNCATION'));

    // 7. 'ed25519+ml-dsa-65' -> 'ed25519' downgrade for PQ-enrolled keyId -> rejected
    const downgradedPayload = parsedEnvs[0]!.payload;
    const downgradedHash = computeAuditEnvelopeEntrySha256({
      schemaVersion: 2,
      chainId: 'airlock-downgrade',
      seq: 1,
      prevEntryHash: '0'.repeat(64),
      keyId: 'hyb1',
      sigAlg: 'ed25519',
      payload: downgradedPayload,
    });
    const downgradedSig = signAuditEnvelopePreimage(
      { chainId: 'airlock-downgrade', seq: 1, entrySha256: downgradedHash },
      { keyId: 'hyb1', sigAlg: 'ed25519', key: edPrivPem },
    );
    const downgradedEnv: SignedAuditEnvelopeV2 = {
      schemaVersion: 2,
      chainId: 'airlock-downgrade',
      seq: 1,
      prevEntryHash: '0'.repeat(64),
      entrySha256: downgradedHash,
      keyId: 'hyb1',
      sigAlg: 'ed25519',
      signature: downgradedSig,
      payload: downgradedPayload,
    };
    const downgradeRes = verifyAuditLogLines(
      [{ source: 'downgrade.jsonl', content: `${JSON.stringify(downgradedEnv)}\n` }],
      {
        ed25519PublicKeys: { hyb1: edPubPem },
        mlDsa65PublicKeys: { hyb1: pkBytes },
      },
    );
    assert.equal(downgradeRes.ok, false);
    assert.ok(
      downgradeRes.issues.some(
        (iss) => iss.code === 'INVALID_SIGNATURE' && /Algorithm downgrade rejected/i.test(iss.message),
      ),
    );

    // 8. Omitted mlDsa65PublicKeys for hybrid chain -> rejected (UNKNOWN_KEY_ID)
    const missingMlKeyRes = verifyAuditLogLines(
      [{ source: 'audit.jsonl', content: logContent }],
      {
        ed25519PublicKeys: { hyb1: edPubPem },
        anchorManifest: anchor,
      },
    );
    assert.equal(missingMlKeyRes.ok, false);
    assert.ok(missingMlKeyRes.issues.some((iss) => iss.code === 'UNKNOWN_KEY_ID'));

    // 9. Pre-PQ 'ed25519' -> rotateSigningKey ('chain_key_rotation') -> hybrid 'ed25519+ml-dsa-65'
    const prePqEd = generateKeyPairSync('ed25519');
    const prePqEdPriv = prePqEd.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    const prePqEdPub = prePqEd.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const rotLogPath = path.join(dir, 'rotated.jsonl');
    const rotLogger = new ShadowOverrideLogger({
      filePath: rotLogPath,
      mode: 'reject',
      hashSalt: 'v1:airlock-a3-rotation-test-salt-0123456789abcdef',
      chainId: 'airlock-rot-chain',
      signingKey: { keyId: 'k1', sigAlg: 'ed25519', key: prePqEdPriv },
      podName: 'airlock-rot-pod',
    });
    await rotLogger.append({
      timestampIso: '2026-01-01T00:00:01.000Z',
      requestSha256: 'e'.repeat(64),
      questionId: 'q_pre_pq',
      modelTopOption: 'allow',
      humanSelectedOption: 'allow',
      language: 'en',
      domain: 'operations',
      contextSnippet: 'Pre-PQ audit envelope before rotation',
      eventKind: 'verdict_audit',
    });
    await rotLogger.rotateSigningKey(
      {
        keyId: 'hyb1',
        sigAlg: 'ed25519+ml-dsa-65',
        key: edPrivPem,
        mlDsa65Sign: signer.sign,
      },
      'enable_hybrid_pq',
    );
    await rotLogger.append({
      requestSha256: 'f'.repeat(64),
      questionId: 'q_post_pq',
      modelTopOption: 'deny',
      humanSelectedOption: 'deny',
      language: 'en',
      domain: 'operations',
      contextSnippet: 'Hybrid PQ audit envelope after rotation',
      eventKind: 'verdict_audit',
    });

    const rotContent = await fs.readFile(rotLogPath, 'utf8');
    const rotAnchor = rotLogger.getAnchorManifest();
    assert.ok(rotAnchor !== undefined);
    const rotRes = verifyAuditLogLines([{ source: 'rotated.jsonl', content: rotContent }], {
      ed25519PublicKeys: { k1: prePqEdPub, hyb1: edPubPem },
      mlDsa65PublicKeys: { hyb1: pkBytes },
      anchorManifest: rotAnchor,
      verifyPiiClean: true,
      strictMonotonicTime: true,
    });
    assert.equal(rotRes.ok, true);
    assert.equal(rotRes.totalEntries, 3);
    assert.equal(rotRes.chains[0]?.keyRotations, 1);
    assert.equal(rotRes.issues.length, 0);
  });
});
