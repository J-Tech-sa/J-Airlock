// SPDX-License-Identifier: Apache-2.0
/**
 * NIST FIPS 204 Algorithm 6 (`ML-DSA.KeyGen_internal`) and public-key derivation
 * for ML-DSA-65 (pk = 1,952 B, sk = 4,032 B).
 */

import crypto from 'node:crypto';
import {
  ETA,
  K,
  L,
  ML_DSA_65_PUBLIC_KEY_BYTES,
  ML_DSA_65_SECRET_KEY_BYTES,
  ML_DSA_65_SEED_BYTES,
  ML_DSA_65_TR_BYTES,
  N,
  TWO_D_HALF,
  addPoly,
  centerModQ,
  expandA,
  expandS,
  matVecMulNtt,
  modQ,
  ntt,
  packBits,
  power2Round,
  shake256,
  unpackBits,
  zeroizeBytes,
} from './ml-dsa-65-primitives.js';

export interface MlDsa65KeyPair {
  readonly publicKey: Uint8Array;
  readonly secretKey: Uint8Array;
}

export interface MlDsa65KeyGenOptions {
  readonly seed?: Uint8Array | undefined;
  readonly randomBytes?: ((length: number) => Uint8Array) | undefined;
}

export interface DecodedSecretKeyVectors {
  readonly rho: Uint8Array;
  readonly kSeed: Uint8Array;
  readonly tr: Uint8Array;
  readonly s1: Int32Array[];
  readonly s2: Int32Array[];
  readonly t0: Int32Array[];
}

function unpackBoundedVec(
  secretKey: Uint8Array,
  startOffset: number,
  count: number,
): { readonly vec: Int32Array[]; readonly nextOffset: number } {
  const vec: Int32Array[] = [];
  let off = startOffset;
  for (let i = 0; i < count; i += 1) {
    const raw = unpackBits(secretKey, off, 4);
    const poly = new Int32Array(N);
    for (let j = 0; j < N; j += 1) {
      const nib = raw[j]!;
      if (nib > 2 * ETA) {
        zeroizeBytes(raw, poly, vec);
        throw new Error(`ERR_MLDSA65_INVALID_SECRET_KEY: nibble ${nib} exceeds ${2 * ETA}`);
      }
      poly[j] = modQ(ETA - nib);
    }
    zeroizeBytes(raw);
    vec.push(poly);
    off += 128;
  }
  return { vec, nextOffset: off };
}

export function decodeMlDsa65SecretKey(secretKey: Uint8Array): DecodedSecretKeyVectors {
  if (!(secretKey instanceof Uint8Array) || secretKey.length !== ML_DSA_65_SECRET_KEY_BYTES) {
    throw new Error(
      `ERR_MLDSA65_INVALID_SK_LENGTH: expected ${ML_DSA_65_SECRET_KEY_BYTES}, got ${
        secretKey instanceof Uint8Array ? secretKey.length : typeof secretKey
      }`,
    );
  }
  const rho = secretKey.slice(0, 32);
  const kSeed = secretKey.slice(32, 64);
  const tr = secretKey.slice(64, 128);
  const s1Res = unpackBoundedVec(secretKey, 128, L);
  let s2Res: { readonly vec: Int32Array[]; readonly nextOffset: number } | undefined;
  try {
    s2Res = unpackBoundedVec(secretKey, s1Res.nextOffset, K);
  } catch (err) {
    zeroizeBytes(kSeed, s1Res.vec);
    throw err;
  }
  let off = s2Res.nextOffset;
  const t0: Int32Array[] = [];
  for (let i = 0; i < K; i += 1) {
    const raw = unpackBits(secretKey, off, 13);
    const poly = new Int32Array(N);
    for (let j = 0; j < N; j += 1) poly[j] = modQ(TWO_D_HALF - raw[j]!);
    zeroizeBytes(raw);
    t0.push(poly);
    off += 416;
  }
  return { rho, kSeed, tr, s1: s1Res.vec, s2: s2Res.vec, t0 };
}

function packPublicKey(rho: Uint8Array, t1: readonly Int32Array[]): Uint8Array {
  const pk = new Uint8Array(ML_DSA_65_PUBLIC_KEY_BYTES);
  pk.set(rho, 0);
  for (let i = 0; i < K; i += 1) packBits(t1[i]!, 10, pk, 32 + i * 320);
  return pk;
}

export function generateMlDsa65KeyPairFromSeed(seed: Uint8Array): MlDsa65KeyPair {
  if (!(seed instanceof Uint8Array) || seed.length !== ML_DSA_65_SEED_BYTES) {
    throw new Error(
      `ERR_MLDSA65_INVALID_SEED_LENGTH: expected ${ML_DSA_65_SEED_BYTES}, got ${
        seed instanceof Uint8Array ? seed.length : typeof seed
      }`,
    );
  }
  const dom = new Uint8Array(ML_DSA_65_SEED_BYTES + 2);
  let expanded: Uint8Array | undefined;
  let rhoPrime: Uint8Array | undefined;
  let kSeed: Uint8Array | undefined;
  let s1: Int32Array[] | undefined;
  let s2: Int32Array[] | undefined;
  let s1Hat: Int32Array[] | undefined;
  let aS1: Int32Array[] | undefined;
  const t0: Int32Array[] = [];
  const tmp = new Int32Array(N);
  try {
    dom.set(seed, 0);
    dom[32] = K;
    dom[33] = L;
    expanded = shake256(dom, 128);
    const rho = expanded.subarray(0, 32);
    rhoPrime = expanded.slice(32, 96);
    kSeed = expanded.slice(96, 128);

    const aHat = expandA(rho);
    const secrets = expandS(rhoPrime);
    s1 = secrets.s1;
    s2 = secrets.s2;
    s1Hat = s1.map((p) => ntt(p));
    aS1 = matVecMulNtt(aHat, s1Hat);

    const t1: Int32Array[] = [];
    for (let i = 0; i < K; i += 1) {
      const ti = addPoly(aS1[i]!, s2[i]!);
      const t1i = new Int32Array(N);
      const t0i = new Int32Array(N);
      for (let j = 0; j < N; j += 1) {
        const pr = power2Round(ti[j]!);
        t1i[j] = pr.r1;
        t0i[j] = modQ(pr.r0);
      }
      zeroizeBytes(ti);
      t1.push(t1i);
      t0.push(t0i);
    }

    const publicKey = packPublicKey(rho, t1);
    const tr = shake256(publicKey, ML_DSA_65_TR_BYTES);
    const secretKey = new Uint8Array(ML_DSA_65_SECRET_KEY_BYTES);
    let off = 0;
    secretKey.set(rho, off);
    off += 32;
    secretKey.set(kSeed, off);
    off += 32;
    secretKey.set(tr, off);
    off += 64;
    for (let i = 0; i < L; i += 1) {
      for (let j = 0; j < N; j += 1) tmp[j] = ETA - centerModQ(s1[i]![j]!);
      packBits(tmp, 4, secretKey, off);
      off += 128;
    }
    for (let i = 0; i < K; i += 1) {
      for (let j = 0; j < N; j += 1) tmp[j] = ETA - centerModQ(s2[i]![j]!);
      packBits(tmp, 4, secretKey, off);
      off += 128;
    }
    for (let i = 0; i < K; i += 1) {
      for (let j = 0; j < N; j += 1) tmp[j] = TWO_D_HALF - centerModQ(t0[i]![j]!);
      packBits(tmp, 13, secretKey, off);
      off += 416;
    }
    return { publicKey, secretKey };
  } finally {
    zeroizeBytes(dom, expanded, rhoPrime, kSeed, s1, s2, s1Hat, aS1, t0, tmp);
  }
}

export function generateMlDsa65KeyPair(options?: MlDsa65KeyGenOptions): MlDsa65KeyPair {
  if (options?.seed !== undefined) {
    return generateMlDsa65KeyPairFromSeed(options.seed);
  }
  const rng = options?.randomBytes ?? ((len: number) => new Uint8Array(crypto.randomBytes(len)));
  const generated = rng(ML_DSA_65_SEED_BYTES);
  if (!(generated instanceof Uint8Array) || generated.length !== ML_DSA_65_SEED_BYTES) {
    throw new Error(
      `ERR_MLDSA65_INVALID_SEED_LENGTH: expected ${ML_DSA_65_SEED_BYTES}, got ${
        generated instanceof Uint8Array ? generated.length : typeof generated
      }`,
    );
  }
  const seedCopy = new Uint8Array(generated);
  try {
    return generateMlDsa65KeyPairFromSeed(seedCopy);
  } finally {
    zeroizeBytes(seedCopy, options?.randomBytes === undefined ? generated : undefined);
  }
}

export function deriveMlDsa65PublicKey(secretKey: Uint8Array): Uint8Array {
  if (!(secretKey instanceof Uint8Array) || secretKey.length !== ML_DSA_65_SECRET_KEY_BYTES) {
    throw new Error(
      `ERR_MLDSA65_INVALID_SK_LENGTH: expected ${ML_DSA_65_SECRET_KEY_BYTES}, got ${
        secretKey instanceof Uint8Array ? secretKey.length : typeof secretKey
      }`,
    );
  }
  const rho = secretKey.subarray(0, 32);
  const expectedTr = secretKey.subarray(64, 128);
  const s1Res = unpackBoundedVec(secretKey, 128, L);
  let s2Res: { readonly vec: Int32Array[]; readonly nextOffset: number } | undefined;
  let s1Hat: Int32Array[] | undefined;
  let aS1: Int32Array[] | undefined;
  let computedTr: Uint8Array | undefined;
  try {
    s2Res = unpackBoundedVec(secretKey, s1Res.nextOffset, K);
    const aHat = expandA(rho);
    s1Hat = s1Res.vec.map((p) => ntt(p));
    aS1 = matVecMulNtt(aHat, s1Hat);
    const t1: Int32Array[] = [];
    for (let i = 0; i < K; i += 1) {
      const ti = addPoly(aS1[i]!, s2Res.vec[i]!);
      const t1i = new Int32Array(N);
      for (let j = 0; j < N; j += 1) t1i[j] = power2Round(ti[j]!).r1;
      zeroizeBytes(ti);
      t1.push(t1i);
    }
    const pk = packPublicKey(rho, t1);
    computedTr = shake256(pk, ML_DSA_65_TR_BYTES);
    if (!crypto.timingSafeEqual(expectedTr, computedTr)) {
      throw new Error('ERR_MLDSA65_INVALID_SECRET_KEY: tr digest mismatch');
    }
    return pk;
  } finally {
    zeroizeBytes(s1Res.vec, s2Res?.vec, s1Hat, aS1, computedTr);
  }
}
