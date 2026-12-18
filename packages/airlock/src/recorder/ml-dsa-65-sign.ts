// SPDX-License-Identifier: Apache-2.0
/**
 * NIST FIPS 204 Algorithms 2 & 7 (`ML-DSA.Sign`, `ML-DSA.Sign_internal`,
 * and `externalMu` core) for ML-DSA-65 (sig = 3,309 B).
 */

import crypto from 'node:crypto';
import {
  BETA,
  C_TILDE_BYTES,
  GAMMA1,
  GAMMA2,
  K,
  L,
  ML_DSA_65_MU_BYTES,
  ML_DSA_65_RND_BYTES,
  ML_DSA_65_SECRET_KEY_BYTES,
  ML_DSA_65_SIGNATURE_BYTES,
  N,
  OMEGA,
  addPoly,
  buildPureDomainMessage,
  centerModQ,
  concatBytes,
  decompose,
  expandA,
  expandMask,
  invNtt,
  makeHint,
  matVecMulNtt,
  modQ,
  mulNtt,
  normInfVec,
  ntt,
  packBits,
  sampleInBall,
  shake256,
  subPoly,
  zeroizeBytes,
} from './ml-dsa-65-primitives.js';
import { decodeMlDsa65SecretKey } from './ml-dsa-65-keygen.js';

export interface MlDsa65SignOptions {
  readonly context?: Uint8Array | string | undefined;
  readonly deterministic?: boolean | undefined;
  readonly rnd?: Uint8Array | undefined;
  readonly randomBytes?: ((length: number) => Uint8Array) | undefined;
}

function encodeSignature(
  cTilde: Uint8Array,
  z: readonly Int32Array[],
  h: readonly Uint8Array[],
): Uint8Array {
  const out = new Uint8Array(ML_DSA_65_SIGNATURE_BYTES);
  out.set(cTilde, 0);
  let sigOff = C_TILDE_BYTES;
  const tmp = new Int32Array(N);
  try {
    for (let i = 0; i < L; i += 1) {
      for (let j = 0; j < N; j += 1) tmp[j] = GAMMA1 - centerModQ(z[i]![j]!);
      packBits(tmp, 20, out, sigOff);
      sigOff += 640;
    }
    const hintPacked = new Uint8Array(OMEGA + K);
    let hIdx = 0;
    for (let i = 0; i < K; i += 1) {
      for (let j = 0; j < N; j += 1) {
        if (h[i]![j] !== 0) hintPacked[hIdx++] = j;
      }
      hintPacked[OMEGA + i] = hIdx;
    }
    out.set(hintPacked, sigOff);
    return out;
  } finally {
    zeroizeBytes(tmp);
  }
}

function trySignIteration(
  aHat: readonly (readonly Int32Array[])[],
  s1Hat: readonly Int32Array[],
  s2Hat: readonly Int32Array[],
  t0Hat: readonly Int32Array[],
  mu: Uint8Array,
  rhoDoublePrime: Uint8Array,
  kappa: number,
): Uint8Array | null {
  let y: Int32Array[] | undefined;
  let yHat: Int32Array[] | undefined;
  let cs1: Int32Array[] | undefined;
  let cs2: Int32Array[] | undefined;
  let z: Int32Array[] | undefined;
  let wMinusCs2: Int32Array[] | undefined;
  let ct0: Int32Array[] | undefined;
  try {
    y = expandMask(rhoDoublePrime, kappa);
    yHat = y.map((p) => ntt(p));
    const w = matVecMulNtt(aHat, yHat);
    const w1Buf = new Uint8Array(K * 128);
    const w1Poly = new Int32Array(N);
    for (let i = 0; i < K; i += 1) {
      for (let j = 0; j < N; j += 1) w1Poly[j] = decompose(w[i]![j]!).r1;
      packBits(w1Poly, 4, w1Buf, i * 128);
    }
    const cTilde = shake256(concatBytes(mu, w1Buf), C_TILDE_BYTES);
    const cHat = ntt(sampleInBall(cTilde));
    cs1 = s1Hat.map((s1i) => invNtt(mulNtt(cHat, s1i)));
    z = y.map((yi, idx) => addPoly(yi, cs1![idx]!));
    if (normInfVec(z) >= GAMMA1 - BETA) return null;

    cs2 = s2Hat.map((s2i) => invNtt(mulNtt(cHat, s2i)));
    wMinusCs2 = w.map((wi, idx) => subPoly(wi, cs2![idx]!));
    for (let i = 0; i < K; i += 1) {
      for (let j = 0; j < N; j += 1) {
        if (Math.abs(decompose(wMinusCs2[i]![j]!).r0) >= GAMMA2 - BETA) return null;
      }
    }

    ct0 = t0Hat.map((t0i) => invNtt(mulNtt(cHat, t0i)));
    if (normInfVec(ct0) >= GAMMA2) return null;

    const h: Uint8Array[] = Array.from({ length: K }, () => new Uint8Array(N));
    let hw = 0;
    for (let i = 0; i < K; i += 1) {
      for (let j = 0; j < N; j += 1) {
        const ct0ij = ct0[i]![j]!;
        if (makeHint(modQ(-ct0ij), modQ(wMinusCs2[i]![j]! + ct0ij)) === 1) {
          h[i]![j] = 1;
          hw += 1;
        }
      }
    }
    if (hw > OMEGA) return null;
    return encodeSignature(cTilde, z, h);
  } finally {
    zeroizeBytes(y, yHat, cs1, cs2, z, wMinusCs2, ct0);
  }
}

export function mlDsa65SignFromMu(
  secretKey: Uint8Array,
  mu: Uint8Array,
  rnd: Uint8Array,
): Uint8Array {
  if (!(mu instanceof Uint8Array) || mu.length !== ML_DSA_65_MU_BYTES) {
    throw new Error(
      `ERR_MLDSA65_INVALID_MU_LENGTH: expected ${ML_DSA_65_MU_BYTES}, got ${
        mu instanceof Uint8Array ? mu.length : typeof mu
      }`,
    );
  }
  if (!(rnd instanceof Uint8Array) || rnd.length !== ML_DSA_65_RND_BYTES) {
    throw new Error(
      `ERR_MLDSA65_INVALID_RND_LENGTH: expected ${ML_DSA_65_RND_BYTES}, got ${
        rnd instanceof Uint8Array ? rnd.length : typeof rnd
      }`,
    );
  }
  const decoded = decodeMlDsa65SecretKey(secretKey);
  let rhoInput: Uint8Array | undefined;
  let rhoDoublePrime: Uint8Array | undefined;
  let s1Hat: Int32Array[] | undefined;
  let s2Hat: Int32Array[] | undefined;
  let t0Hat: Int32Array[] | undefined;
  try {
    const aHat = expandA(decoded.rho);
    s1Hat = decoded.s1.map((p) => ntt(p));
    s2Hat = decoded.s2.map((p) => ntt(p));
    t0Hat = decoded.t0.map((p) => ntt(p));
    rhoInput = concatBytes(decoded.kSeed, rnd, mu);
    rhoDoublePrime = shake256(rhoInput, 64);
    for (let kappa = 0; kappa < 65536; kappa += L) {
      const sig = trySignIteration(aHat, s1Hat, s2Hat, t0Hat, mu, rhoDoublePrime, kappa);
      if (sig !== null) return sig;
    }
    throw new Error('ERR_MLDSA65_SIGNING_FAILED: rejection loop exhausted');
  } finally {
    zeroizeBytes(
      decoded.kSeed,
      decoded.s1,
      decoded.s2,
      decoded.t0,
      s1Hat,
      s2Hat,
      t0Hat,
      rhoInput,
      rhoDoublePrime,
    );
  }
}

export function mlDsa65SignInternal(
  secretKey: Uint8Array,
  mPrime: Uint8Array,
  rnd: Uint8Array,
): Uint8Array {
  if (!(secretKey instanceof Uint8Array) || secretKey.length !== ML_DSA_65_SECRET_KEY_BYTES) {
    throw new Error(
      `ERR_MLDSA65_INVALID_SK_LENGTH: expected ${ML_DSA_65_SECRET_KEY_BYTES}, got ${
        secretKey instanceof Uint8Array ? secretKey.length : typeof secretKey
      }`,
    );
  }
  if (!(mPrime instanceof Uint8Array)) {
    throw new Error('ERR_MLDSA65_INVALID_MESSAGE: mPrime must be a Uint8Array');
  }
  const tr = secretKey.subarray(64, 128);
  const muInput = concatBytes(tr, mPrime);
  const mu = shake256(muInput, ML_DSA_65_MU_BYTES);
  try {
    return mlDsa65SignFromMu(secretKey, mu, rnd);
  } finally {
    zeroizeBytes(muInput, mu);
  }
}

export function mlDsa65Sign(
  secretKey: Uint8Array,
  message: Uint8Array,
  options?: MlDsa65SignOptions,
): Uint8Array {
  const mPrime = buildPureDomainMessage(message, options?.context);
  let internalRnd: Uint8Array | undefined;
  let generatedRnd: Uint8Array | undefined;
  try {
    if (options?.rnd !== undefined) {
      if (!(options.rnd instanceof Uint8Array) || options.rnd.length !== ML_DSA_65_RND_BYTES) {
        throw new Error(
          `ERR_MLDSA65_INVALID_RND_LENGTH: expected ${ML_DSA_65_RND_BYTES}, got ${
            options.rnd instanceof Uint8Array ? options.rnd.length : typeof options.rnd
          }`,
        );
      }
      internalRnd = new Uint8Array(options.rnd);
    } else if (options?.deterministic === true) {
      internalRnd = new Uint8Array(ML_DSA_65_RND_BYTES);
    } else {
      const rng = options?.randomBytes ?? ((len: number) => new Uint8Array(crypto.randomBytes(len)));
      generatedRnd = rng(ML_DSA_65_RND_BYTES);
      if (!(generatedRnd instanceof Uint8Array) || generatedRnd.length !== ML_DSA_65_RND_BYTES) {
        throw new Error(
          `ERR_MLDSA65_INVALID_RND_LENGTH: expected ${ML_DSA_65_RND_BYTES}, got ${
            generatedRnd instanceof Uint8Array ? generatedRnd.length : typeof generatedRnd
          }`,
        );
      }
      internalRnd = new Uint8Array(generatedRnd);
    }
    return mlDsa65SignInternal(secretKey, mPrime, internalRnd);
  } finally {
    zeroizeBytes(internalRnd, options?.randomBytes === undefined ? generatedRnd : undefined);
  }
}
