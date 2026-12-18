// SPDX-License-Identifier: Apache-2.0
/**
 * Zero-dependency pure TypeScript NIST FIPS 204 ML-DSA-65 (Category 3) primitives
 * built solely on Node.js native SHAKE128/SHAKE256 XOF (`node:crypto`).
 */
import crypto from 'node:crypto';

export const ML_DSA_65_PUBLIC_KEY_BYTES = 1952 as const;
export const ML_DSA_65_SECRET_KEY_BYTES = 4032 as const;
export const ML_DSA_65_SIGNATURE_BYTES = 3309 as const;
export const ML_DSA_65_SEED_BYTES = 32 as const;
export const ML_DSA_65_RND_BYTES = 32 as const;
export const ML_DSA_65_TR_BYTES = 64 as const;
export const ML_DSA_65_MU_BYTES = 64 as const;
export const ML_DSA_65_MAX_CONTEXT_BYTES = 255 as const;

export const Q = 8380417;
export const N = 256;
export const ZETA = 1753;
export const D = 13;
export const TAU = 49;
export const C_TILDE_BYTES = 48;
export const GAMMA1 = 524288;
export const GAMMA2 = 261888;
export const K = 6;
export const L = 5;
export const ETA = 4;
export const BETA = 196;
export const OMEGA = 55;
export const TWO_D = 1 << D;
export const TWO_D_HALF = 1 << (D - 1);
export const Q_HALF = (Q - 1) >> 1;
export const INV_N_MOD_Q = 8347681;

export function modQ(x: number): number {
  const r = x % Q;
  return r < 0 ? r + Q : r;
}

export function centerModQ(x: number): number {
  const r = modQ(x);
  return r > Q_HALF ? r - Q : r;
}

function powModQ(base: number, exp: number): number {
  let result = 1;
  let b = modQ(base);
  for (let e = exp; e > 0; e >>= 1) {
    if ((e & 1) === 1) result = (result * b) % Q;
    b = (b * b) % Q;
  }
  return result;
}

function bitRev8(x: number): number {
  let r = 0;
  for (let i = 0; i < 8; i += 1) r = (r << 1) | ((x >> i) & 1);
  return r;
}

export const ZETAS: Int32Array = (() => {
  const arr = new Int32Array(N);
  for (let i = 0; i < N; i += 1) arr[i] = powModQ(ZETA, bitRev8(i));
  return arr;
})();

export function shake128(input: Uint8Array, outputLength: number): Uint8Array {
  return new Uint8Array(crypto.createHash('shake128', { outputLength }).update(input).digest());
}

export function shake256(input: Uint8Array, outputLength: number): Uint8Array {
  return new Uint8Array(crypto.createHash('shake256', { outputLength }).update(input).digest());
}

export function concatBytes(...chunks: readonly Uint8Array[]): Uint8Array {
  let total = 0;
  for (const c of chunks) total += c.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.length;
  }
  return out;
}

export type ZeroizableBuffer =
  | Uint8Array
  | Int32Array
  | readonly (Uint8Array | Int32Array | null | undefined)[]
  | null
  | undefined;

export function zeroizeBytes(...buffers: readonly ZeroizableBuffer[]): void {
  for (const buf of buffers) {
    if (buf === null || buf === undefined) continue;
    if (buf instanceof Uint8Array || buf instanceof Int32Array) buf.fill(0);
    else if (Array.isArray(buf)) {
      for (const item of buf) {
        if (item instanceof Uint8Array || item instanceof Int32Array) item.fill(0);
      }
    }
  }
}

export function ntt(w: Int32Array): Int32Array {
  const a = new Int32Array(N);
  for (let i = 0; i < N; i += 1) a[i] = modQ(w[i]!);
  let m = 0;
  for (let len = 128; len >= 1; len >>= 1) {
    for (let start = 0; start < N; start += 2 * len) {
      const z = ZETAS[++m]!;
      for (let j = start; j < start + len; j += 1) {
        const t = (z * a[j + len]!) % Q;
        a[j + len] = modQ(a[j]! - t);
        a[j] = modQ(a[j]! + t);
      }
    }
  }
  return a;
}

export function invNtt(wHat: Int32Array): Int32Array {
  const a = new Int32Array(N);
  for (let i = 0; i < N; i += 1) a[i] = modQ(wHat[i]!);
  let m = N;
  for (let len = 1; len < N; len <<= 1) {
    for (let start = 0; start < N; start += 2 * len) {
      const z = Q - ZETAS[--m]!;
      for (let j = start; j < start + len; j += 1) {
        const t = a[j]!;
        a[j] = modQ(t + a[j + len]!);
        a[j + len] = (z * modQ(t - a[j + len]!)) % Q;
      }
    }
  }
  for (let j = 0; j < N; j += 1) a[j] = (INV_N_MOD_Q * a[j]!) % Q;
  return a;
}

export function mulNtt(a: Int32Array, b: Int32Array): Int32Array {
  const out = new Int32Array(N);
  for (let i = 0; i < N; i += 1) out[i] = (a[i]! * b[i]!) % Q;
  return out;
}

export function addPoly(a: Int32Array, b: Int32Array): Int32Array {
  const out = new Int32Array(N);
  for (let i = 0; i < N; i += 1) out[i] = modQ(a[i]! + b[i]!);
  return out;
}

export function subPoly(a: Int32Array, b: Int32Array): Int32Array {
  const out = new Int32Array(N);
  for (let i = 0; i < N; i += 1) out[i] = modQ(a[i]! - b[i]!);
  return out;
}

export function matVecMulNtt(
  matrixNtt: readonly (readonly Int32Array[])[],
  vecNtt: readonly Int32Array[],
): Int32Array[] {
  const out: Int32Array[] = [];
  for (let r = 0; r < K; r += 1) {
    const acc = new Int32Array(N);
    const row = matrixNtt[r]!;
    for (let s = 0; s < L; s += 1) {
      const prod = mulNtt(row[s]!, vecNtt[s]!);
      for (let j = 0; j < N; j += 1) acc[j] = modQ(acc[j]! + prod[j]!);
    }
    out.push(invNtt(acc));
  }
  return out;
}

export function normInfVec(vec: readonly Int32Array[]): number {
  let maxAbs = 0;
  for (const p of vec) {
    for (let i = 0; i < N; i += 1) {
      const v = Math.abs(centerModQ(p[i]!));
      if (v > maxAbs) maxAbs = v;
    }
  }
  return maxAbs;
}

export function power2Round(r: number): { readonly r1: number; readonly r0: number } {
  const rp = modQ(r);
  let r0 = rp & (TWO_D - 1);
  if (r0 > TWO_D_HALF) r0 -= TWO_D;
  return { r1: (rp - r0) / TWO_D, r0 };
}

export function decompose(r: number): { readonly r1: number; readonly r0: number } {
  const rp = modQ(r);
  const twoG2 = 2 * GAMMA2;
  let r0 = rp % twoG2;
  if (r0 > GAMMA2) r0 -= twoG2;
  if (rp - r0 === Q - 1) return { r1: 0, r0: r0 - 1 };
  return { r1: (rp - r0) / twoG2, r0 };
}

export function makeHint(z: number, r: number): 0 | 1 {
  return decompose(r).r1 !== decompose(modQ(r + z)).r1 ? 1 : 0;
}

export function packBits(vals: Int32Array, bitWidth: number, out: Uint8Array, outOffset: number): void {
  const mask = (1 << bitWidth) - 1;
  let bitBuf = 0;
  let bitCount = 0;
  let idx = outOffset;
  for (let i = 0; i < N; i += 1) {
    bitBuf |= (vals[i]! & mask) << bitCount;
    bitCount += bitWidth;
    while (bitCount >= 8) {
      out[idx++] = bitBuf & 0xff;
      bitBuf >>>= 8;
      bitCount -= 8;
    }
  }
}

export function unpackBits(src: Uint8Array, srcOffset: number, bitWidth: number): Int32Array {
  const out = new Int32Array(N);
  const mask = (1 << bitWidth) - 1;
  let bitBuf = 0;
  let bitCount = 0;
  let idx = srcOffset;
  for (let i = 0; i < N; i += 1) {
    while (bitCount < bitWidth) {
      bitBuf |= (src[idx++] ?? 0) << bitCount;
      bitCount += 8;
    }
    out[i] = bitBuf & mask;
    bitBuf >>>= bitWidth;
    bitCount -= bitWidth;
  }
  return out;
}

export function rejNttPoly(rhoPrime: Uint8Array): Int32Array {
  const coeffs = new Int32Array(N);
  for (let outLen = 1008; outLen <= 16384; outLen *= 2) {
    const stream = shake128(rhoPrime, outLen);
    let j = 0;
    for (let pos = 0; pos + 2 < stream.length && j < N; pos += 3) {
      const val = stream[pos]! | (stream[pos + 1]! << 8) | ((stream[pos + 2]! & 0x7f) << 16);
      if (val < Q) coeffs[j++] = val;
    }
    if (j === N) return coeffs;
  }
  throw new Error('ERR_MLDSA65_REJ_NTT_EXHAUSTED');
}

export function rejBoundedPoly(seed: Uint8Array): Int32Array {
  const coeffs = new Int32Array(N);
  for (let outLen = 544; outLen <= 8192; outLen *= 2) {
    const stream = shake256(seed, outLen);
    try {
      let j = 0;
      for (let pos = 0; pos < stream.length && j < N; pos += 1) {
        const z = stream[pos]!;
        const z0 = z & 0x0f;
        const z1 = z >> 4;
        if (z0 < 9) coeffs[j++] = modQ(ETA - z0);
        if (j < N && z1 < 9) coeffs[j++] = modQ(ETA - z1);
      }
      if (j === N) return coeffs;
    } finally {
      zeroizeBytes(stream);
    }
  }
  throw new Error('ERR_MLDSA65_REJ_BOUNDED_EXHAUSTED');
}

export function expandA(rho: Uint8Array): Int32Array[][] {
  const matrix: Int32Array[][] = [];
  const seed = new Uint8Array(34);
  seed.set(rho, 0);
  for (let r = 0; r < K; r += 1) {
    const row: Int32Array[] = [];
    for (let s = 0; s < L; s += 1) {
      seed[32] = s;
      seed[33] = r;
      row.push(rejNttPoly(seed));
    }
    matrix.push(row);
  }
  return matrix;
}

export function expandS(rhoPrime: Uint8Array): { readonly s1: Int32Array[]; readonly s2: Int32Array[] } {
  const s1: Int32Array[] = [];
  const s2: Int32Array[] = [];
  const seed = new Uint8Array(rhoPrime.length + 2);
  try {
    seed.set(rhoPrime, 0);
    for (let idx = 0; idx < L + K; idx += 1) {
      seed[rhoPrime.length] = idx & 0xff;
      seed[rhoPrime.length + 1] = (idx >> 8) & 0xff;
      (idx < L ? s1 : s2).push(rejBoundedPoly(seed));
    }
    return { s1, s2 };
  } finally {
    zeroizeBytes(seed);
  }
}

export function expandMask(rhoDoublePrime: Uint8Array, mu: number): Int32Array[] {
  const y: Int32Array[] = [];
  const seed = new Uint8Array(rhoDoublePrime.length + 2);
  try {
    seed.set(rhoDoublePrime, 0);
    for (let r = 0; r < L; r += 1) {
      const idx = mu + r;
      seed[rhoDoublePrime.length] = idx & 0xff;
      seed[rhoDoublePrime.length + 1] = (idx >> 8) & 0xff;
      const stream = shake256(seed, 32 * 20);
      const raw = unpackBits(stream, 0, 20);
      try {
        const poly = new Int32Array(N);
        for (let i = 0; i < N; i += 1) poly[i] = modQ(GAMMA1 - raw[i]!);
        y.push(poly);
      } finally {
        zeroizeBytes(stream, raw);
      }
    }
    return y;
  } finally {
    zeroizeBytes(seed);
  }
}

export function sampleInBall(cTilde: Uint8Array): Int32Array {
  const c = new Int32Array(N);
  for (let outLen = 272; outLen <= 4096; outLen *= 2) {
    const stream = shake256(cTilde, outLen);
    let pos = 8;
    let ok = true;
    c.fill(0);
    for (let i = N - TAU; i < N; i += 1) {
      let j = N;
      while (pos < stream.length) {
        const cand = stream[pos++]!;
        if (cand <= i) { j = cand; break; }
      }
      if (j > i) { ok = false; break; }
      const signIdx = i + TAU - N;
      const signBit = (stream[signIdx >> 3]! >> (signIdx & 7)) & 1;
      c[i] = c[j]!;
      c[j] = signBit === 0 ? 1 : Q - 1;
    }
    if (ok) return c;
  }
  throw new Error('ERR_MLDSA65_SAMPLE_IN_BALL_EXHAUSTED');
}

export function buildPureDomainMessage(message: Uint8Array, context?: Uint8Array | string): Uint8Array {
  if (!(message instanceof Uint8Array)) {
    throw new Error('ERR_MLDSA65_INVALID_MESSAGE: message must be a Uint8Array');
  }
  let ctxBytes: Uint8Array;
  if (context === undefined) ctxBytes = new Uint8Array(0);
  else if (typeof context === 'string') ctxBytes = Buffer.from(context, 'utf8');
  else if (context instanceof Uint8Array) ctxBytes = context;
  else throw new Error('ERR_MLDSA65_INVALID_CONTEXT: context must be a Uint8Array or string');
  if (ctxBytes.length > ML_DSA_65_MAX_CONTEXT_BYTES) {
    throw new Error(`ERR_MLDSA65_CONTEXT_TOO_LONG: context length ${ctxBytes.length} exceeds ${ML_DSA_65_MAX_CONTEXT_BYTES} bytes`);
  }
  const out = new Uint8Array(2 + ctxBytes.length + message.length);
  out[0] = 0x00;
  out[1] = ctxBytes.length;
  out.set(ctxBytes, 2);
  out.set(message, 2 + ctxBytes.length);
  return out;
}
