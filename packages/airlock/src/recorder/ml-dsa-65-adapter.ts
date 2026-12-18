// SPDX-License-Identifier: Apache-2.0
/**
 * Pluggable ML-DSA-65 signer adapter conforming to `@j-tech-sa/decision-taac` `MlDsa65SignFn`
 * and `verifyMlDsa65()`, defaulting to pure-TS NIST FIPS 204 SHAKE signing.
 */

import crypto from 'node:crypto';
import {
  ML_DSA_65_PUBLIC_KEY_BYTES,
  ML_DSA_65_SIGNATURE_BYTES,
  verifyMlDsa65,
  type MlDsa65SignFn,
} from '@j-tech-sa/decision-taac';
import { zeroizeBytes } from './ml-dsa-65-primitives.js';
import { deriveMlDsa65PublicKey, generateMlDsa65KeyPair } from './ml-dsa-65-keygen.js';
import { mlDsa65Sign, type MlDsa65SignOptions } from './ml-dsa-65-sign.js';

export interface MlDsa65SignerAdapterOptions {
  readonly secretKey?: Uint8Array | undefined;
  readonly publicKey?: Uint8Array | undefined;
  readonly seed?: Uint8Array | undefined;
  readonly context?: Uint8Array | string | undefined;
  readonly deterministic?: boolean | undefined;
  readonly customSignFn?: MlDsa65SignFn | undefined;
  readonly provider?: 'pure-ts-fips204' | 'custom' | undefined;
}

export interface MlDsa65SignerAdapter {
  readonly algorithm: 'ML-DSA-65';
  readonly provider: 'pure-ts-fips204' | 'custom';
  readonly publicKeyBytes: 1952;
  readonly signatureBytes: 3309;
  readonly publicKey: Uint8Array;
  readonly sign: MlDsa65SignFn;
  readonly verify: (message: Uint8Array, signature: Uint8Array) => boolean;
  readonly destroy: () => void;
}

function assertValidPublicKey(publicKey: unknown): Uint8Array {
  if (!(publicKey instanceof Uint8Array) || publicKey.length !== ML_DSA_65_PUBLIC_KEY_BYTES) {
    throw new Error(
      `ERR_MLDSA65_INVALID_PK_LENGTH: expected ${ML_DSA_65_PUBLIC_KEY_BYTES}, got ${
        publicKey instanceof Uint8Array ? publicKey.length : typeof publicKey
      }`,
    );
  }
  return new Uint8Array(publicKey);
}

function normalizeSignatureOutput(raw: unknown): Uint8Array {
  if (raw instanceof Uint8Array) {
    if (raw.byteLength !== ML_DSA_65_SIGNATURE_BYTES) {
      throw new Error(
        `ERR_MLDSA65_INVALID_SIGNATURE_LENGTH: expected ${ML_DSA_65_SIGNATURE_BYTES}, got ${raw.byteLength}`,
      );
    }
    return new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength);
  }
  if (typeof raw === 'string') {
    const trimmed = raw.trim();
    if (/^[0-9a-fA-F]+$/.test(trimmed) && trimmed.length === ML_DSA_65_SIGNATURE_BYTES * 2) {
      const hexBuf = Buffer.from(trimmed, 'hex');
      if (hexBuf.byteLength === ML_DSA_65_SIGNATURE_BYTES) {
        return new Uint8Array(hexBuf.buffer, hexBuf.byteOffset, hexBuf.byteLength);
      }
    }
    if (
      trimmed.length > 0 &&
      trimmed.length % 4 === 0 &&
      /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(trimmed)
    ) {
      const b64Buf = Buffer.from(trimmed, 'base64');
      if (b64Buf.toString('base64') === trimmed && b64Buf.byteLength === ML_DSA_65_SIGNATURE_BYTES) {
        return new Uint8Array(b64Buf.buffer, b64Buf.byteOffset, b64Buf.byteLength);
      }
    }
  }
  throw new Error(
    `ERR_MLDSA65_INVALID_SIGNATURE_LENGTH: custom signer must return ${ML_DSA_65_SIGNATURE_BYTES} bytes`,
  );
}

function resolveKeyMaterial(options?: MlDsa65SignerAdapterOptions): {
  readonly publicKey: Uint8Array;
  readonly secretKey: Uint8Array | null;
  readonly provider: 'pure-ts-fips204' | 'custom';
} {
  const useCustom = options?.provider === 'custom' || options?.customSignFn !== undefined;
  if (options?.provider === 'pure-ts-fips204' && options.customSignFn !== undefined) {
    throw new Error('ERR_MLDSA65_CONFLICTING_PROVIDER: customSignFn requires provider "custom"');
  }
  if (useCustom) {
    if (typeof options?.customSignFn !== 'function') {
      throw new Error('ERR_MLDSA65_CUSTOM_SIGNER_REQUIRED: custom provider requires customSignFn');
    }
    return {
      publicKey: assertValidPublicKey(options.publicKey),
      secretKey: null,
      provider: 'custom',
    };
  }
  if (options?.secretKey !== undefined && options?.seed !== undefined) {
    throw new Error('ERR_MLDSA65_CONFLICTING_KEY_SOURCE: provide either secretKey or seed');
  }
  if (options?.secretKey !== undefined) {
    const derivedPk = deriveMlDsa65PublicKey(options.secretKey);
    if (options.publicKey !== undefined) {
      const expectedPk = assertValidPublicKey(options.publicKey);
      if (!crypto.timingSafeEqual(derivedPk, expectedPk)) {
        throw new Error('ERR_MLDSA65_KEYPAIR_MISMATCH: secretKey does not match publicKey');
      }
    }
    return {
      publicKey: derivedPk,
      secretKey: new Uint8Array(options.secretKey),
      provider: 'pure-ts-fips204',
    };
  }
  const kp = generateMlDsa65KeyPair(options?.seed !== undefined ? { seed: options.seed } : undefined);
  if (options?.publicKey !== undefined) {
    const expectedPk = assertValidPublicKey(options.publicKey);
    if (!crypto.timingSafeEqual(kp.publicKey, expectedPk)) {
      zeroizeBytes(kp.secretKey);
      throw new Error('ERR_MLDSA65_KEYPAIR_MISMATCH: generated publicKey does not match option');
    }
  }
  return {
    publicKey: kp.publicKey,
    secretKey: kp.secretKey,
    provider: 'pure-ts-fips204',
  };
}

export function createMlDsa65SignerAdapter(
  options?: MlDsa65SignerAdapterOptions,
): MlDsa65SignerAdapter {
  const { publicKey: pk, secretKey: sk, provider } = resolveKeyMaterial(options);
  const contextCopy =
    options?.context instanceof Uint8Array ? new Uint8Array(options.context) : options?.context;
  const deterministic = options?.deterministic;
  const customSignFn = options?.customSignFn;
  let destroyed = false;

  const sign: MlDsa65SignFn = (message: Uint8Array) => {
    if (destroyed) {
      throw new Error('ERR_MLDSA65_SIGNER_DESTROYED: ML-DSA-65 signer has been destroyed');
    }
    if (!(message instanceof Uint8Array)) {
      throw new Error('ERR_MLDSA65_INVALID_MESSAGE: message must be a Uint8Array');
    }
    if (provider === 'custom') {
      const raw = customSignFn!(message);
      if (
        typeof raw === 'object' &&
        raw !== null &&
        'then' in raw &&
        typeof (raw as PromiseLike<unknown>).then === 'function'
      ) {
        return Promise.resolve(raw).then((resolved) => normalizeSignatureOutput(resolved));
      }
      return normalizeSignatureOutput(raw);
    }
    const signOpts: MlDsa65SignOptions = {
      ...(contextCopy !== undefined ? { context: contextCopy } : {}),
      ...(deterministic !== undefined ? { deterministic } : {}),
    };
    return mlDsa65Sign(sk!, message, signOpts);
  };

  return Object.freeze({
    algorithm: 'ML-DSA-65' as const,
    provider,
    publicKeyBytes: ML_DSA_65_PUBLIC_KEY_BYTES,
    signatureBytes: ML_DSA_65_SIGNATURE_BYTES,
    get publicKey(): Uint8Array {
      return new Uint8Array(pk);
    },
    sign,
    verify: (message: Uint8Array, signature: Uint8Array): boolean =>
      verifyMlDsa65(
        pk,
        message,
        signature,
        contextCopy !== undefined ? { context: contextCopy } : undefined,
      ),
    destroy: (): void => {
      destroyed = true;
      zeroizeBytes(sk);
    },
  });
}
