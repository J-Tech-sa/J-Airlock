// SPDX-License-Identifier: Apache-2.0
import { createHash, generateKeyPairSync, randomBytes, type KeyObject } from 'node:crypto';
import { chmod, mkdir } from 'node:fs/promises';
import path from 'node:path';
import type { DecisionEvaluationResult, LanguageTag } from '@j-tech-sa/decision';
import {
  MIN_SHADOW_HASH_SALT_LENGTH,
  ShadowOverrideLogger,
  type AuditAnchorManifest,
  type RiskGateDecision,
  type ShadowEventKind,
  type ShadowOverrideEntry,
} from '@j-tech-sa/decision-taac';
import type { PiiSessionVault } from '@j-tech-sa/taac';
import {
  createMlDsa65SignerAdapter,
  type MlDsa65SignerAdapter,
} from './ml-dsa-65-adapter.js';
import {
  createZeroPiiPipeline,
  type ZeroPiiPipeline,
} from './zero-pii-pipeline.js';
import { mintCleanHexToken } from './benign-id-guard.js';

export interface JFlightRecorderOptions {
  readonly filePath: string;
  readonly keyId?: string | undefined;
  readonly chainId?: string | undefined;
  readonly podName?: string | undefined;
  readonly hashSalt?: string | undefined;
  readonly includeCorporateTin?: boolean | undefined;
  readonly maxSnippetChars?: number | undefined;
  readonly ed25519PrivateKey?: KeyObject | string | Buffer | undefined;
  readonly ed25519PublicKey?: KeyObject | string | Buffer | undefined;
  readonly mlDsa65Signer?: MlDsa65SignerAdapter | undefined;
  readonly mlDsa65Seed?: Uint8Array | undefined;
  readonly piiVault?: PiiSessionVault | undefined;
  readonly knownCanaries?: readonly string[] | undefined;
  readonly scrubBeforeAppend?: boolean | undefined;
}

export interface JFlightPublicKeys {
  readonly keyId: string;
  readonly sigAlg: 'ed25519+ml-dsa-65';
  readonly ed25519PublicKeyPem: string;
  readonly mlDsa65PublicKey: Uint8Array;
  readonly mlDsa65PublicKeyBase64: string;
}

export interface JFlightEventInput {
  readonly timestampIso?: string | undefined;
  readonly requestSha256?: string | undefined;
  readonly questionId: string;
  readonly modelTopOption: string;
  readonly humanSelectedOption: string;
  readonly language: LanguageTag;
  readonly domain: string;
  readonly contextSnippet: string;
  readonly reason?: string | undefined;
  readonly eventKind?: ShadowEventKind | undefined;
  readonly optionKeys?: readonly string[] | undefined;
  readonly actorId?: string | undefined;
  readonly gateAction?: string | undefined;
  readonly gateReasonCode?: string | undefined;
  readonly gateReceiptSha256?: string | undefined;
  readonly receiptSha256?: string | undefined;
  readonly scrubBeforeAppend?: boolean | undefined;
}

export interface JFlightGateDecisionInput {
  readonly verdict: DecisionEvaluationResult;
  readonly gateDecision: RiskGateDecision;
  readonly questionId: string;
  readonly domain: string;
  readonly contextSnippet: string;
  readonly eventKind?: ShadowEventKind | undefined;
  readonly humanSelectedOption?: string | undefined;
  readonly reason?: string | undefined;
  readonly actorId?: string | undefined;
  readonly timestampIso?: string | undefined;
  readonly requestSha256?: string | undefined;
  readonly whitenedProjection128d?: readonly number[] | Float32Array | undefined;
  readonly scrubBeforeAppend?: boolean | undefined;
}

export interface JFlightRecorder {
  readonly filePath: string;
  readonly chainId: string;
  readonly keyId: string;
  readonly sigAlg: 'ed25519+ml-dsa-65';
  readonly logger: ShadowOverrideLogger;
  readonly pipeline: ZeroPiiPipeline;
  recordEvent(input: JFlightEventInput): Promise<ShadowOverrideEntry>;
  recordGateDecision(input: JFlightGateDecisionInput): Promise<ShadowOverrideEntry>;
  flush(): Promise<void>;
  getAnchorManifest(): AuditAnchorManifest | undefined;
  exportPublicKeys(): JFlightPublicKeys;
  destroy(): void;
}

async function ensureSecureParentDir(filePath: string): Promise<void> {
  const parentDir = path.dirname(path.resolve(filePath));
  await mkdir(parentDir, { recursive: true, mode: 0o700 });
  await chmod(parentDir, 0o700);
}

function toEd25519Pem(pub: KeyObject | string | Buffer): string {
  if (typeof pub === 'string') return pub;
  if (Buffer.isBuffer(pub)) return pub.toString('utf8');
  return pub.export({ format: 'pem', type: 'spki' }).toString();
}

function deriveRequestSha256(seedPayload: unknown): string {
  return createHash('sha256').update(JSON.stringify(seedPayload)).digest('hex');
}

function initFlightKeys(options: JFlightRecorderOptions) {
  const keyId = options.keyId ?? mintCleanHexToken('airlock-pq-', 8);
  const generatedEd = options.ed25519PrivateKey !== undefined ? undefined : generateKeyPairSync('ed25519');
  const edPrivateKey = options.ed25519PrivateKey ?? generatedEd!.privateKey;
  const edPublicKey =
    options.ed25519PublicKey ??
    (generatedEd
      ? generatedEd.publicKey
      : (() => {
          throw new Error('ERR_FLIGHT_RECORDER_ED_PUBKEY: ed25519PublicKey required when ed25519PrivateKey is supplied');
        })());
  const ed25519PublicKeyPem = toEd25519Pem(edPublicKey);
  const ownsMlSigner = options.mlDsa65Signer === undefined;
  const mlSigner =
    options.mlDsa65Signer ??
    createMlDsa65SignerAdapter(options.mlDsa65Seed !== undefined ? { seed: options.mlDsa65Seed } : undefined);
  const mlDsa65PublicKey = mlSigner.publicKey;
  const mlDsa65PublicKeyBase64 = Buffer.from(mlDsa65PublicKey).toString('base64');
  return { keyId, edPrivateKey, ed25519PublicKeyPem, ownsMlSigner, mlSigner, mlDsa65PublicKey, mlDsa65PublicKeyBase64 };
}

export async function createJFlightRecorder(options: JFlightRecorderOptions): Promise<JFlightRecorder> {
  if (typeof options.filePath !== 'string' || options.filePath.trim().length === 0) {
    throw new Error('ERR_FLIGHT_RECORDER_PATH: filePath must be a non-empty string');
  }
  await ensureSecureParentDir(options.filePath);

  const hashSalt = options.hashSalt ?? randomBytes(32).toString('hex');
  if (hashSalt.trim().length < MIN_SHADOW_HASH_SALT_LENGTH) {
    throw new Error(`ERR_FLIGHT_RECORDER_SALT: hashSalt must be >= ${MIN_SHADOW_HASH_SALT_LENGTH} chars`);
  }

  const includeCorporateTin = options.includeCorporateTin ?? true;
  const defaultScrub = options.scrubBeforeAppend ?? true;
  const keys = initFlightKeys(options);
  const pipeline = createZeroPiiPipeline({
    vault: options.piiVault,
    includeCorporateTin,
    knownCanaries: options.knownCanaries,
  });

  const logger = new ShadowOverrideLogger({
    filePath: options.filePath,
    mode: 'reject',
    hashSalt,
    includeCorporateTin,
    maxSnippetChars: options.maxSnippetChars ?? 512,
    ...(options.chainId !== undefined ? { chainId: options.chainId } : {}),
    ...(options.podName !== undefined ? { podName: options.podName } : {}),
    signingKey: {
      keyId: keys.keyId,
      sigAlg: 'ed25519+ml-dsa-65',
      key: keys.edPrivateKey,
      mlDsa65Sign: keys.mlSigner.sign,
    },
  });
  await logger.validateParentDirectory();

  let destroyed = false;
  const assertAlive = (): void => {
    if (destroyed) throw new Error('ERR_FLIGHT_RECORDER_DESTROYED: JFlightRecorder has been destroyed');
  };

  return {
    filePath: options.filePath,
    chainId: logger.chainId,
    keyId: keys.keyId,
    sigAlg: 'ed25519+ml-dsa-65',
    logger,
    pipeline,
    async recordEvent(input: JFlightEventInput): Promise<ShadowOverrideEntry> {
      assertAlive();
      await ensureSecureParentDir(options.filePath);
      const scrubStr = (val: string, field: string): string =>
        (input.scrubBeforeAppend ?? defaultScrub) ? pipeline.scrubText(val, field) : val;
      const questionId = scrubStr(input.questionId, 'questionId');
      const domain = scrubStr(input.domain, 'domain');
      const contextSnippet = scrubStr(input.contextSnippet, 'contextSnippet');
      const reason = input.reason !== undefined ? scrubStr(input.reason, 'reason') : undefined;
      const actorId = input.actorId !== undefined ? scrubStr(input.actorId, 'actorId') : undefined;
      return logger.append({
        ...(input.timestampIso !== undefined ? { timestampIso: input.timestampIso } : {}),
        requestSha256: input.requestSha256 ?? deriveRequestSha256({ questionId, domain, contextSnippet, ts: input.timestampIso ?? '' }),
        questionId,
        modelTopOption: scrubStr(input.modelTopOption, 'modelTopOption'),
        humanSelectedOption: scrubStr(input.humanSelectedOption, 'humanSelectedOption'),
        language: input.language,
        domain,
        contextSnippet,
        ...(reason !== undefined ? { reason } : {}),
        ...(input.eventKind !== undefined ? { eventKind: input.eventKind } : {}),
        ...(input.optionKeys !== undefined ? { optionKeys: input.optionKeys.map((k, idx) => scrubStr(k, `optionKeys[${idx}]`)) } : {}),
        ...(actorId !== undefined ? { actorId } : {}),
        ...(input.gateAction !== undefined ? { gateAction: input.gateAction } : {}),
        ...(input.gateReasonCode !== undefined ? { gateReasonCode: input.gateReasonCode } : {}),
        ...(input.gateReceiptSha256 !== undefined ? { gateReceiptSha256: input.gateReceiptSha256 } : {}),
        ...(input.receiptSha256 !== undefined ? { receiptSha256: input.receiptSha256 } : {}),
      });
    },
    async recordGateDecision(input: JFlightGateDecisionInput): Promise<ShadowOverrideEntry> {
      assertAlive();
      await ensureSecureParentDir(options.filePath);
      const scrubStr = (val: string, field: string): string =>
        (input.scrubBeforeAppend ?? defaultScrub) ? pipeline.scrubText(val, field) : val;
      const rawActorId = input.actorId ?? input.verdict.receipt.actorId;
      const actorId = rawActorId !== undefined ? scrubStr(rawActorId, 'actorId') : undefined;
      const reason = input.reason !== undefined ? scrubStr(input.reason, 'reason') : undefined;
      return logger.appendFromVerdict({
        verdict: input.verdict,
        questionId: input.questionId,
        eventKind: input.eventKind ?? (input.gateDecision.action === 'stepUp' ? 'auto_escalation' : 'verdict_audit'),
        ...(input.humanSelectedOption !== undefined ? { humanSelectedOption: input.humanSelectedOption } : {}),
        contextSnippet: scrubStr(input.contextSnippet, 'contextSnippet'),
        domain: scrubStr(input.domain, 'domain'),
        ...(reason !== undefined ? { reason } : {}),
        ...(input.requestSha256 !== undefined ? { requestSha256: input.requestSha256 } : {}),
        ...(input.timestampIso !== undefined ? { timestampIso: input.timestampIso } : {}),
        ...(input.whitenedProjection128d !== undefined ? { whitenedProjection128d: input.whitenedProjection128d } : {}),
        ...(actorId !== undefined ? { actorId } : {}),
        gateAction: input.gateDecision.action,
        gateReasonCode: input.gateDecision.reasonCode,
        gateReceiptSha256: input.gateDecision.gateReceiptSha256,
      });
    },
    flush: () => logger.flush(),
    getAnchorManifest: () => logger.getAnchorManifest(),
    exportPublicKeys: () =>
      Object.freeze({
        keyId: keys.keyId,
        sigAlg: 'ed25519+ml-dsa-65' as const,
        ed25519PublicKeyPem: keys.ed25519PublicKeyPem,
        mlDsa65PublicKey: new Uint8Array(keys.mlDsa65PublicKey),
        mlDsa65PublicKeyBase64: keys.mlDsa65PublicKeyBase64,
      }),
    destroy(): void {
      if (destroyed) return;
      destroyed = true;
      if (keys.ownsMlSigner) keys.mlSigner.destroy();
      pipeline.destroy();
    },
  };
}

export function recordEvent(recorder: JFlightRecorder, input: JFlightEventInput): Promise<ShadowOverrideEntry> {
  return recorder.recordEvent(input);
}

export function recordGateDecision(
  recorder: JFlightRecorder,
  input: JFlightGateDecisionInput,
): Promise<ShadowOverrideEntry> {
  return recorder.recordGateDecision(input);
}

export function flush(recorder: JFlightRecorder): Promise<void> {
  return recorder.flush();
}

export function getAnchorManifest(recorder: JFlightRecorder): AuditAnchorManifest | undefined {
  return recorder.getAnchorManifest();
}

export function exportPublicKeys(recorder: JFlightRecorder): JFlightPublicKeys {
  return recorder.exportPublicKeys();
}

export function destroy(recorder: JFlightRecorder): void {
  recorder.destroy();
}
