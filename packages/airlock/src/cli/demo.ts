// SPDX-License-Identifier: Apache-2.0
import { randomBytes } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { PiiSessionVault, restoreTokensInRam, scrubFreeTextPii } from '@j-tech-sa/taac';
import {
  AIRLOCK_ERROR_CODES,
  PRCExternalDeniedError,
  ZatcaExternalDeniedError,
  type AirlockProfileId,
} from '../schema/index.js';
import { assertNonPrcAirlockTarget, assertZatcaVatEgressPolicy } from '../policy/index.js';
import { assertZeroRawPiiInText } from '../recorder/index.js';
import {
  generateSovereignProofPack,
  verifySovereignProofPack,
  type AuditVerifyExitCode,
} from '../report/index.js';

export interface AirlockDemoOptions {
  readonly profileId?: AirlockProfileId | undefined;
  readonly outputDir?: string | undefined;
  readonly reportId?: string | undefined;
  readonly cleanupTempDir?: boolean | undefined;
}

export interface AirlockDemoResult {
  readonly ok: boolean;
  readonly profileId: AirlockProfileId;
  readonly elapsedMs: number;
  readonly wanEgressBytes: 0;
  readonly vramMib: 0;
  readonly piiMasking: {
    readonly tokensMinted: number;
    readonly rawPiiLeaked: 0;
    readonly roundTripVerified: boolean;
    readonly ramWiped: boolean;
  };
  readonly policyDenials: {
    readonly nonPrcBlocked: boolean;
    readonly nonPrcErrorCode: string;
    readonly zatcaVatBlocked: boolean;
    readonly zatcaErrorCode: string;
  };
  readonly proofPack: {
    readonly outputDir: string;
    readonly reportId: string;
    readonly keyId: string;
    readonly publicKeyBytes: 1952;
    readonly signatureBytes: 3309;
    readonly verified: boolean;
    readonly exitCode: AuditVerifyExitCode;
    readonly entriesVerified: number;
  };
}

function runPiiMaskingDemo(): AirlockDemoResult['piiMasking'] {
  const sessionSecret = new Uint8Array(randomBytes(32));
  const vault = new PiiSessionVault({ sessionSecret });
  try {
    const sample =
      'Employee 1099000001 IBAN SA0000000000000000000001 phone +966550000001 approved locally.';
    const scrubbed = scrubFreeTextPii(sample, vault, 'ai', 'demo-tenant');
    assertZeroRawPiiInText(scrubbed, 'demo.scrubbed', {
      includeCorporateTin: true,
      knownCanaries: ['1099000001', 'SA0000000000000000000001', '+966550000001'],
    });
    const tokensMinted = (scrubbed.match(/pii_ref:[0-9a-f]{16,}/g) ?? []).length;
    const restored = restoreTokensInRam(scrubbed, vault, 'demo-tenant', { strict: true });
    const restoredText = typeof restored === 'string' ? restored : '';
    const roundTripVerified =
      tokensMinted >= 2 &&
      restoredText.includes('1099000001') &&
      restoredText.includes('SA0000000000000000000001') &&
      restoredText.includes('+966550000001');
    return {
      tokensMinted,
      rawPiiLeaked: 0,
      roundTripVerified,
      ramWiped: true,
    };
  } finally {
    vault.clear();
    sessionSecret.fill(0);
  }
}

function runPolicyDenialsDemo(): AirlockDemoResult['policyDenials'] {
  let nonPrcBlocked = false;
  let nonPrcErrorCode = '';
  try {
    assertNonPrcAirlockTarget({ url: 'https://api.deepseek.com/v1/chat/completions', model: 'deepseek-r1' });
  } catch (err: unknown) {
    if (err instanceof PRCExternalDeniedError) {
      nonPrcBlocked = err.code === AIRLOCK_ERROR_CODES.PRC_EXTERNAL_DENIED;
      nonPrcErrorCode = err.code;
    }
  }

  let zatcaVatBlocked = false;
  let zatcaErrorCode = '';
  try {
    assertZatcaVatEgressPolicy({
      preserveCorporateZatcaVat: true,
      boundaryContext: 'external_egress',
    });
  } catch (err: unknown) {
    if (err instanceof ZatcaExternalDeniedError) {
      zatcaVatBlocked = err.code === AIRLOCK_ERROR_CODES.ZATCA_VAT_PRESERVE_EXTERNAL_DENIED;
      zatcaErrorCode = err.code;
    }
  }

  return {
    nonPrcBlocked,
    nonPrcErrorCode,
    zatcaVatBlocked,
    zatcaErrorCode,
  };
}

export async function runAirlockDemo(options?: AirlockDemoOptions): Promise<AirlockDemoResult> {
  const t0 = performance.now();
  const profileId: AirlockProfileId = options?.profileId ?? 'saudi-sme';
  const ownsTempDir = options?.outputDir === undefined;
  const outputDir =
    options?.outputDir !== undefined
      ? path.resolve(options.outputDir)
      : await mkdtemp(path.join(os.tmpdir(), 'j-airlock-demo-'));

  try {
    const piiMasking = runPiiMaskingDemo();
    const policyDenials = runPolicyDenialsDemo();
    const pack = await generateSovereignProofPack({
      outputDir,
      profileId,
      reportId: options?.reportId ?? 'DEMO-PROOF-001',
    });
    const verification = await verifySovereignProofPack(outputDir);
    const elapsedMs = Math.max(performance.now() - t0, 0.001);
    const ok =
      piiMasking.roundTripVerified &&
      policyDenials.nonPrcBlocked &&
      policyDenials.zatcaVatBlocked &&
      verification.ok &&
      verification.exitCode === 0 &&
      verification.piiFindings === 0;

    return {
      ok,
      profileId,
      elapsedMs,
      wanEgressBytes: 0,
      vramMib: 0,
      piiMasking,
      policyDenials,
      proofPack: {
        outputDir,
        reportId: pack.reportId,
        keyId: pack.keyId,
        publicKeyBytes: pack.publicKeyBytes,
        signatureBytes: pack.signatureBytes,
        verified: verification.ok,
        exitCode: verification.exitCode,
        entriesVerified: verification.entriesVerified,
      },
    };
  } finally {
    if (ownsTempDir && options?.cleanupTempDir !== false) {
      await rm(outputDir, { recursive: true, force: true });
    }
  }
}
