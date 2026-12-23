// SPDX-License-Identifier: Apache-2.0
import type { NdmoDataClassification } from './config.js';

export const AIRLOCK_ERROR_CODES = Object.freeze({
  EGRESS_DISABLED: 'ERR_AIRLOCK_EGRESS_DISABLED',
  EXTERNAL_ABSENT: 'ERR_EXTERNAL_ABSENT',
  SOVEREIGN_AIRGAP_LOCKED: 'ERR_SOVEREIGN_AIRGAP_LOCKED',
  PRC_EXTERNAL_DENIED: 'ERR_PRC_EXTERNAL_DENIED',
  ZATCA_VAT_PRESERVE_EXTERNAL_DENIED: 'ERR_ZATCA_VAT_PRESERVE_EXTERNAL_DENIED',
  EXTERNAL_URL_INVALID: 'ERR_EXTERNAL_URL_INVALID',
  EXTERNAL_USERINFO_BLOCKED: 'ERR_EXTERNAL_USERINFO_BLOCKED',
  EXTERNAL_REDIRECT_BLOCKED: 'ERR_EXTERNAL_REDIRECT_BLOCKED',
  EXTERNAL_SSRF_DENIED: 'ERR_EXTERNAL_SSRF_DENIED',
  BUDGET_EXCEEDED: 'ERR_AIRLOCK_BUDGET_EXCEEDED',
  LOOP_TRIPPED: 'ERR_AIRLOCK_LOOP_TRIPPED',
  PII_HANDLE_CORRUPTED: 'ERR_PII_HANDLE_CORRUPTED',
  UNKNOWN_PII_REF: 'ERR_UNKNOWN_PII_REF',
  PDPL_UNMASKED_PII: 'ERR_PDPL_UNMASKED_PII',
  FORBIDDEN: 'ERR_FORBIDDEN',
  EXTERNAL_RUNTIME_FAILED: 'ERR_EXTERNAL_RUNTIME_FAILED',
  WAN_EGRESS_NONZERO: 'ERR_WAN_EGRESS_NONZERO',
  DRYRUN_STATE_DRIFT: 'ERR_DRYRUN_STATE_DRIFT',
  NEEDS_UNDO_HANDLER: 'ERR_NEEDS_UNDO_HANDLER',
  COMPENSATION_FAILED: 'ERR_COMPENSATION_FAILED',
  PROXY_SSRF_DENIED: 'ERR_PROXY_SSRF_DENIED',
  RBAC_DENIED: 'ERR_RBAC_DENIED',
  ABORTED: 'ERR_ABORTED',
  UNDO_RESUME_CONFLICT: 'ERR_UNDO_RESUME_CONFLICT',
  NDMO_CLASSIFICATION_DENIED: 'ERR_NDMO_CLASSIFICATION_DENIED',
} as const);

export type AirlockErrorCode = (typeof AIRLOCK_ERROR_CODES)[keyof typeof AIRLOCK_ERROR_CODES];

export interface AirlockErrorOptions {
  readonly status?: number | undefined;
  readonly details?: Readonly<Record<string, unknown>> | undefined;
  readonly cause?: unknown;
}

export class AirlockError extends Error {
  readonly code: AirlockErrorCode;
  readonly status: number;
  readonly details: Readonly<Record<string, unknown>> | undefined;

  constructor(code: AirlockErrorCode, message: string, options?: AirlockErrorOptions) {
    super(message, options?.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = new.target.name;
    this.code = code;
    this.status = options?.status ?? 500;
    this.details = options?.details;
  }
}

export class AirlockEgressDisabledError extends AirlockError {
  constructor(
    detail = 'Door 1 external egress is disabled or air-gapped (0 tokens generated, 0.0 B WAN egress)',
    reasonCode: 'ERR_EXTERNAL_ABSENT' | 'ERR_SOVEREIGN_AIRGAP_LOCKED' = AIRLOCK_ERROR_CODES.EXTERNAL_ABSENT,
  ) {
    super(AIRLOCK_ERROR_CODES.EGRESS_DISABLED, `${detail} (${reasonCode})`, {
      status: 503,
      details: { reasonCode, tokensGenerated: 0, wanEgressBytes: 0 },
    });
  }
}

export type PrcBlockReason = 'prc_host' | 'prc_model' | 'prc_ipv4' | 'prc_ipv6';

export class PRCExternalDeniedError extends AirlockError {
  readonly prcBlockReason: PrcBlockReason;

  constructor(message: string, prcBlockReason: PrcBlockReason, details?: Readonly<Record<string, unknown>>) {
    super(AIRLOCK_ERROR_CODES.PRC_EXTERNAL_DENIED, message, {
      status: 403,
      details: { prcBlockReason, wanEgressBytes: 0, ...(details ?? {}) },
    });
    this.prcBlockReason = prcBlockReason;
  }
}

export class ZatcaExternalDeniedError extends AirlockError {
  constructor(
    message = 'Preserving corporate ZATCA VAT numbers is denied on external egress under Saudi PDPL Article 29',
  ) {
    super(AIRLOCK_ERROR_CODES.ZATCA_VAT_PRESERVE_EXTERNAL_DENIED, message, {
      status: 403,
      details: { wanEgressBytes: 0 },
    });
  }
}

export type SsrfBlockReason = 'metadata_ip' | 'private_ip' | 'userinfo' | 'redirect' | 'scheme' | 'reserved_port';

export class ExternalSsrfDeniedError extends AirlockError {
  readonly ssrfBlockReason: SsrfBlockReason;

  constructor(
    code:
      | typeof AIRLOCK_ERROR_CODES.EXTERNAL_URL_INVALID
      | typeof AIRLOCK_ERROR_CODES.EXTERNAL_USERINFO_BLOCKED
      | typeof AIRLOCK_ERROR_CODES.EXTERNAL_REDIRECT_BLOCKED
      | typeof AIRLOCK_ERROR_CODES.EXTERNAL_SSRF_DENIED,
    message: string,
    ssrfBlockReason: SsrfBlockReason,
    details?: Readonly<Record<string, unknown>>,
  ) {
    super(code, message, {
      status: 403,
      details: { ssrfBlockReason, wanEgressBytes: 0, ...(details ?? {}) },
    });
    this.ssrfBlockReason = ssrfBlockReason;
  }
}

export type BudgetLimitKind = 'spend_cap' | 'token_cap' | 'turn_cap' | 'egress_cap';

export class AirlockBudgetExceededError extends AirlockError {
  readonly limitKind: BudgetLimitKind;

  constructor(message: string, limitKind: BudgetLimitKind, details?: Readonly<Record<string, unknown>>) {
    super(AIRLOCK_ERROR_CODES.BUDGET_EXCEEDED, message, {
      status: 429,
      details: { limitKind, wanEgressBytes: 0, ...(details ?? {}) },
    });
    this.limitKind = limitKind;
  }
}

export type LoopTripKind = 'identical_call' | 'oscillating' | 'retry_storm';

export class AirlockLoopTrippedError extends AirlockError {
  readonly tripKind: LoopTripKind;

  constructor(message: string, tripKind: LoopTripKind, details?: Readonly<Record<string, unknown>>) {
    super(AIRLOCK_ERROR_CODES.LOOP_TRIPPED, message, {
      status: 429,
      details: { tripKind, wanEgressBytes: 0, ...(details ?? {}) },
    });
    this.tripKind = tripKind;
  }
}

export class PiiHandleCorruptedError extends AirlockError {
  constructor(message: string, details?: Readonly<Record<string, unknown>>) {
    super(AIRLOCK_ERROR_CODES.PII_HANDLE_CORRUPTED, message, {
      status: 400,
      details: { wanEgressBytes: 0, ...(details ?? {}) },
    });
  }
}

export class AirlockForbiddenError extends AirlockError {
  constructor(message: string, details?: Readonly<Record<string, unknown>>) {
    super(AIRLOCK_ERROR_CODES.FORBIDDEN, message, {
      status: 403,
      details: { wanEgressBytes: 0, ...(details ?? {}) },
    });
  }
}

export class DryRunStateDriftError extends AirlockError {
  constructor(message: string, details?: Readonly<Record<string, unknown>>) {
    super(AIRLOCK_ERROR_CODES.DRYRUN_STATE_DRIFT, message, {
      status: 409,
      details: { wanEgressBytes: 0, ...(details ?? {}) },
    });
  }
}

export class NeedsUndoHandlerError extends AirlockError {
  constructor(message: string, details?: Readonly<Record<string, unknown>>) {
    super(AIRLOCK_ERROR_CODES.NEEDS_UNDO_HANDLER, message, {
      status: 403,
      details: { wanEgressBytes: 0, ...(details ?? {}) },
    });
  }
}

export class CompensationFailedError extends AirlockError {
  constructor(message: string, details?: Readonly<Record<string, unknown>>) {
    super(AIRLOCK_ERROR_CODES.COMPENSATION_FAILED, message, {
      status: 500,
      details: { wanEgressBytes: 0, ...(details ?? {}) },
    });
  }
}

export class ProxySsrfDeniedError extends AirlockError {
  constructor(message: string, details?: Readonly<Record<string, unknown>>) {
    super(AIRLOCK_ERROR_CODES.PROXY_SSRF_DENIED, message, {
      status: 403,
      details: { wanEgressBytes: 0, ...(details ?? {}) },
    });
  }
}

export class RbacDeniedError extends AirlockError {
  constructor(message: string, details?: Readonly<Record<string, unknown>>) {
    super(AIRLOCK_ERROR_CODES.RBAC_DENIED, message, {
      status: 403,
      details: { wanEgressBytes: 0, ...(details ?? {}) },
    });
  }
}

export class AirlockAbortedError extends AirlockError {
  constructor(message = 'ERR_ABORTED: Operation cancelled via AbortSignal', details?: Readonly<Record<string, unknown>>) {
    super(AIRLOCK_ERROR_CODES.ABORTED, message, {
      status: 499,
      details: { wanEgressBytes: 0, ...(details ?? {}) },
    });
  }
}

export class UndoResumeConflictError extends AirlockError {
  constructor(message: string, details?: Readonly<Record<string, unknown>>) {
    super(AIRLOCK_ERROR_CODES.UNDO_RESUME_CONFLICT, message, {
      status: 409,
      details: { wanEgressBytes: 0, ...(details ?? {}) },
    });
  }
}

export class NdmoClassificationDeniedError extends AirlockError {
  readonly classification: NdmoDataClassification | 'unlabeled';
  readonly maxAllowedExternalClassification: NdmoDataClassification;

  constructor(
    message: string,
    classification: NdmoDataClassification | 'unlabeled',
    maxAllowedExternalClassification: NdmoDataClassification,
    details?: Readonly<Record<string, unknown>>,
  ) {
    super(AIRLOCK_ERROR_CODES.NDMO_CLASSIFICATION_DENIED, message, {
      status: 403,
      details: {
        classification,
        maxAllowedExternalClassification,
        retentionDays: details?.['retentionDays'],
        boundaryContext: details?.['boundaryContext'] ?? 'external_egress',
        wanEgressBytes: 0,
        ...(details ?? {}),
      },
    });
    this.classification = classification;
    this.maxAllowedExternalClassification = maxAllowedExternalClassification;
  }
}
