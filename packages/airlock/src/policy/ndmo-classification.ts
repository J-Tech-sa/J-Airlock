// SPDX-License-Identifier: Apache-2.0
import type { DeterministicRule, DeterministicRuleContext, DeterministicRuleMatch } from '@j-tech-sa/decision';
import { resolveHardDenyOptionKey } from '@j-tech-sa/decision-taac';
import {
  NDMO_CLASSIFICATION_RANKS,
  NDMO_DATA_CLASSIFICATIONS,
  NdmoClassificationDeniedError,
  type AirlockProfileId,
  type BoundaryContext,
  type NdmoClassificationPolicy,
  type NdmoDataClassification,
} from '../schema/index.js';

const NDMO_CLASSIFICATION_SET = new Set<string>(NDMO_DATA_CLASSIFICATIONS);

export const PROFILE_NDMO_POLICIES: Readonly<Record<AirlockProfileId, NdmoClassificationPolicy>> = Object.freeze({
  'saudi-sme': Object.freeze({
    maxExternalClassification: 'public',
    allowExternalForUnlabeled: true,
  }),
  'gcc-enterprise': Object.freeze({
    maxExternalClassification: 'public',
    allowExternalForUnlabeled: true,
  }),
  'strict-airgap': Object.freeze({
    maxExternalClassification: 'public',
    allowExternalForUnlabeled: true,
  }),
});

export interface AssertNdmoEgressPolicyInput {
  readonly classification?: NdmoDataClassification | string | undefined;
  readonly retentionDays?: number | undefined;
  readonly boundaryContext: BoundaryContext;
  readonly profileId?: AirlockProfileId | undefined;
  readonly policy?: Partial<NdmoClassificationPolicy> | undefined;
}

export interface ResolvedNdmoStamp {
  readonly classification?: NdmoDataClassification | undefined;
  readonly retentionDays?: number | undefined;
  readonly maxExternalClassification: NdmoDataClassification;
  readonly allowed: true;
}

export interface NdmoClassificationRuleOptions {
  readonly id?: string | undefined;
  readonly profileId?: AirlockProfileId | undefined;
  readonly policy?: Partial<NdmoClassificationPolicy> | undefined;
  readonly questionIds?: readonly string[] | undefined;
  readonly triggerOptionKey?: string | undefined;
  readonly denyOptionKeys?: readonly string[] | undefined;
}

export function parseNdmoClassification(raw: string | undefined | null): NdmoDataClassification | undefined {
  if (raw === undefined || raw === null) return undefined;
  const normalized = raw.trim().toLowerCase();
  if (normalized.length === 0) {
    throw new RangeError(
      `ERR_INVALID_NDMO_CLASSIFICATION: Empty NDMO classification. Expected one of: ${NDMO_DATA_CLASSIFICATIONS.join(', ')}.`,
    );
  }
  if (!NDMO_CLASSIFICATION_SET.has(normalized)) {
    throw new RangeError(
      `ERR_INVALID_NDMO_CLASSIFICATION: Unsupported NDMO classification "${raw}". Expected one of: ${NDMO_DATA_CLASSIFICATIONS.join(', ')}.`,
    );
  }
  return normalized as NdmoDataClassification;
}

export function validateNdmoRetentionDays(days: number | undefined | null): number | undefined {
  if (days === undefined || days === null) return undefined;
  if (typeof days !== 'number' || !Number.isInteger(days) || days < 0 || days > 36500) {
    throw new RangeError(
      `ERR_INVALID_NDMO_RETENTION_DAYS: retentionDays must be an integer between 0 and 36500 (got ${String(days)}).`,
    );
  }
  return days;
}

export function resolveNdmoGovernancePolicy(
  profileId: AirlockProfileId = 'saudi-sme',
  override?: Partial<NdmoClassificationPolicy>,
): NdmoClassificationPolicy {
  const base = PROFILE_NDMO_POLICIES[profileId];
  const maxExternalClassification =
    override?.maxExternalClassification !== undefined
      ? (parseNdmoClassification(override.maxExternalClassification) ?? base.maxExternalClassification)
      : base.maxExternalClassification;
  const allowExternalForUnlabeled =
    override?.allowExternalForUnlabeled !== undefined
      ? Boolean(override.allowExternalForUnlabeled)
      : base.allowExternalForUnlabeled;
  const defaultRetentionDays = validateNdmoRetentionDays(override?.defaultRetentionDays ?? base.defaultRetentionDays);

  return Object.freeze({
    maxExternalClassification,
    allowExternalForUnlabeled,
    ...(defaultRetentionDays !== undefined ? { defaultRetentionDays } : {}),
  });
}

export function assertNdmoEgressPolicy(input: AssertNdmoEgressPolicyInput): ResolvedNdmoStamp {
  const classification = parseNdmoClassification(input.classification);
  const explicitRetentionDays = validateNdmoRetentionDays(input.retentionDays);
  const policy = resolveNdmoGovernancePolicy(input.profileId ?? 'saudi-sme', input.policy);
  const effectiveRetentionDays = explicitRetentionDays ?? policy.defaultRetentionDays;

  if (input.boundaryContext === 'internal_onprem') {
    return Object.freeze({
      ...(classification !== undefined ? { classification } : {}),
      ...(effectiveRetentionDays !== undefined ? { retentionDays: effectiveRetentionDays } : {}),
      maxExternalClassification: policy.maxExternalClassification,
      allowed: true as const,
    });
  }

  const sharedDetails = {
    boundaryContext: input.boundaryContext,
    ...(effectiveRetentionDays !== undefined ? { retentionDays: effectiveRetentionDays } : {}),
  };

  if (classification === undefined) {
    if (!policy.allowExternalForUnlabeled) {
      throw new NdmoClassificationDeniedError(
        `Unlabeled payload denied on external egress; NDMO policy requires an explicit label up to '${policy.maxExternalClassification}'`,
        'unlabeled',
        policy.maxExternalClassification,
        sharedDetails,
      );
    }
  } else if (NDMO_CLASSIFICATION_RANKS[classification] > NDMO_CLASSIFICATION_RANKS[policy.maxExternalClassification]) {
    throw new NdmoClassificationDeniedError(
      `NDMO classification '${classification}' exceeds max allowed external egress tier '${policy.maxExternalClassification}'`,
      classification,
      policy.maxExternalClassification,
      sharedDetails,
    );
  }

  return Object.freeze({
    ...(classification !== undefined ? { classification } : {}),
    ...(effectiveRetentionDays !== undefined ? { retentionDays: effectiveRetentionDays } : {}),
    maxExternalClassification: policy.maxExternalClassification,
    allowed: true as const,
  });
}

export function createNdmoClassificationRule(options: NdmoClassificationRuleOptions = {}): DeterministicRule {
  const id = options.id ?? 'airlock_ndmo_classification_guard';
  const profileId = options.profileId ?? 'saudi-sme';
  const resolvedPolicy = resolveNdmoGovernancePolicy(profileId, options.policy);

  return {
    id,
    mode: 'hard_deny',
    ...(options.questionIds !== undefined ? { questionIds: options.questionIds } : {}),
    evaluate(input: DeterministicRuleContext): DeterministicRuleMatch | null {
      if (options.questionIds !== undefined && !options.questionIds.includes(input.questionId)) {
        return null;
      }

      const meta = input.context.metadata;
      const rawClassification =
        meta !== undefined && Object.hasOwn(meta, 'ndmoClassification') ? meta['ndmoClassification'] : undefined;
      const rawRetentionDays =
        meta !== undefined && Object.hasOwn(meta, 'retentionDays') ? meta['retentionDays'] : undefined;
      const rawBoundary =
        meta !== undefined && Object.hasOwn(meta, 'boundaryContext') ? meta['boundaryContext'] : undefined;
      const boundaryContext: BoundaryContext =
        rawBoundary === 'internal_onprem' ? 'internal_onprem' : 'external_egress';

      if (
        rawClassification === undefined &&
        rawRetentionDays === undefined &&
        (boundaryContext === 'internal_onprem' || resolvedPolicy.allowExternalForUnlabeled)
      ) {
        return null;
      }

      const optionKey = resolveHardDenyOptionKey(input, options.triggerOptionKey, options.denyOptionKeys);
      if (optionKey === undefined) return null;

      if (rawClassification !== undefined && typeof rawClassification !== 'string') {
        return {
          optionKey,
          ruleId: id,
          reason: 'ERR_INVALID_NDMO_CLASSIFICATION: metadata.ndmoClassification must be a string.',
        };
      }
      if (rawRetentionDays !== undefined && typeof rawRetentionDays !== 'number') {
        return {
          optionKey,
          ruleId: id,
          reason: 'ERR_INVALID_NDMO_RETENTION_DAYS: metadata.retentionDays must be an integer between 0 and 36500.',
        };
      }

      try {
        assertNdmoEgressPolicy({
          classification: rawClassification,
          retentionDays: rawRetentionDays,
          boundaryContext,
          profileId,
          policy: resolvedPolicy,
        });
        return null;
      } catch (err: unknown) {
        return {
          optionKey,
          ruleId: id,
          reason: err instanceof Error ? err.message : 'NDMO classification policy denied external egress.',
        };
      }
    },
  };
}
