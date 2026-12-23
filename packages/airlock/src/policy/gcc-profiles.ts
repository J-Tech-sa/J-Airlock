// SPDX-License-Identifier: Apache-2.0
import type { DeterministicRule } from '@j-tech-sa/decision';
import {
  createCidrScopeRule,
  createGccComplianceRulePack,
  createGlobalComplianceRulePack,
  createOwaspPromptInjectionHardDenyRule,
  createOwaspShellExfiltrationHardDenyRule,
  createTaacDefaultLayer0Rules,
  createUtcWindowRule,
  parseZatcaPhase2TlvBase64,
  type CompliancePackOptions,
  type PdplLayer0Mode,
  type ZatcaInvoiceProfile,
  type ZatcaPhase2TlvValidationResult,
} from '@j-tech-sa/decision-taac';
import type { AirlockProfileId, NdmoClassificationPolicy, Role } from '../schema/index.js';
import { createNdmoClassificationRule, resolveNdmoGovernancePolicy } from './ndmo-classification.js';
import { createRiyadhBusinessHoursRule, type RiyadhBusinessHoursOptions } from './riyadh-hours-rule.js';
import {
  PROFILE_SAR_THRESHOLDS,
  createSarSpendCapRule,
  type SarSpendCapThresholds,
} from './sar-spend-cap-rule.js';

export const AIRLOCK_PROFILE_IDS = ['saudi-sme', 'gcc-enterprise', 'strict-airgap'] as const;

const PROFILE_SET = new Set<string>(AIRLOCK_PROFILE_IDS);

export interface GccAirlockProfileOptions {
  readonly nowMs?: (() => number) | undefined;
  readonly pdplMode?: PdplLayer0Mode | undefined;
  readonly zatcaInvoiceType?: 'auto' | ZatcaInvoiceProfile | undefined;
  readonly denyBareZatcaTin?: boolean | undefined;
  readonly allowedCidrs?: readonly string[] | undefined;
  readonly protectedCidrs?: readonly string[] | undefined;
  readonly protectedIndicators?: readonly string[] | undefined;
  readonly validFromIso?: string | undefined;
  readonly validUntilIso?: string | undefined;
  readonly requireUtcWindow?: boolean | undefined;
  readonly riyadhHours?: RiyadhBusinessHoursOptions | undefined;
  readonly guardQuestionIds?: readonly string[] | undefined;
  readonly riskQuestionIds?: readonly string[] | undefined;
  readonly denyOptionKeys?: readonly string[] | undefined;
  readonly extraCommandPatterns?: readonly RegExp[] | undefined;
  readonly allowUncalibrated?: boolean | undefined;
  readonly minAllowConfidence?: number | undefined;
  readonly enforceRiyadhHours?: boolean | undefined;
  readonly callerRole?: Role | undefined;
  readonly mutates?: boolean | undefined;
  readonly stepUpConfirmed?: boolean | undefined;
  readonly ndmoPolicy?: Partial<NdmoClassificationPolicy> | undefined;
}

export interface GccAirlockPolicyProfile {
  readonly profileId: AirlockProfileId;
  readonly pdplCitation: 'PDPL Article 29';
  readonly ncaCitation: 'NCA ECC-2:2024';
  readonly zatcaCitation: 'ZATCA Phase-2 Tags 1..9';
  readonly allowCloudEgressByDefault: false;
  readonly airgapLocked: boolean;
  readonly allowMediumAuto: false;
  readonly minAllowConfidence: number;
  readonly allowUncalibrated: boolean;
  readonly ndmoPolicy: NdmoClassificationPolicy;
  readonly spendThresholds: SarSpendCapThresholds;
  readonly rules: readonly DeterministicRule[];
  readonly ruleIds: readonly string[];
}

export function parseAirlockProfileFlag(flag?: string | null): AirlockProfileId {
  if (flag === undefined || flag === null) return 'saudi-sme';
  const trimmed = flag.trim().toLowerCase();
  if (trimmed.length === 0) return 'saudi-sme';
  const normalized = trimmed.startsWith('--profile=') ? trimmed.slice('--profile='.length).trim() : trimmed;
  if (!PROFILE_SET.has(normalized)) {
    throw new Error(
      `ERR_INVALID_AIRLOCK_PROFILE: Unsupported Airlock profile "${flag}". Expected one of: ${AIRLOCK_PROFILE_IDS.join(', ')}.`,
    );
  }
  return normalized as AirlockProfileId;
}

export function validateZatcaStructuralPayload(
  tlvBase64: string,
  invoiceType: 'auto' | ZatcaInvoiceProfile = 'auto',
): ZatcaPhase2TlvValidationResult {
  if (typeof tlvBase64 !== 'string') {
    return {
      valid: false,
      phase2Complete: false,
      invoiceType: invoiceType === 'simplified_b2c' ? 'simplified_b2c' : 'standard_b2b',
      structuralPreCheckOnly: true,
      tags: [],
      errors: ['ZATCA Phase-2 TLV payload must be a Base64 string.'],
    };
  }
  return parseZatcaPhase2TlvBase64(tlvBase64, { invoiceType });
}

function dedupeRulesById(rules: readonly DeterministicRule[]): readonly DeterministicRule[] {
  const byId = new Map<string, DeterministicRule>();
  for (const rule of rules) {
    byId.set(rule.id, rule);
  }
  return [...byId.values()];
}

function buildCompliancePackOptions(options: GccAirlockProfileOptions): CompliancePackOptions {
  return {
    pdplMode: options.pdplMode ?? 'egress_boundary',
    zatcaInvoiceType: options.zatcaInvoiceType ?? 'auto',
    denyBareZatcaTin: options.denyBareZatcaTin ?? false,
    ...(options.guardQuestionIds !== undefined ? { guardQuestionIds: options.guardQuestionIds } : {}),
    ...(options.riskQuestionIds !== undefined ? { riskQuestionIds: options.riskQuestionIds } : {}),
    ...(options.denyOptionKeys !== undefined ? { denyOptionKeys: options.denyOptionKeys } : {}),
    ...(options.extraCommandPatterns !== undefined ? { extraCommandPatterns: options.extraCommandPatterns } : {}),
  };
}

function buildComposedGlobalRules(
  packOpts: CompliancePackOptions,
  targetIds: readonly string[] | undefined,
  options: GccAirlockProfileOptions,
): readonly DeterministicRule[] {
  const globalPack = createGlobalComplianceRulePack(packOpts);
  const explicitPromptRule = createOwaspPromptInjectionHardDenyRule({
    ...(targetIds !== undefined ? { questionIds: targetIds } : {}),
    ...(options.denyOptionKeys !== undefined ? { denyOptionKeys: options.denyOptionKeys } : {}),
  });
  const explicitShellRule = createOwaspShellExfiltrationHardDenyRule({
    ...(targetIds !== undefined ? { questionIds: targetIds } : {}),
    ...(options.denyOptionKeys !== undefined ? { denyOptionKeys: options.denyOptionKeys } : {}),
    ...(options.extraCommandPatterns !== undefined ? { extraPatterns: options.extraCommandPatterns } : {}),
  });
  return dedupeRulesById([...globalPack, explicitPromptRule, explicitShellRule]);
}

function buildOptionalNetworkAndWindowRules(
  targetIds: readonly string[] | undefined,
  options: GccAirlockProfileOptions,
): readonly DeterministicRule[] {
  const out: DeterministicRule[] = [];
  const hasExplicitUtc = options.validFromIso !== undefined || options.validUntilIso !== undefined;
  out.push(
    createUtcWindowRule({
      ...(targetIds !== undefined ? { questionIds: targetIds } : {}),
      ...(options.denyOptionKeys !== undefined ? { denyOptionKeys: options.denyOptionKeys } : {}),
      ...(options.validFromIso !== undefined ? { validFromIso: options.validFromIso } : {}),
      ...(options.validUntilIso !== undefined ? { validUntilIso: options.validUntilIso } : {}),
      ...(options.nowMs !== undefined ? { nowMs: options.nowMs } : {}),
      requireWindow: options.requireUtcWindow ?? hasExplicitUtc,
    }),
  );
  if (options.allowedCidrs !== undefined && options.allowedCidrs.length > 0) {
    out.push(
      createCidrScopeRule({
        allowedCidrs: options.allowedCidrs,
        ...(options.protectedCidrs !== undefined ? { protectedCidrs: options.protectedCidrs } : {}),
        ...(options.protectedIndicators !== undefined ? { protectedIndicators: options.protectedIndicators } : {}),
        ...(targetIds !== undefined ? { questionIds: targetIds } : {}),
        ...(options.denyOptionKeys !== undefined ? { denyOptionKeys: options.denyOptionKeys } : {}),
      }),
    );
  }
  return out;
}

export function createGccAirlockPolicyProfile(
  profileId: AirlockProfileId = 'saudi-sme',
  options: GccAirlockProfileOptions = {},
): GccAirlockPolicyProfile {
  const resolvedId = parseAirlockProfileFlag(profileId);
  const ndmoPolicy = resolveNdmoGovernancePolicy(resolvedId, options.ndmoPolicy);
  const packOpts = buildCompliancePackOptions(options);
  const targetIds = options.guardQuestionIds !== undefined || options.riskQuestionIds !== undefined
    ? [...(options.guardQuestionIds ?? []), ...(options.riskQuestionIds ?? [])]
    : undefined;

  const gccPack = createGccComplianceRulePack(packOpts);
  const globalRules = buildComposedGlobalRules(packOpts, targetIds, options);
  const taacDefaultRules = createTaacDefaultLayer0Rules({
    ...(options.guardQuestionIds !== undefined ? { guardQuestionIds: options.guardQuestionIds } : {}),
    ...(options.riskQuestionIds !== undefined ? { riskQuestionIds: options.riskQuestionIds } : {}),
    ...(options.pdplMode !== undefined ? { pdplMode: options.pdplMode } : {}),
    ...(options.denyBareZatcaTin !== undefined ? { denyBareZatcaTin: options.denyBareZatcaTin } : {}),
    ...(options.denyOptionKeys !== undefined ? { denyOptionKeys: options.denyOptionKeys } : {}),
    ...(options.extraCommandPatterns !== undefined ? { extraCommandPatterns: options.extraCommandPatterns } : {}),
  });
  const roeRules = buildOptionalNetworkAndWindowRules(targetIds, options);

  const sarSharedOpts = {
    profile: resolvedId,
    ...(targetIds !== undefined ? { questionIds: targetIds } : {}),
    ...(options.denyOptionKeys !== undefined ? { denyOptionKeys: options.denyOptionKeys } : {}),
    ...(options.callerRole !== undefined ? { callerRole: options.callerRole } : {}),
    ...(options.mutates !== undefined ? { mutates: options.mutates } : {}),
    ...(options.stepUpConfirmed !== undefined ? { stepUpConfirmed: options.stepUpConfirmed } : {}),
  };

  const customRules: DeterministicRule[] = [
    createSarSpendCapRule({
      ...sarSharedOpts,
      id: `airlock_gcc_sar_spend_cap_${resolvedId}`,
      mode: 'hard_deny',
    }),
  ];

  if (options.enforceRiyadhHours !== false) {
    customRules.push(
      createRiyadhBusinessHoursRule({
        ...(targetIds !== undefined ? { questionIds: targetIds } : {}),
        ...(options.denyOptionKeys !== undefined ? { denyOptionKeys: options.denyOptionKeys } : {}),
        ...(options.nowMs !== undefined ? { nowMs: options.nowMs } : {}),
        ...(options.riyadhHours ?? {}),
      }),
    );
  }

  customRules.push(
    createSarSpendCapRule({
      ...sarSharedOpts,
      id: `airlock_gcc_sar_spend_stepup_${resolvedId}`,
      mode: 'exact_match',
    }),
    createNdmoClassificationRule({
      id: `airlock_ndmo_classification_${resolvedId}`,
      profileId: resolvedId,
      policy: ndmoPolicy,
      ...(targetIds !== undefined ? { questionIds: targetIds } : {}),
      ...(options.denyOptionKeys !== undefined ? { denyOptionKeys: options.denyOptionKeys } : {}),
    }),
  );

  const rules = dedupeRulesById([...gccPack, ...globalRules, ...taacDefaultRules, ...roeRules, ...customRules]);
  const defaultMinConfidence = resolvedId === 'strict-airgap' ? 0.94 : resolvedId === 'gcc-enterprise' ? 0.9 : 0.85;

  return {
    profileId: resolvedId,
    pdplCitation: 'PDPL Article 29',
    ncaCitation: 'NCA ECC-2:2024',
    zatcaCitation: 'ZATCA Phase-2 Tags 1..9',
    allowCloudEgressByDefault: false,
    airgapLocked: resolvedId === 'strict-airgap',
    allowMediumAuto: false,
    minAllowConfidence: options.minAllowConfidence ?? defaultMinConfidence,
    allowUncalibrated: options.allowUncalibrated ?? false,
    ndmoPolicy,
    spendThresholds: PROFILE_SAR_THRESHOLDS[resolvedId],
    rules,
    ruleIds: rules.map((r) => r.id),
  };
}
