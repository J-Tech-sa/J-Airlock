// SPDX-License-Identifier: Apache-2.0
import type { DeterministicRule, DeterministicRuleContext, DeterministicRuleMatch, DeterministicRuleMode } from '@j-tech-sa/decision';
import { resolveHardDenyOptionKey } from '@j-tech-sa/decision-taac';
import { toAsciiDigits } from '@j-tech-sa/taac';
import { ROLE_RANKS, type Role } from '../schema/index.js';

export type AirlockSpendProfileId = 'saudi-sme' | 'gcc-enterprise' | 'strict-airgap';

export interface SarSpendCapThresholds {
  readonly autonomousMaxSar: number;
  readonly teamStepUpMaxSar: number;
  readonly minStepUpRole: Role;
  readonly aboveTeamRole: Role;
}

export const PROFILE_SAR_THRESHOLDS: Readonly<Record<AirlockSpendProfileId, SarSpendCapThresholds>> = Object.freeze({
  'saudi-sme': Object.freeze({ autonomousMaxSar: 2_500, teamStepUpMaxSar: Number.POSITIVE_INFINITY, minStepUpRole: 'team', aboveTeamRole: 'admin' }),
  'gcc-enterprise': Object.freeze({ autonomousMaxSar: 1_000, teamStepUpMaxSar: 25_000, minStepUpRole: 'team', aboveTeamRole: 'admin' }),
  'strict-airgap': Object.freeze({ autonomousMaxSar: 0, teamStepUpMaxSar: 0, minStepUpRole: 'admin', aboveTeamRole: 'admin' }),
});

export interface SarSpendCapOptions {
  readonly id?: string | undefined;
  readonly profile?: AirlockSpendProfileId | undefined;
  readonly questionIds?: readonly string[] | undefined;
  readonly triggerOptionKey?: string | undefined;
  readonly denyOptionKeys?: readonly string[] | undefined;
  readonly mode?: DeterministicRuleMode | undefined;
  readonly hardDenyOnStepUp?: boolean | undefined;
  readonly callerRole?: Role | undefined;
  readonly mutates?: boolean | undefined;
  readonly stepUpConfirmed?: boolean | undefined;
}

export interface SarSpendPolicyInput {
  readonly profile: AirlockSpendProfileId;
  readonly context: DeterministicRuleContext['context'] | string | Readonly<Record<string, unknown>>;
  readonly callerRole?: Role | string | undefined;
  readonly mutates?: boolean | undefined;
  readonly stepUpConfirmed?: boolean | undefined;
  readonly amountSar?: number | undefined;
}

export interface SarSpendEvaluation {
  readonly profile: AirlockSpendProfileId;
  readonly action: 'allow' | 'stepUp' | 'deny';
  readonly httpStatus: 200 | 202 | 403;
  readonly errorCode: 'ERR_FORBIDDEN' | 'ERR_RBAC_DENIED' | 'ERR_INVALID_SPEND_AMOUNT' | null;
  readonly reasonCode: string;
  readonly reason: string;
  readonly callerRole: string;
  readonly callerRank: number;
  readonly requiredRole: Role;
  readonly requiredRoleRank: number;
  readonly amountSar: number | null;
  readonly autonomousMaxSar: number;
  readonly teamStepUpMaxSar: number;
  readonly mutates: boolean;
}

const HALALAS_KEYS = ['amountSarHalalas', 'sessionSpendSarHalalas', 'quotedFareHalalas', 'amountHalalas', 'totalHalalas'] as const;
const SAR_KEYS = ['amountSar', 'amount_sar', 'sessionSpendSar', 'session_spend_sar', 'sarAmount', 'spendSar'] as const;
const SAR_SUFFIX_RE = /(\d[\d,]*(?:\.\d+)?)\s*(?:SAR|riyal(?:s)?|ر\.?س|ريال(?:اً|ا)?(?:\s+سعودي)?)(?=$|[\s،,.;:!?()'"/-])/giu;
const SAR_PREFIX_RE = /(?:^|[\s،,.;:!?()'"-])(?:SAR|ر\.?س)\s*[:=]?\s*(\d[\d,]*(?:\.\d+)?)(?=$|[\s،,.;:!?()'"/-])/giu;
const TARGET_QUESTION_RE = /(?:spend|sar|budget|payment|transfer|expense|invoice|finance|policy|unsafe|safety|risk|guard|route|صرف|ريال|ميزانية|ميزانيه|تحويل|فاتورة|فاتوره|مالي|مخاطر|أمان|امان|حارس|مسار)/iu;

function normalizeNumericText(raw: string): string {
  return toAsciiDigits(raw).replaceAll('\u066C', ',').replaceAll('\u066B', '.');
}

function parsePositiveNumber(raw: unknown): number | null {
  if (typeof raw === 'number') return Number.isFinite(raw) && raw >= 0 ? raw : null;
  if (typeof raw !== 'string') return null;
  const cleaned = normalizeNumericText(raw).replaceAll(',', '').trim();
  if (!/^\d+(?:\.\d+)?$/.test(cleaned)) return null;
  const n = Number(cleaned);
  return Number.isFinite(n) && n >= 0 ? n : null;
}

function getMetadataRecord(context: SarSpendPolicyInput['context']): Readonly<Record<string, unknown>> | undefined {
  if (typeof context !== 'object' || context === null) return undefined;
  if ('metadata' in context && typeof context.metadata === 'object' && context.metadata !== null) {
    return context.metadata as Readonly<Record<string, unknown>>;
  }
  return 'text' in context ? undefined : (context as Readonly<Record<string, unknown>>);
}

function hasMalformedSpendValue(meta: Readonly<Record<string, unknown>> | undefined): boolean {
  if (!meta) return false;
  for (const key of [...HALALAS_KEYS, ...SAR_KEYS]) {
    if (Object.hasOwn(meta, key) && meta[key] !== undefined && parsePositiveNumber(meta[key]) === null) return true;
  }
  return false;
}

export function parseSarAmountFromInput(
  context: DeterministicRuleContext['context'] | string | Readonly<Record<string, unknown>>,
): number | null {
  const meta = getMetadataRecord(context);
  let maxSar: number | null = null;
  const trackSar = (candidate: number | null): void => {
    if (candidate !== null) maxSar = maxSar === null ? candidate : Math.max(maxSar, candidate);
  };
  if (meta) {
    for (const key of HALALAS_KEYS) {
      if (Object.hasOwn(meta, key) && meta[key] !== undefined) {
        const val = parsePositiveNumber(meta[key]);
        trackSar(val !== null ? val / 100 : null);
      }
    }
    for (const key of SAR_KEYS) {
      if (Object.hasOwn(meta, key) && meta[key] !== undefined) trackSar(parsePositiveNumber(meta[key]));
    }
    if (Object.hasOwn(meta, 'amount') && meta.amount !== undefined && typeof meta.currency === 'string' && /^(?:SAR|ر\.?س)$/i.test(meta.currency.trim())) {
      trackSar(parsePositiveNumber(meta.amount));
    }
  }
  if (maxSar !== null) return maxSar;
  const text = typeof context === 'string' ? context : typeof context === 'object' && context !== null && 'text' in context && typeof context.text === 'string' ? context.text : '';
  if (!text) return null;
  const norm = normalizeNumericText(text);
  for (const re of [SAR_SUFFIX_RE, SAR_PREFIX_RE]) {
    re.lastIndex = 0;
    for (const m of norm.matchAll(re)) trackSar(parsePositiveNumber(m[1]));
  }
  return maxSar;
}

export function evaluateSarSpendPolicy(input: SarSpendPolicyInput): SarSpendEvaluation {
  const thresholds = PROFILE_SAR_THRESHOLDS[input.profile];
  const meta = getMetadataRecord(input.context);
  const mutates = input.mutates !== undefined ? input.mutates : !(meta?.mutates === false || meta?.readOnly === true);
  const callerRole = input.callerRole !== undefined ? input.callerRole : typeof meta?.callerRole === 'string' ? meta.callerRole : 'user';
  const callerRank = Object.hasOwn(ROLE_RANKS, callerRole) ? ROLE_RANKS[callerRole as Role] : 0;
  const amountSar = input.amountSar ?? parseSarAmountFromInput(input.context);

  const build = (
    action: SarSpendEvaluation['action'],
    httpStatus: SarSpendEvaluation['httpStatus'],
    errorCode: SarSpendEvaluation['errorCode'],
    reasonCode: string,
    requiredRole: Role,
    reason: string,
  ): SarSpendEvaluation => ({
    profile: input.profile,
    action,
    httpStatus,
    errorCode,
    reasonCode,
    reason,
    callerRole,
    callerRank,
    requiredRole,
    requiredRoleRank: ROLE_RANKS[requiredRole],
    amountSar,
    autonomousMaxSar: thresholds.autonomousMaxSar,
    teamStepUpMaxSar: thresholds.teamStepUpMaxSar,
    mutates,
  });

  if (callerRank === 0) return build('deny', 403, 'ERR_RBAC_DENIED', 'SAR_INVALID_CALLER_ROLE', 'user', `Unknown callerRole "${callerRole}" rejected fail-closed.`);
  if (mutates && callerRank <= ROLE_RANKS.auditor) return build('deny', 403, 'ERR_FORBIDDEN', 'SAR_AUDITOR_READONLY_FORBIDDEN', 'user', 'Auditor role (rank 15) is strictly read-only (403 ERR_FORBIDDEN).');
  if (!mutates) return build('allow', 200, null, 'SAR_READ_ONLY_ALLOWED', callerRole as Role, 'Read-only operation allowed without spend mutation.');
  if (hasMalformedSpendValue(meta) || (input.amountSar !== undefined && (!Number.isFinite(input.amountSar) || input.amountSar < 0))) {
    return build('deny', 403, 'ERR_INVALID_SPEND_AMOUNT', 'SAR_MALFORMED_AMOUNT', 'admin', 'Malformed or negative SAR spend amount rejected fail-closed.');
  }

  const effectiveAmount = amountSar ?? 0;
  if (input.profile !== 'strict-airgap' && effectiveAmount <= thresholds.autonomousMaxSar) {
    return build('allow', 200, null, 'SAR_WITHIN_AUTONOMOUS_CAP', 'user', `${effectiveAmount} SAR is within ${input.profile} autonomous cap (${thresholds.autonomousMaxSar} SAR).`);
  }

  const requiredRole: Role = effectiveAmount > thresholds.teamStepUpMaxSar ? thresholds.aboveTeamRole : thresholds.minStepUpRole;
  const requiredRank = ROLE_RANKS[requiredRole];
  const stepUpConfirmed = input.stepUpConfirmed === true || meta?.stepUpConfirmed === true;
  if (stepUpConfirmed) {
    if (callerRank < requiredRank) {
      return build('deny', 403, 'ERR_RBAC_DENIED', 'SAR_STEP_UP_INSUFFICIENT_ROLE', requiredRole, `Role "${callerRole}" (rank ${callerRank}) cannot confirm ${effectiveAmount} SAR spend requiring "${requiredRole}" (rank ${requiredRank}).`);
    }
    return build('allow', 200, null, 'SAR_STEP_UP_CONFIRMED', requiredRole, `Step-up confirmed by "${callerRole}" for ${effectiveAmount} SAR under ${input.profile}.`);
  }

  return build(
    'stepUp',
    202,
    null,
    input.profile === 'strict-airgap' ? 'SAR_STRICT_AIRGAP_STEP_UP' : 'SAR_SPEND_CAP_STEP_UP',
    requiredRole,
    `${input.profile} requires "${requiredRole}" (rank ${requiredRank}) step-up approval for ${effectiveAmount} SAR mutation (autonomousMaxSar=${thresholds.autonomousMaxSar}).`,
  );
}

function resolveStepUpOptionKey(input: DeterministicRuleContext): string | undefined {
  for (const candidate of ['high', 'medium', 'step_up', 'stepUp', 'مرتفع', 'متوسط']) {
    if (input.optionKeys.includes(candidate)) return candidate;
  }
  return undefined;
}

export function createSarSpendCapRule(options: SarSpendCapOptions = {}): DeterministicRule {
  const profile = options.profile ?? 'saudi-sme';
  const mode: DeterministicRuleMode = options.mode ?? 'hard_deny';
  const id = options.id ?? `airlock_gcc_sar_spend_cap_${profile}`;

  return {
    id,
    mode,
    ...(options.questionIds !== undefined ? { questionIds: options.questionIds } : {}),
    evaluate(input: DeterministicRuleContext): DeterministicRuleMatch | null {
      const targeted = options.questionIds !== undefined ? options.questionIds.includes(input.questionId) : TARGET_QUESTION_RE.test(input.questionId);
      if (!targeted) return null;

      const evalRes = evaluateSarSpendPolicy({
        profile,
        context: input.context,
        ...(options.callerRole !== undefined ? { callerRole: options.callerRole } : {}),
        ...(options.mutates !== undefined ? { mutates: options.mutates } : {}),
        ...(options.stepUpConfirmed !== undefined ? { stepUpConfirmed: options.stepUpConfirmed } : {}),
      });

      if (evalRes.action === 'deny') {
        const optionKey = resolveHardDenyOptionKey(input, options.triggerOptionKey, options.denyOptionKeys);
        return optionKey ? { optionKey, ruleId: id, reason: evalRes.reason } : null;
      }
      if (evalRes.action === 'stepUp') {
        if (mode === 'exact_match') {
          const optionKey = resolveStepUpOptionKey(input);
          return optionKey ? { optionKey, ruleId: id, reason: evalRes.reason } : null;
        }
        if (options.hardDenyOnStepUp === true) {
          const optionKey = resolveHardDenyOptionKey(input, options.triggerOptionKey, options.denyOptionKeys);
          return optionKey ? { optionKey, ruleId: id, reason: evalRes.reason } : null;
        }
      }
      return null;
    },
  };
}
