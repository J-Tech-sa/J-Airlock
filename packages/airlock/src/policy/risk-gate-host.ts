// SPDX-License-Identifier: Apache-2.0
import {
  createDecisionEngine,
  fitBonferroniMinZeroErrorSamples,
  fitSelectiveThresholdForMaxError,
  parseSplitConformalArtifact,
  verifyVerdictReceiptSha256,
  type DecisionBackend,
  type DecisionEngine,
  type DecisionEvaluationResult,
  type DecisionRequest,
  type DeterministicRule,
  type OodIndexArtifact,
  type SelectivePredictionSample,
  type SelectiveThresholdFitResult,
  type SplitConformalArtifact,
  type Stage0Embedder,
  type StratifiedTemperatureCalibrator,
  type WhitenedMahalanobisBallTree,
} from '@j-tech-sa/decision';
import {
  computeGateReceiptSha256,
  createDecisionRiskGate,
  createOodDriftMonitor,
  evaluateDecisionGate,
  verifyGateReceiptSha256,
  type DecisionRiskGate,
  type DecisionRiskGateOptions,
  type OodDriftMonitor,
  type OodDriftMonitorOptions,
  type OodDriftSnapshot,
  type RiskGateDecision,
} from '@j-tech-sa/decision-taac';
import { checkRbac, z } from '@j-tech-sa/taac';
import {
  AirlockEgressDisabledError,
  ROLE_RANKS,
  type AirlockProfileId,
  type Role,
} from '../schema/index.js';
import { createGccAirlockPolicyProfile, type GccAirlockPolicyProfile } from './gcc-profiles.js';
import { evaluateSarSpendPolicy, type SarSpendEvaluation } from './sar-spend-cap-rule.js';

z.config({ jitless: true });

export function configureJitlessZod(): typeof z {
  z.config({ jitless: true });
  return z;
}

export interface ColdStartConformalCheckOptions {
  readonly samples?: readonly SelectivePredictionSample[] | undefined;
  readonly calibrationSamples?: number | undefined;
  readonly maxError?: number | undefined;
  readonly delta?: number | undefined;
  readonly gridSize?: number | undefined;
  readonly rawArtifact?: unknown;
}

export interface ColdStartConformalCheckResult {
  readonly maxError: number;
  readonly delta: number;
  readonly minZeroErrorSamples: number;
  readonly sampleCount: number;
  readonly coldStartBlocked: boolean;
  readonly feasible: boolean;
  readonly restoredThreshold: number;
  readonly rawSerializedThreshold: number | null;
  readonly parsedArtifact?: SplitConformalArtifact | undefined;
  readonly selectiveFit?: SelectiveThresholdFitResult | undefined;
  readonly recommendedAction: 'allow' | 'stepUp';
  readonly reason: string;
}

export interface AirlockRiskGateHostOptions {
  readonly backend?: DecisionBackend | undefined;
  readonly calibrator?: StratifiedTemperatureCalibrator | undefined;
  readonly conformalQuantiles?: SplitConformalArtifact | unknown;
  readonly oodIndex?: WhitenedMahalanobisBallTree | OodIndexArtifact | undefined;
  readonly oodEmbedder?: Stage0Embedder | undefined;
  readonly conformalAlpha?: number | undefined;
  readonly riskGateOptions?: DecisionRiskGateOptions | undefined;
  readonly driftMonitorOptions?: OodDriftMonitorOptions | undefined;
  readonly coldStartMaxError?: number | undefined;
  readonly coldStartDelta?: number | undefined;
  readonly extraRules?: readonly DeterministicRule[] | undefined;
}

export interface AirlockPolicyEvaluationInput {
  readonly request: DecisionRequest;
  readonly callerRole?: Role | undefined;
  readonly actorId?: string | undefined;
  readonly mutates?: boolean | undefined;
  readonly stepUpConfirmed?: boolean | undefined;
  readonly amountSar?: number | undefined;
  readonly signal?: AbortSignal | undefined;
}

export interface AirlockPolicyEvaluationResult {
  readonly profileId: AirlockProfileId;
  readonly verdict: DecisionEvaluationResult;
  readonly gateDecision: RiskGateDecision;
  readonly sarEvaluation: SarSpendEvaluation;
  readonly driftSnapshot: OodDriftSnapshot;
  readonly coldStartStatus: ColdStartConformalCheckResult | null;
  readonly verdictReceiptVerified: boolean;
  readonly gateReceiptVerified: boolean;
  readonly httpStatus: 200 | 202 | 403;
  readonly errorCode: string | null;
}

export interface AirlockRbacCheckResult {
  readonly callerRole: Role;
  readonly minRole: Role;
  readonly callerRank: number;
  readonly requiredRank: number;
}

export function enforceAirlockRbac(callerRole: Role, minRole: Role, mutates?: boolean): AirlockRbacCheckResult {
  const effectiveMutates = mutates ?? (minRole !== 'auditor');
  checkRbac(callerRole, { policy: { minRole }, mutates: effectiveMutates });
  return { callerRole, minRole, callerRank: ROLE_RANKS[callerRole], requiredRank: ROLE_RANKS[minRole] };
}

export function evaluateColdStartConformalFloor(options: ColdStartConformalCheckOptions = {}): ColdStartConformalCheckResult {
  const maxError = options.maxError ?? 0.05;
  const delta = options.delta ?? 0.10;
  const gridSize = options.gridSize ?? 20;
  const minZeroErrorSamples = fitBonferroniMinZeroErrorSamples(maxError, delta, gridSize);

  if (options.rawArtifact !== undefined) {
    const parsedArtifact = parseSplitConformalArtifact(options.rawArtifact);
    const sampleCount = parsedArtifact.totalSamples;
    const rawThresh = parsedArtifact.singletonConfidenceThreshold ?? parsedArtifact.globalQuantile;
    const restoredThreshold = Number.isFinite(rawThresh) && sampleCount >= minZeroErrorSamples ? rawThresh : Number.POSITIVE_INFINITY;
    const coldStartBlocked = !Number.isFinite(restoredThreshold) || sampleCount < minZeroErrorSamples;
    return {
      maxError, delta, minZeroErrorSamples, sampleCount, coldStartBlocked, feasible: !coldStartBlocked,
      restoredThreshold, rawSerializedThreshold: Number.isFinite(restoredThreshold) ? restoredThreshold : null, parsedArtifact,
      recommendedAction: coldStartBlocked ? 'stepUp' : 'allow',
      reason: coldStartBlocked
        ? `Cold-start conformal gate active: n=${sampleCount} < minN=${minZeroErrorSamples} or null -> Infinity restored threshold; failing closed to stepUp.`
        : `Conformal calibration floor met (n=${sampleCount} >= ${minZeroErrorSamples}, threshold=${restoredThreshold.toFixed(4)}).`,
    };
  }

  if (options.samples !== undefined) {
    const selectiveFit = fitSelectiveThresholdForMaxError(options.samples, { maxError, delta });
    const restoredThreshold = selectiveFit.threshold;
    const coldStartBlocked = !selectiveFit.feasible || !Number.isFinite(restoredThreshold) || selectiveFit.totalCount < minZeroErrorSamples;
    return {
      maxError, delta, minZeroErrorSamples, sampleCount: selectiveFit.totalCount, coldStartBlocked, feasible: !coldStartBlocked,
      restoredThreshold, rawSerializedThreshold: Number.isFinite(restoredThreshold) ? restoredThreshold : null, selectiveFit,
      recommendedAction: coldStartBlocked ? 'stepUp' : 'allow',
      reason: coldStartBlocked
        ? `Bonferroni LTT failed closed (n=${selectiveFit.totalCount}, minN=${minZeroErrorSamples}, threshold=${String(restoredThreshold)}) -> stepUp.`
        : `Bonferroni LTT calibrated threshold=${restoredThreshold.toFixed(4)} at n=${selectiveFit.totalCount} >= ${minZeroErrorSamples}.`,
    };
  }

  const sampleCount = options.calibrationSamples ?? 0;
  const coldStartBlocked = sampleCount < minZeroErrorSamples;
  const restoredThreshold = coldStartBlocked ? Number.POSITIVE_INFINITY : Number((1 - maxError).toFixed(6));
  return {
    maxError, delta, minZeroErrorSamples, sampleCount, coldStartBlocked, feasible: !coldStartBlocked,
    restoredThreshold, rawSerializedThreshold: coldStartBlocked ? null : restoredThreshold,
    recommendedAction: coldStartBlocked ? 'stepUp' : 'allow',
    reason: coldStartBlocked
      ? `Insufficient calibration samples (n=${sampleCount} < minN=${minZeroErrorSamples}); failing closed to Infinity -> stepUp.`
      : `Calibration floor satisfied (n=${sampleCount} >= ${minZeroErrorSamples}).`,
  };
}

function createUnmountedFailClosedBackend(): DecisionBackend {
  return {
    modelId: 'airlock-layer0-unmounted',
    async scorePass() {
      throw new AirlockEgressDisabledError('No local DecisionBackend mounted (0.0 B WAN egress).');
    },
  };
}

function rebuildSignedGateDecision(
  base: RiskGateDecision,
  patch: Pick<RiskGateDecision, 'action' | 'reasonCode' | 'recommendedEscalation' | 'reason'>,
): RiskGateDecision {
  const gateReceiptSha256 = computeGateReceiptSha256({
    receiptSha256: base.receipt.receiptSha256,
    action: patch.action,
    reasonCode: patch.reasonCode,
    flaggedQuestions: base.flaggedQuestions,
    timestampIso: base.timestampIso,
  });
  return { ...base, ...patch, gateReceiptSha256 };
}

function enrichDecisionRequest(request: DecisionRequest, input: AirlockPolicyEvaluationInput): DecisionRequest {
  const meta: Record<string, string | number | boolean> = { ...(request.context.metadata ?? {}) };
  if (input.callerRole !== undefined) meta.callerRole = input.callerRole;
  if (input.mutates !== undefined) meta.mutates = input.mutates;
  if (input.stepUpConfirmed !== undefined) meta.stepUpConfirmed = input.stepUpConfirmed;
  if (input.amountSar !== undefined) meta.amountSar = input.amountSar;
  return { ...request, context: { ...request.context, metadata: meta } };
}

export interface AirlockRiskGateHost {
  readonly profile: GccAirlockPolicyProfile;
  readonly engine: DecisionEngine;
  readonly riskGate: DecisionRiskGate;
  readonly driftMonitor: OodDriftMonitor;
  evaluate(input: AirlockPolicyEvaluationInput): Promise<AirlockPolicyEvaluationResult>;
  evaluateOneShotGate(verdict: DecisionEvaluationResult, overrideOptions?: DecisionRiskGateOptions): RiskGateDecision;
  checkColdStart(options?: ColdStartConformalCheckOptions): ColdStartConformalCheckResult;
  enforceRbac(callerRole: Role, minRole: Role, mutates?: boolean): AirlockRbacCheckResult;
  getDriftSnapshot(): OodDriftSnapshot;
  verifyResultReceipts(result: AirlockPolicyEvaluationResult): { verdictOk: boolean; gateOk: boolean; allOk: boolean };
}

export function createAirlockRiskGateHost(
  profileOrId: GccAirlockPolicyProfile | AirlockProfileId = 'saudi-sme',
  options: AirlockRiskGateHostOptions = {},
): AirlockRiskGateHost {
  const profile = typeof profileOrId === 'string' ? createGccAirlockPolicyProfile(profileOrId) : profileOrId;
  const parsedConformal = options.conformalQuantiles !== undefined ? parseSplitConformalArtifact(options.conformalQuantiles) : undefined;
  const engine = createDecisionEngine({
    backend: options.backend ?? createUnmountedFailClosedBackend(),
    deterministicRules: [...profile.rules, ...(options.extraRules ?? [])],
    ...(options.calibrator !== undefined ? { calibrator: options.calibrator } : {}),
    ...(parsedConformal !== undefined ? { conformalQuantiles: parsedConformal } : {}),
    ...(options.oodIndex !== undefined ? { oodIndex: options.oodIndex } : {}),
    ...(options.oodEmbedder !== undefined ? { oodEmbedder: options.oodEmbedder } : {}),
    ...(options.conformalAlpha !== undefined ? { conformalAlpha: options.conformalAlpha } : {}),
  });

  const mergedGateOpts: DecisionRiskGateOptions = {
    minAllowConfidence: profile.minAllowConfidence,
    allowMediumAuto: profile.allowMediumAuto,
    allowUncalibrated: profile.allowUncalibrated,
    ...options.riskGateOptions,
  };
  const riskGate = createDecisionRiskGate(mergedGateOpts);
  const driftMonitor = createOodDriftMonitor(options.driftMonitorOptions);
  const checkColdStart = (override?: ColdStartConformalCheckOptions): ColdStartConformalCheckResult =>
    evaluateColdStartConformalFloor({
      maxError: options.coldStartMaxError ?? 0.05,
      delta: options.coldStartDelta ?? 0.10,
      ...(parsedConformal !== undefined && override?.rawArtifact === undefined && override?.samples === undefined && override?.calibrationSamples === undefined
        ? { rawArtifact: parsedConformal }
        : {}),
      ...override,
    });

  return {
    profile,
    engine,
    riskGate,
    driftMonitor,

    async evaluate(input: AirlockPolicyEvaluationInput): Promise<AirlockPolicyEvaluationResult> {
      const effectiveRequest = enrichDecisionRequest(input.request, input);
      const sarEvaluation = evaluateSarSpendPolicy({
        profile: profile.profileId,
        context: effectiveRequest.context,
        ...(input.callerRole !== undefined ? { callerRole: input.callerRole } : {}),
        ...(input.mutates !== undefined ? { mutates: input.mutates } : {}),
        ...(input.stepUpConfirmed !== undefined ? { stepUpConfirmed: input.stepUpConfirmed } : {}),
        ...(input.amountSar !== undefined ? { amountSar: input.amountSar } : {}),
      });
      const verdict = await engine.evaluate(effectiveRequest, {
        ...(input.signal !== undefined ? { signal: input.signal } : {}),
        ...(input.actorId !== undefined ? { actorId: input.actorId } : {}),
      });
      const driftSnapshot = driftMonitor.record(verdict);
      let gateDecision = riskGate.evaluate(verdict);

      const coldStartStatus = parsedConformal !== undefined ? checkColdStart({ rawArtifact: parsedConformal }) : null;
      if (coldStartStatus?.coldStartBlocked === true && gateDecision.action === 'allow') {
        gateDecision = rebuildSignedGateDecision(gateDecision, {
          action: 'stepUp',
          reasonCode: 'CONFORMAL_AMBIGUITY',
          recommendedEscalation: 'human_in_the_loop',
          reason: coldStartStatus.reason,
        });
      }
      if (sarEvaluation.action === 'deny' && gateDecision.action !== 'deny') {
        gateDecision = rebuildSignedGateDecision(gateDecision, {
          action: 'deny',
          reasonCode: 'DETERMINISTIC_RULE_BLOCK',
          recommendedEscalation: 'deterministic_block',
          reason: sarEvaluation.reason,
        });
      } else if (sarEvaluation.action === 'stepUp' && gateDecision.action === 'allow') {
        gateDecision = rebuildSignedGateDecision(gateDecision, {
          action: 'stepUp',
          reasonCode: 'RISK_TIER_STEP_UP',
          recommendedEscalation: 'human_in_the_loop',
          reason: sarEvaluation.reason,
        });
      }

      const verdictReceiptVerified = verifyVerdictReceiptSha256(verdict);
      const gateReceiptVerified = verifyGateReceiptSha256(gateDecision);
      const httpStatus: 200 | 202 | 403 = gateDecision.action === 'allow' ? 200 : gateDecision.action === 'stepUp' ? 202 : 403;
      const errorCode = gateDecision.action === 'allow'
        ? null
        : gateDecision.action === 'stepUp'
          ? 'ERR_STEP_UP_REQUIRED'
          : (sarEvaluation.errorCode ?? gateDecision.reasonCode);

      return {
        profileId: profile.profileId,
        verdict,
        gateDecision,
        sarEvaluation,
        driftSnapshot,
        coldStartStatus,
        verdictReceiptVerified,
        gateReceiptVerified,
        httpStatus,
        errorCode,
      };
    },

    evaluateOneShotGate(verdict: DecisionEvaluationResult, overrideOptions?: DecisionRiskGateOptions): RiskGateDecision {
      return evaluateDecisionGate(verdict, { ...mergedGateOpts, ...overrideOptions });
    },
    checkColdStart,
    enforceRbac: enforceAirlockRbac,
    getDriftSnapshot: () => driftMonitor.snapshot(),
    verifyResultReceipts(result: AirlockPolicyEvaluationResult) {
      const verdictOk = verifyVerdictReceiptSha256(result.verdict);
      const gateOk = verifyGateReceiptSha256(result.gateDecision);
      return { verdictOk, gateOk, allOk: verdictOk && gateOk };
    },
  };
}
