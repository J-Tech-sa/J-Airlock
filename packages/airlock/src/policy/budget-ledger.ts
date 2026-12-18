// SPDX-License-Identifier: Apache-2.0
import {
  AirlockBudgetExceededError,
  AirlockError,
  AIRLOCK_ERROR_CODES,
  type BudgetCaps,
  BudgetCapsSchema,
} from '../schema/index.js';

export const DEFAULT_SAR_PER_USD = 3.75;

const FLOAT_EPSILON = 1e-12;

export interface BudgetReserveRequest {
  readonly estInputTokens?: number | undefined;
  readonly maxOutputTokens?: number | undefined;
  readonly estimatedPromptTokens?: number | undefined;
  readonly maxTokens?: number | undefined;
  readonly estimatedCostUsd?: number | undefined;
  readonly estBytes?: number | undefined;
  readonly usdPer1kTokens?: number | undefined;
  readonly sessionId?: string | undefined;
  readonly tenantId?: string | undefined;
  readonly model?: string | undefined;
  readonly runtime?: string | undefined;
}

export interface BudgetReconcileActual {
  readonly promptTokens: number;
  readonly completionTokens: number;
  readonly totalTokens?: number | undefined;
  readonly egressBytes?: number | undefined;
  readonly wanEgressBytes?: number | undefined;
  readonly usdPer1kTokens?: number | undefined;
  readonly sessionId?: string | undefined;
  readonly reservationId?: string | undefined;
}

export interface BudgetReservationReceipt {
  readonly reservationId: string;
  readonly estTokens: number;
  readonly estSpendUsd: number;
  readonly estSpendSar: number;
  readonly estBytes: number;
}

export interface BudgetLedgerSnapshot {
  readonly promptTokens: number;
  readonly completionTokens: number;
  readonly totalTokens: number;
  readonly reservedTokens: number;
  readonly estimatedCostUsd: number;
  readonly estimatedCostSar: number;
  readonly spendSarHalalas: number;
  readonly reservedSpendUsd: number;
  readonly turns: number;
  readonly pendingTurns: number;
  readonly egressBytes: number;
  readonly reservedEgressBytes: number;
  readonly caps: BudgetCaps;
  readonly sarPerUsd: number;
}

interface PendingReservation {
  readonly reservationId: string;
  readonly estTokens: number;
  readonly estSpendUsd: number;
  readonly estBytes: number;
  readonly usdPer1kTokens: number;
}

function assertNonNegativeFinite(value: number, label: string): number {
  if (!Number.isFinite(value) || value < 0) {
    throw new AirlockError(
      AIRLOCK_ERROR_CODES.BUDGET_EXCEEDED,
      `Invalid budget accounting value for ${label}: ${String(value)}`,
      { status: 400 },
    );
  }
  return value;
}

function normalizeBudgetCaps(rawCaps: BudgetCaps | undefined): BudgetCaps {
  const parsed = BudgetCapsSchema.parse(rawCaps ?? {});
  const out: {
    maxSessionTokens?: number | undefined;
    maxSessionSpendUsd?: number | undefined;
    maxSessionSpendSar?: number | undefined;
    maxTurnsPerSession?: number | undefined;
    maxEgressBytesPerSession?: number | undefined;
    sarPerUsd?: number | undefined;
  } = {};
  if (parsed.maxSessionTokens !== undefined) out.maxSessionTokens = parsed.maxSessionTokens;
  if (parsed.maxSessionSpendUsd !== undefined) out.maxSessionSpendUsd = parsed.maxSessionSpendUsd;
  if (parsed.maxSessionSpendSar !== undefined) out.maxSessionSpendSar = parsed.maxSessionSpendSar;
  if (parsed.maxTurnsPerSession !== undefined) out.maxTurnsPerSession = parsed.maxTurnsPerSession;
  if (parsed.maxEgressBytesPerSession !== undefined) out.maxEgressBytesPerSession = parsed.maxEgressBytesPerSession;
  if (parsed.sarPerUsd !== undefined) out.sarPerUsd = parsed.sarPerUsd;
  return Object.freeze(out);
}

export class SessionBudgetLedger {
  private caps: BudgetCaps;
  private sarPerUsd: number;
  private promptTokens = 0;
  private completionTokens = 0;
  private committedSpendUsd = 0;
  private committedTurns = 0;
  private committedEgressBytes = 0;
  private nextReservationSeq = 0;
  private readonly pending: PendingReservation[] = [];

  constructor(caps?: BudgetCaps) {
    this.caps = normalizeBudgetCaps(caps);
    this.sarPerUsd = this.caps.sarPerUsd ?? DEFAULT_SAR_PER_USD;
  }

  private getPendingTotals(): { tokens: number; spendUsd: number; bytes: number; turns: number } {
    let tokens = 0;
    let spendUsd = 0;
    let bytes = 0;
    for (const item of this.pending) {
      tokens += item.estTokens;
      spendUsd += item.estSpendUsd;
      bytes += item.estBytes;
    }
    return { tokens, spendUsd, bytes, turns: this.pending.length };
  }

  reservePreFlight(req: BudgetReserveRequest): BudgetReservationReceipt {
    const estInput = assertNonNegativeFinite(
      req.estInputTokens ?? req.estimatedPromptTokens ?? 0,
      'estInputTokens',
    );
    const maxOutput = assertNonNegativeFinite(
      req.maxOutputTokens ?? req.maxTokens ?? 0,
      'maxOutputTokens',
    );
    const estBytes = assertNonNegativeFinite(req.estBytes ?? 0, 'estBytes');
    const usdPer1k = assertNonNegativeFinite(req.usdPer1kTokens ?? 0, 'usdPer1kTokens');

    const estTokens = estInput + maxOutput;
    const estSpendUsd =
      req.estimatedCostUsd !== undefined
        ? assertNonNegativeFinite(req.estimatedCostUsd, 'estimatedCostUsd')
        : (estTokens / 1000) * usdPer1k;
    const estSpendSar = estSpendUsd * this.sarPerUsd;
    const activePending = this.getPendingTotals();

    const projectedTurns = this.committedTurns + activePending.turns + 1;
    const projectedTokens = this.promptTokens + this.completionTokens + activePending.tokens + estTokens;
    const projectedSpendUsd = this.committedSpendUsd + activePending.spendUsd + estSpendUsd;
    const projectedSpendSar = projectedSpendUsd * this.sarPerUsd;
    const projectedBytes = this.committedEgressBytes + activePending.bytes + estBytes;

    if (this.caps.maxTurnsPerSession !== undefined && projectedTurns > this.caps.maxTurnsPerSession) {
      throw new AirlockBudgetExceededError(
        `ERR_AIRLOCK_BUDGET_EXCEEDED: Turn cap exceeded (${projectedTurns} > ${this.caps.maxTurnsPerSession})`,
        'turn_cap',
        { projectedTurns, maxTurnsPerSession: this.caps.maxTurnsPerSession },
      );
    }
    if (this.caps.maxSessionTokens !== undefined && projectedTokens > this.caps.maxSessionTokens) {
      throw new AirlockBudgetExceededError(
        `ERR_AIRLOCK_BUDGET_EXCEEDED: Session token cap exceeded (${projectedTokens} > ${this.caps.maxSessionTokens})`,
        'token_cap',
        { projectedTokens, maxSessionTokens: this.caps.maxSessionTokens },
      );
    }
    if (
      this.caps.maxSessionSpendUsd !== undefined &&
      projectedSpendUsd - this.caps.maxSessionSpendUsd > FLOAT_EPSILON
    ) {
      throw new AirlockBudgetExceededError(
        `ERR_AIRLOCK_BUDGET_EXCEEDED: Session USD spend cap exceeded ($${projectedSpendUsd.toFixed(6)} > $${this.caps.maxSessionSpendUsd.toFixed(6)})`,
        'spend_cap',
        { projectedSpendUsd, maxSessionSpendUsd: this.caps.maxSessionSpendUsd },
      );
    }
    if (
      this.caps.maxSessionSpendSar !== undefined &&
      projectedSpendSar - this.caps.maxSessionSpendSar > FLOAT_EPSILON
    ) {
      throw new AirlockBudgetExceededError(
        `ERR_AIRLOCK_BUDGET_EXCEEDED: Session SAR spend cap exceeded (${projectedSpendSar.toFixed(4)} SAR > ${this.caps.maxSessionSpendSar.toFixed(4)} SAR)`,
        'spend_cap',
        { projectedSpendSar, maxSessionSpendSar: this.caps.maxSessionSpendSar },
      );
    }
    if (
      this.caps.maxEgressBytesPerSession !== undefined &&
      projectedBytes > this.caps.maxEgressBytesPerSession
    ) {
      throw new AirlockBudgetExceededError(
        `ERR_AIRLOCK_BUDGET_EXCEEDED: Session egress byte cap exceeded (${projectedBytes} > ${this.caps.maxEgressBytesPerSession})`,
        'egress_cap',
        { projectedBytes, maxEgressBytesPerSession: this.caps.maxEgressBytesPerSession },
      );
    }

    this.nextReservationSeq += 1;
    const reservationId = `res_${this.nextReservationSeq}`;
    this.pending.push({
      reservationId,
      estTokens,
      estSpendUsd,
      estBytes,
      usdPer1kTokens: usdPer1k,
    });
    return { reservationId, estTokens, estSpendUsd, estSpendSar, estBytes };
  }

  reconcileFinish(actual: BudgetReconcileActual): BudgetLedgerSnapshot {
    const prompt = assertNonNegativeFinite(actual.promptTokens, 'promptTokens');
    const completion = assertNonNegativeFinite(actual.completionTokens, 'completionTokens');
    const egressBytes = assertNonNegativeFinite(
      actual.egressBytes ?? actual.wanEgressBytes ?? 0,
      'egressBytes',
    );
    let reservation: PendingReservation | undefined;
    if (actual.reservationId !== undefined) {
      const idx = this.pending.findIndex((p) => p.reservationId === actual.reservationId);
      if (idx >= 0) {
        reservation = this.pending.splice(idx, 1)[0];
      }
    } else {
      reservation = this.pending.shift();
    }
    const rate = assertNonNegativeFinite(
      actual.usdPer1kTokens ?? reservation?.usdPer1kTokens ?? 0,
      'usdPer1kTokens',
    );

    const actualTokens = prompt + completion;
    const actualSpendUsd = (actualTokens / 1000) * rate;

    this.promptTokens += prompt;
    this.completionTokens += completion;
    this.committedSpendUsd += actualSpendUsd;
    this.committedTurns += 1;
    this.committedEgressBytes += egressBytes;

    return this.getSnapshot();
  }

  getSnapshot(): BudgetLedgerSnapshot {
    const activePending = this.getPendingTotals();
    const totalTokens = this.promptTokens + this.completionTokens;
    const estimatedCostSar = this.committedSpendUsd * this.sarPerUsd;
    return {
      promptTokens: this.promptTokens,
      completionTokens: this.completionTokens,
      totalTokens,
      reservedTokens: activePending.tokens,
      estimatedCostUsd: this.committedSpendUsd,
      estimatedCostSar,
      spendSarHalalas: Math.round(estimatedCostSar * 100),
      reservedSpendUsd: activePending.spendUsd,
      turns: this.committedTurns,
      pendingTurns: activePending.turns,
      egressBytes: this.committedEgressBytes,
      reservedEgressBytes: activePending.bytes,
      caps: this.caps,
      sarPerUsd: this.sarPerUsd,
    };
  }

  updateCaps(caps: BudgetCaps): void {
    const normalized = normalizeBudgetCaps(caps);
    this.caps = Object.freeze({ ...this.caps, ...normalized });
    if (normalized.sarPerUsd !== undefined) {
      this.sarPerUsd = normalized.sarPerUsd;
    }
  }
}
