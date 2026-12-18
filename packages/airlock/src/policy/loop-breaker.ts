// SPDX-License-Identifier: Apache-2.0
import { createHash } from 'node:crypto';
import { canonicalizeJson } from '@j-tech-sa/taac';
import {
  AIRLOCK_ERROR_CODES,
  AirlockForbiddenError,
  AirlockLoopTrippedError,
  type BreakerState,
  type LoopTripKind,
  ROLE_RANKS,
  type Role,
} from '../schema/index.js';

export interface LoopToolCallInput {
  readonly id?: string | undefined;
  readonly toolCallId?: string | undefined;
  readonly callId?: string | undefined;
  readonly name: string;
  readonly arguments?: unknown;
  readonly args?: unknown;
}

export interface LoopTurnInput {
  readonly runtime: string;
  readonly model: string;
  readonly lastUserOrToolTurn?: unknown;
  readonly lastTurn?: unknown;
  readonly sessionId?: string | undefined;
  readonly pendingToolCalls?: readonly (LoopToolCallInput | unknown)[] | undefined;
  readonly highStakes?: boolean | undefined;
  readonly timestampMs?: number | undefined;
}

export interface LoopOutcomeInput {
  readonly sessionId?: string | undefined;
  readonly ok: boolean;
  readonly httpStatus?: number | undefined;
  readonly errorCode?: string | undefined;
  readonly highStakes?: boolean | undefined;
  readonly timestampMs?: number | undefined;
}

export interface LoopErrorInput {
  readonly highStakes?: boolean | undefined;
  readonly statusCode?: number | undefined;
  readonly timestampMs?: number | undefined;
}

export interface LoopBreakerOptions {
  readonly windowSize?: number | undefined;
  readonly windowMs?: number | undefined;
  readonly cooldownMs?: number | undefined;
  readonly retryStormWindowMs?: number | undefined;
  readonly nowMs?: (() => number) | undefined;
}

export interface LoopBreakerSnapshot {
  readonly state: BreakerState;
  readonly tripCount: number;
  readonly stickyOpen: boolean;
  readonly lastTripKind: LoopTripKind | undefined;
  readonly windowLength: number;
  readonly consecutiveErrors: number;
  readonly openedAtMs: number | undefined;
}

interface WindowEntry {
  readonly digest: string;
  readonly timestampMs: number;
}

const DEFAULT_WINDOW_SIZE = 12;
const DEFAULT_WINDOW_MS = 60_000;
const DEFAULT_COOLDOWN_MS = 30_000;
const DEFAULT_RETRY_STORM_WINDOW_MS = 10_000;

function stripVolatileToolCallIds(call: unknown): unknown {
  if (typeof call !== 'object' || call === null || Array.isArray(call)) {
    return call;
  }
  const obj = call as Record<string, unknown>;
  const cleaned: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(obj)) {
    if (k === 'id' || k === 'toolCallId' || k === 'callId') {
      continue;
    }
    cleaned[k] = v;
  }
  return cleaned;
}

function normalizeJsonValue(value: unknown, seen = new WeakSet<object>()): unknown {
  if (value === undefined || value === null) return null;
  if (typeof value === 'boolean' || typeof value === 'string') return value;
  if (typeof value === 'number') return Number.isFinite(value) ? value : null;
  if (typeof value === 'bigint') return value.toString();
  if (typeof value !== 'object') return String(value);
  if (seen.has(value)) return '[Circular]';
  seen.add(value);
  if (Array.isArray(value)) {
    return value.map((item) => normalizeJsonValue(item, seen));
  }
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if (v !== undefined) {
      out[k] = normalizeJsonValue(v, seen);
    }
  }
  return out;
}

export class RunawayLoopCircuitBreaker {
  private readonly windowSize: number;
  private readonly windowMs: number;
  private readonly cooldownMs: number;
  private readonly retryStormWindowMs: number;
  private readonly nowMs: () => number;

  private state: BreakerState = 'CLOSED';
  private stickyOpen = false;
  private tripCount = 0;
  private openedAtMs: number | undefined;
  private lastTripKind: LoopTripKind | undefined;
  private halfOpenProbeInFlight = false;
  private window: WindowEntry[] = [];
  private consecutiveErrorTimestamps: number[] = [];

  constructor(options?: LoopBreakerOptions) {
    this.windowSize = options?.windowSize ?? DEFAULT_WINDOW_SIZE;
    this.windowMs = options?.windowMs ?? DEFAULT_WINDOW_MS;
    this.cooldownMs = options?.cooldownMs ?? DEFAULT_COOLDOWN_MS;
    this.retryStormWindowMs = options?.retryStormWindowMs ?? DEFAULT_RETRY_STORM_WINDOW_MS;
    this.nowMs = options?.nowMs ?? (() => Date.now());
  }

  private refreshState(now: number): BreakerState {
    if (
      this.state === 'OPEN' &&
      !this.stickyOpen &&
      this.openedAtMs !== undefined &&
      now - this.openedAtMs >= this.cooldownMs
    ) {
      this.state = 'HALF_OPEN';
      this.halfOpenProbeInFlight = false;
    }
    return this.state;
  }

  private trip(kind: LoopTripKind, now: number, highStakes: boolean, details: Record<string, unknown>): never {
    this.tripCount += 1;
    this.state = 'OPEN';
    this.openedAtMs = now;
    this.lastTripKind = kind;
    this.halfOpenProbeInFlight = false;
    if (highStakes || this.tripCount >= 2) {
      this.stickyOpen = true;
    }
    throw new AirlockLoopTrippedError(
      `ERR_AIRLOCK_LOOP_TRIPPED: Circuit breaker tripped (${kind})`,
      kind,
      {
        state: this.state,
        stickyOpen: this.stickyOpen,
        tripCount: this.tripCount,
        ...details,
      },
    );
  }

  private pruneWindow(now: number): void {
    const cutoff = now - this.windowMs;
    this.window = this.window.filter((entry) => entry.timestampMs >= cutoff);
    if (this.window.length > this.windowSize) {
      this.window = this.window.slice(this.window.length - this.windowSize);
    }
  }

  private detectLoopInWindow(digest: string): LoopTripKind | null {
    const n = this.window.length;

    let consec = 0;
    for (let i = n - 1; i >= 0; i -= 1) {
      if (this.window[i]?.digest === digest) consec += 1;
      else break;
    }
    if (consec >= 3) return 'identical_call';

    let totalMatches = 0;
    for (const entry of this.window) {
      if (entry.digest === digest) totalMatches += 1;
    }
    if (totalMatches >= 4) return 'identical_call';

    if (n >= 4) {
      const a = this.window[n - 4]?.digest;
      const b = this.window[n - 3]?.digest;
      if (a && b && a !== b && this.window[n - 2]?.digest === a && this.window[n - 1]?.digest === b) {
        return 'oscillating';
      }
    }

    if (n >= 6) {
      const a = this.window[n - 6]?.digest;
      const b = this.window[n - 5]?.digest;
      const c = this.window[n - 4]?.digest;
      if (
        a &&
        b &&
        c &&
        !(a === b && b === c) &&
        this.window[n - 3]?.digest === a &&
        this.window[n - 2]?.digest === b &&
        this.window[n - 1]?.digest === c
      ) {
        return 'oscillating';
      }
    }

    return null;
  }

  computeTurnDigest(input: LoopTurnInput): string {
    const payload = normalizeJsonValue({
      runtime: input.runtime,
      model: input.model,
      lastUserOrToolTurn: input.lastUserOrToolTurn ?? input.lastTurn ?? null,
      pendingToolCalls: (input.pendingToolCalls ?? []).map(stripVolatileToolCallIds),
    });
    const canonical = canonicalizeJson(payload);
    return createHash('sha256').update(canonical, 'utf8').digest('hex');
  }

  checkBeforeCall(input: LoopTurnInput): { readonly state: BreakerState; readonly digest: string } {
    return this.recordTurn(input);
  }

  recordOutcome(outcome: LoopOutcomeInput): void {
    if (outcome.ok) {
      this.recordSuccess();
      return;
    }
    const code = outcome.errorCode;
    if (
      code === AIRLOCK_ERROR_CODES.PRC_EXTERNAL_DENIED ||
      code === AIRLOCK_ERROR_CODES.ZATCA_VAT_PRESERVE_EXTERNAL_DENIED ||
      code === AIRLOCK_ERROR_CODES.EGRESS_DISABLED ||
      code === AIRLOCK_ERROR_CODES.BUDGET_EXCEEDED ||
      code === AIRLOCK_ERROR_CODES.LOOP_TRIPPED
    ) {
      return;
    }
    this.recordError({
      highStakes: outcome.highStakes,
      statusCode: outcome.httpStatus,
      timestampMs: outcome.timestampMs,
    });
  }

  recordTurn(input: LoopTurnInput): { readonly state: BreakerState; readonly digest: string } {
    const now = input.timestampMs ?? this.nowMs();
    const current = this.refreshState(now);
    const highStakes = input.highStakes === true;

    if (current === 'OPEN') {
      throw new AirlockLoopTrippedError(
        `ERR_AIRLOCK_LOOP_TRIPPED: Circuit breaker is OPEN (sticky=${String(this.stickyOpen)})`,
        this.lastTripKind ?? 'identical_call',
        { state: this.state, stickyOpen: this.stickyOpen, tripCount: this.tripCount },
      );
    }

    if (current === 'HALF_OPEN' && this.halfOpenProbeInFlight) {
      this.trip(this.lastTripKind ?? 'identical_call', now, true, { reason: 'concurrent_half_open_probe' });
    }

    const digest = this.computeTurnDigest(input);
    this.window.push({ digest, timestampMs: now });
    this.pruneWindow(now);

    const detected = this.detectLoopInWindow(digest);
    if (detected) {
      this.trip(detected, now, highStakes, { windowLength: this.window.length, digest });
    }

    if (current === 'HALF_OPEN') {
      this.halfOpenProbeInFlight = true;
    }

    return { state: this.state, digest };
  }

  recordError(opts?: LoopErrorInput): void {
    const now = opts?.timestampMs ?? this.nowMs();
    const current = this.refreshState(now);
    const highStakes = opts?.highStakes === true;

    if (current === 'HALF_OPEN') {
      this.trip(this.lastTripKind ?? 'retry_storm', now, true, {
        reason: 'half_open_probe_failed',
        statusCode: opts?.statusCode,
      });
    }

    const cutoff = now - this.retryStormWindowMs;
    this.consecutiveErrorTimestamps = this.consecutiveErrorTimestamps.filter((ts) => ts >= cutoff);
    this.consecutiveErrorTimestamps.push(now);

    if (this.consecutiveErrorTimestamps.length >= 4) {
      this.trip('retry_storm', now, highStakes, {
        consecutiveErrors: this.consecutiveErrorTimestamps.length,
        statusCode: opts?.statusCode,
      });
    }
  }

  recordSuccess(): void {
    this.consecutiveErrorTimestamps = [];
    if (this.state === 'HALF_OPEN') {
      this.state = 'CLOSED';
      this.halfOpenProbeInFlight = false;
      this.stickyOpen = false;
      this.tripCount = 0;
      this.openedAtMs = undefined;
      this.lastTripKind = undefined;
      this.window = [];
    }
  }

  getState(nowOverrideMs?: number): BreakerState {
    return this.refreshState(nowOverrideMs ?? this.nowMs());
  }

  getSnapshot(nowOverrideMs?: number): LoopBreakerSnapshot {
    const state = this.refreshState(nowOverrideMs ?? this.nowMs());
    return {
      state,
      tripCount: this.tripCount,
      stickyOpen: this.stickyOpen,
      lastTripKind: this.lastTripKind,
      windowLength: this.window.length,
      consecutiveErrors: this.consecutiveErrorTimestamps.length,
      openedAtMs: this.openedAtMs,
    };
  }

  reset(callerRole: Role): void {
    const rank = Object.hasOwn(ROLE_RANKS, callerRole) ? ROLE_RANKS[callerRole] : 0;
    if (rank < ROLE_RANKS.team) {
      throw new AirlockForbiddenError(
        `ERR_FORBIDDEN: Role '${String(callerRole)}' (rank ${rank}) lacks permission to reset loop breaker (requires team >= ${ROLE_RANKS.team})`,
      );
    }
    this.state = 'CLOSED';
    this.stickyOpen = false;
    this.tripCount = 0;
    this.openedAtMs = undefined;
    this.lastTripKind = undefined;
    this.halfOpenProbeInFlight = false;
    this.window = [];
    this.consecutiveErrorTimestamps = [];
  }
}
