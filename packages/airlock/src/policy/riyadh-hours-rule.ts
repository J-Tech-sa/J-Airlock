// SPDX-License-Identifier: Apache-2.0
import type { DeterministicRule, DeterministicRuleContext, DeterministicRuleMatch } from '@j-tech-sa/decision';
import { resolveHardDenyOptionKey } from '@j-tech-sa/decision-taac';
import { parseSarAmountFromInput } from './sar-spend-cap-rule.js';

export type RiyadhWeekday = 'Sun' | 'Mon' | 'Tue' | 'Wed' | 'Thu' | 'Fri' | 'Sat';

const DEFAULT_BUSINESS_WEEKDAYS: readonly RiyadhWeekday[] = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu'];
const VALID_WEEKDAYS = new Set<RiyadhWeekday>(['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat']);
const TARGET_HOURS_QUESTION_RE = /(?:hours|schedule|window|riyadh|financial|spend|payment|transfer|invoice|policy|unsafe|safety|risk|guard|route|ساعات|دوام|الرياض|مالي|تحويل|صرف|أمان|امان|مخالفة|مخالفه|مخاطر|حارس|مسار)/iu;

const RIYADH_FORMATTER = new Intl.DateTimeFormat('en-US', {
  timeZone: 'Asia/Riyadh',
  weekday: 'short',
  hour: '2-digit',
  minute: '2-digit',
  hour12: false,
});

export interface RiyadhClockParts {
  readonly epochMs: number;
  readonly weekday: RiyadhWeekday;
  readonly hour: number;
  readonly minute: number;
  readonly minuteOfDay: number;
  readonly isBusinessDay: boolean;
  readonly formattedTime: string;
}

export interface RiyadhBusinessHoursOptions {
  readonly id?: string | undefined;
  readonly questionIds?: readonly string[] | undefined;
  readonly triggerOptionKey?: string | undefined;
  readonly denyOptionKeys?: readonly string[] | undefined;
  readonly allowedWeekdays?: readonly RiyadhWeekday[] | undefined;
  readonly startHour?: number | undefined;
  readonly startMinute?: number | undefined;
  readonly endHour?: number | undefined;
  readonly endMinute?: number | undefined;
  readonly nowMs?: (() => number) | undefined;
  readonly highValueOnlyMinSar?: number | undefined;
  readonly includeReadOnly?: boolean | undefined;
}

export function getRiyadhClockParts(epochMs: number): RiyadhClockParts {
  if (!Number.isFinite(epochMs)) {
    throw new RangeError(`ERR_RIYADH_CLOCK_NON_FINITE: epochMs must be finite (got ${String(epochMs)}).`);
  }
  const parts = RIYADH_FORMATTER.formatToParts(new Date(epochMs));
  let rawWeekday = '';
  let rawHour = '';
  let rawMinute = '';
  for (const part of parts) {
    if (part.type === 'weekday') rawWeekday = part.value;
    else if (part.type === 'hour') rawHour = part.value;
    else if (part.type === 'minute') rawMinute = part.value;
  }
  if (!VALID_WEEKDAYS.has(rawWeekday as RiyadhWeekday)) {
    throw new Error(`ERR_RIYADH_CLOCK_FORMAT: Unexpected Asia/Riyadh weekday "${rawWeekday}".`);
  }
  const parsedHour = Number.parseInt(rawHour, 10);
  const hour = parsedHour === 24 ? 0 : parsedHour;
  const minute = Number.parseInt(rawMinute, 10);
  if (!Number.isInteger(hour) || hour < 0 || hour > 23 || !Number.isInteger(minute) || minute < 0 || minute > 59) {
    throw new Error(`ERR_RIYADH_CLOCK_FORMAT: Unexpected Asia/Riyadh time "${rawHour}:${rawMinute}".`);
  }
  const weekday = rawWeekday as RiyadhWeekday;
  const formattedTime = `${String(hour).padStart(2, '0')}:${String(minute).padStart(2, '0')}`;
  return {
    epochMs,
    weekday,
    hour,
    minute,
    minuteOfDay: hour * 60 + minute,
    isBusinessDay: DEFAULT_BUSINESS_WEEKDAYS.includes(weekday),
    formattedTime,
  };
}

function validateWindowBounds(
  startHour: number,
  startMinute: number,
  endHour: number,
  endMinute: number,
): { startTotal: number; endTotal: number } {
  const validHour = (h: number): boolean => Number.isInteger(h) && h >= 0 && h <= 23;
  const validMin = (m: number): boolean => Number.isInteger(m) && m >= 0 && m <= 59;
  if (!validHour(startHour) || !validMin(startMinute) || !validHour(endHour) || !validMin(endMinute)) {
    throw new RangeError('ERR_RIYADH_HOURS_CONFIG: Invalid start/end hour or minute bounds.');
  }
  const startTotal = startHour * 60 + startMinute;
  const endTotal = endHour * 60 + endMinute;
  if (startTotal >= endTotal) {
    throw new RangeError('ERR_RIYADH_HOURS_CONFIG: Business hours start must precede end.');
  }
  return { startTotal, endTotal };
}

export function createRiyadhBusinessHoursRule(options: RiyadhBusinessHoursOptions = {}): DeterministicRule {
  const id = options.id ?? 'airlock_gcc_riyadh_business_hours_guard';
  const startHour = options.startHour ?? 8;
  const startMinute = options.startMinute ?? 0;
  const endHour = options.endHour ?? 17;
  const endMinute = options.endMinute ?? 0;
  const { startTotal, endTotal } = validateWindowBounds(startHour, startMinute, endHour, endMinute);
  const allowedWeekdays = new Set<RiyadhWeekday>(options.allowedWeekdays ?? DEFAULT_BUSINESS_WEEKDAYS);
  const nowFn = options.nowMs ?? (() => Date.now());
  const highValueMinSar = options.highValueOnlyMinSar;

  return {
    id,
    mode: 'hard_deny',
    ...(options.questionIds !== undefined ? { questionIds: options.questionIds } : {}),
    evaluate(input: DeterministicRuleContext): DeterministicRuleMatch | null {
      const targeted = options.questionIds !== undefined
        ? options.questionIds.includes(input.questionId)
        : TARGET_HOURS_QUESTION_RE.test(input.questionId);
      if (!targeted) return null;

      const meta = input.context.metadata;
      if (options.includeReadOnly !== true && (meta?.mutates === false || meta?.readOnly === true)) {
        return null;
      }

      const optionKey = resolveHardDenyOptionKey(input, options.triggerOptionKey, options.denyOptionKeys);
      if (optionKey === undefined) return null;

      if (highValueMinSar !== undefined) {
        const sarAmount = parseSarAmountFromInput(input.context);
        if (sarAmount === null || sarAmount < highValueMinSar) {
          return null;
        }
      }

      let clock: RiyadhClockParts;
      try {
        clock = getRiyadhClockParts(nowFn());
      } catch {
        return {
          optionKey,
          ruleId: id,
          reason: 'Riyadh business hours guard failed closed on non-finite evaluation clock.',
        };
      }

      const inDay = allowedWeekdays.has(clock.weekday);
      const inTime = clock.minuteOfDay >= startTotal && clock.minuteOfDay < endTotal;
      if (inDay && inTime) return null;

      const windowLabel = `${String(startHour).padStart(2, '0')}:${String(startMinute).padStart(2, '0')}..${String(endHour).padStart(2, '0')}:${String(endMinute).padStart(2, '0')}`;
      return {
        optionKey,
        ruleId: id,
        reason: `Asia/Riyadh off-hours financial mutation blocked (${clock.weekday} ${clock.formattedTime} AST outside Sun..Thu ${windowLabel}).`,
      };
    },
  };
}
