// SPDX-License-Identifier: Apache-2.0
import { createHash } from 'node:crypto';
import { appendFile, mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { GROUP_UNDO_TOKEN_PREFIX, PiiSessionVault, TRANSACTION_GROUP_TOOL_ID, TaacError, scrubFreeTextPii, type TransactionStepRecord } from '@j-tech-sa/taac';
import type { SqliteWalUndoLedger } from '@j-tech-sa/taac/node';
import { AIRLOCK_ERROR_CODES, AirlockError, JFlightOcsfRecordSchema, type AirlockProfileId, type AirlockTelemetryEventInput, type JFlightOcsfRecord, type Role } from '../schema/index.js';
import { assertZeroRawPiiInRecord, type EmittedAirlockTelemetryEvent } from '../recorder/index.js';

export interface RuleWBannedTermRule {
  readonly id: number;
  readonly term: string;
  readonly caseSensitive: boolean;
  readonly pattern: RegExp;
}

const RULE_W_RAW: ReadonlyArray<readonly [string, boolean, RegExp]> = [
  ['AST', true, /\bAST\b/], ['DAG', true, /\bDAG\b/], ['Tarjan', false, /\bTarjan\b/i],
  ['DDL', true, /\bDDL\b/], ['Myers diff', false, /\bMyers[\s_-]+diff\b/i], ['QVAC', false, /\bQVAC\b/i],
  ['SIMD', false, /\bSIMD\b/i], ['Synthesis', false, /\b(?:synthesis|synthesized)\b/i], ['GBNF', false, /\bGBNF\b/i],
  ['Float64', false, /\bFloat64\b/i], ['FP64', false, /\bFP64\b/i], ['HMAC', false, /\bHMAC\b/i],
  ['TOCTOU', false, /\bTOCTOU\b/i], ['JCS', true, /\bJCS\b/], ['Bitmask', false, /\bBitmasks?\b/i],
  ['AsyncLocalStorage', false, /\bAsyncLocalStorage\b/i], ['NDJSON', false, /\bNDJSON\b/i], ['MRL', true, /\bMRL\b/],
  ['KV cache', false, /\bKV[\s_-]+cache\b/i], ['UDS', true, /\bUDS\b/], ['POSIX', false, /\bPOSIX\b/i],
  ['mTLS', false, /\bmTLS\b/i], ['BPE', true, /\bBPE\b/], ['LoRA', false, /\bLoRA\b/i],
  ['DPO', true, /\bDPO\b/], ['EWC', true, /\bEWC\b/], ['SQLite', false, /\bSQLite\b/i],
  ['WAL', true, /\bWAL\b/], ['Wasm', false, /\bWasm\b/i],
];

export const RULE_W_BANNED_TERMS: readonly RuleWBannedTermRule[] = Object.freeze(
  RULE_W_RAW.map(([term, caseSensitive, pattern], idx) => ({ id: idx + 1, term, caseSensitive, pattern })),
);

export function findRuleWViolations(text: string): readonly string[] {
  return text ? RULE_W_BANNED_TERMS.filter((r) => r.pattern.test(text)).map((r) => r.term) : [];
}

export type AirlockTransactionRecoveryStatus = 'COMMITTED' | 'UNDO_PENDING' | 'UNDO_FAILED' | 'UNDONE';

export interface PartialUndoRecoveryRecord {
  readonly transactionId: string;
  readonly groupUndoToken: string;
  readonly tenantId: string;
  readonly callerId: string;
  readonly status: AirlockTransactionRecoveryStatus;
  readonly totalMutatingSteps: number;
  readonly allUndoTokens: readonly string[];
  readonly rolledBackUndoTokens: readonly string[];
  readonly uncompensatedUndoTokens: readonly string[];
  readonly failedStepIndex: number | null;
  readonly failedToolId: string | null;
  readonly failureCode: string | null;
  readonly failureSummary: string | null;
  readonly createdAtIso: string;
  readonly updatedAtIso: string;
}

export interface BilingualRuleWRecoveryCard {
  readonly status: AirlockTransactionRecoveryStatus;
  readonly transactionId: string;
  readonly completedCount: number;
  readonly remainingCount: number;
  readonly totalCount: number;
  readonly resumeCommand: string;
  readonly titleEn: string;
  readonly titleAr: string;
  readonly summaryEn: string;
  readonly summaryAr: string;
  readonly completedStepsEn: string;
  readonly completedStepsAr: string;
  readonly remainingStepsEn: string;
  readonly remainingStepsAr: string;
  readonly nextStepEn: string;
  readonly nextStepAr: string;
}

export function buildPartialUndoRecoveryCard(record: PartialUndoRecoveryRecord): BilingualRuleWRecoveryCard {
  const completedCount = record.rolledBackUndoTokens.length;
  const remainingCount = record.uncompensatedUndoTokens.length;
  const totalCount = record.totalMutatingSteps > 0 ? record.totalMutatingSteps : completedCount + remainingCount;
  const resumeCommand = `j-airlock rewind --resume ${record.transactionId}`;
  const stepNum = record.failedStepIndex !== null ? record.failedStepIndex + 1 : 1;
  const copyByStatus: Record<AirlockTransactionRecoveryStatus, { titleEn: string; titleAr: string; summaryEn: string; summaryAr: string; nextStepEn: string; nextStepAr: string }> = {
    COMMITTED: {
      titleEn: 'J-Airlock Transaction Recorded', titleAr: 'J-Airlock: تم تسجيل المعاملة',
      summaryEn: `J-Airlock saved ${totalCount} reversible action(s) ready for safe cancellation if needed.`,
      summaryAr: `حفظ J-Airlock عدد ${totalCount} خطوات قابلة للتراجع الآمن عند الحاجة.`,
      nextStepEn: `If you need to cancel these actions later, run: j-airlock rewind ${record.transactionId}`,
      nextStepAr: `إذا أردت إلغاء هذه الخطوات لاحقًا، نفّذ الأمر: j-airlock rewind ${record.transactionId}`,
    },
    UNDO_PENDING: {
      titleEn: 'J-Airlock Rewind In Progress', titleAr: 'J-Airlock: التراجع قيد التنفيذ',
      summaryEn: `J-Airlock is reversing ${remainingCount} remaining action(s) out of ${totalCount}.`,
      summaryAr: `يعمل J-Airlock على عكس ${remainingCount} خطوة متبقية من أصل ${totalCount}.`,
      nextStepEn: `If interrupted, resume cleanly with: ${resumeCommand}`,
      nextStepAr: `في حال انقطاع التنفيذ، استكمل العملية بأمان عبر: ${resumeCommand}`,
    },
    UNDO_FAILED: {
      titleEn: 'J-Airlock Partial Rewind Needs Resume', titleAr: 'J-Airlock: يلزم استكمال التراجع الجزئي',
      summaryEn: `J-Airlock completed ${completedCount} of ${totalCount} cancellation(s), while ${remainingCount} remaining action(s) paused at step ${stepNum} after an external provider error.`,
      summaryAr: `أكمل J-Airlock إلغاء ${completedCount} من أصل ${totalCount} خطوات، وتوقف عند الخطوة ${stepNum} مع بقاء ${remainingCount} خطوة بانتظار الاستكمال بعد خطأ من مزود الخدمة.`,
      nextStepEn: `Once the external provider recovers, resume safely without duplicate refunds: ${resumeCommand}`,
      nextStepAr: `عند عودة مزود الخدمة للعمل، استكمل التراجع بأمان دون تكرار الاسترداد عبر: ${resumeCommand}`,
    },
    UNDONE: {
      titleEn: 'J-Airlock Rewind Completed', titleAr: 'J-Airlock: اكتمل التراجع بالكامل',
      summaryEn: `J-Airlock cancelled all ${totalCount} action(s) in reverse order with zero duplicate refunds.`,
      summaryAr: `أكمل J-Airlock إلغاء جميع الخطوات (${totalCount}) بالترتيب العكسي دون أي تكرار في الاسترداد.`,
      nextStepEn: `No further action required. Re-running ${resumeCommand} safely confirms completion.`,
      nextStepAr: `لا يلزم أي إجراء إضافي؛ إعادة تشغيل ${resumeCommand} تؤكد الاكتمال بأمان.`,
    },
  };
  const card: BilingualRuleWRecoveryCard = {
    status: record.status, transactionId: record.transactionId, completedCount, remainingCount, totalCount, resumeCommand,
    ...copyByStatus[record.status],
    completedStepsEn: `${completedCount} cancellation(s) completed`, completedStepsAr: `تم إتمام ${completedCount} خطوة إلغاء`,
    remainingStepsEn: `${remainingCount} cancellation(s) remaining`, remainingStepsAr: `متبقٍ ${remainingCount} خطوة للاستكمال`,
  };
  for (const [field, val] of Object.entries(card)) {
    if (typeof val !== 'string') continue;
    const violations = findRuleWViolations(val);
    if (violations.length > 0) {
      throw new AirlockError(AIRLOCK_ERROR_CODES.EXTERNAL_RUNTIME_FAILED, `Plain-language copy violation in '${field}': ${violations.join(', ')}`, {
        status: 500, details: { field, violations, wanEgressBytes: 0 },
      });
    }
  }
  return card;
}

export function scrubStringsDeep<T>(value: T, vault: PiiSessionVault, tenantId?: string, seen = new WeakSet<object>()): T {
  if (typeof value === 'string') return scrubFreeTextPii(value, vault, 'ai', tenantId) as T;
  if (value === null || typeof value !== 'object') return value;
  if (seen.has(value)) return '[Circular]' as T;
  seen.add(value);
  try {
    if (Array.isArray(value)) return value.map((item) => scrubStringsDeep(item, vault, tenantId, seen)) as T;
    const out: Record<string, unknown> = {};
    for (const key of Object.getOwnPropertyNames(value)) {
      if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue;
      out[key] = scrubStringsDeep((value as Record<string, unknown>)[key], vault, tenantId, seen);
    }
    return out as T;
  } finally {
    seen.delete(value);
  }
}

export function scrubErrorObject<T extends Error>(err: T, vault: PiiSessionVault, tenantId?: string): T {
  const safeMsg = scrubFreeTextPii(err.message, vault, 'ai', tenantId);
  const rawDetails = (err as { details?: unknown }).details;
  const safeDetails = rawDetails !== undefined ? scrubStringsDeep(rawDetails, vault, tenantId) : undefined;
  const rawCause = (err as { cause?: unknown }).cause;
  const safeCause = rawCause instanceof Error ? scrubErrorObject(rawCause, vault, tenantId) : rawCause !== undefined ? scrubStringsDeep(rawCause, vault, tenantId) : undefined;
  if (err instanceof AirlockError) {
    const detailsObj = safeDetails && typeof safeDetails === 'object' && !Array.isArray(safeDetails) ? (safeDetails as Record<string, unknown>) : undefined;
    return new AirlockError(err.code, safeMsg, { status: err.status, ...(detailsObj ? { details: detailsObj } : {}), ...(safeCause !== undefined ? { cause: safeCause } : {}) }) as unknown as T;
  }
  if (err instanceof TaacError) {
    const next = new TaacError(err.code, safeMsg, err.statusCode, safeDetails);
    if (safeCause !== undefined) Object.defineProperty(next, 'cause', { value: safeCause, writable: true, enumerable: false, configurable: true });
    return next as unknown as T;
  }
  const clone = new Error(safeMsg, safeCause !== undefined ? { cause: safeCause } : undefined) as Error & Record<string, unknown>;
  clone.name = err.name;
  for (const k of ['code', 'status', 'statusCode'] as const) {
    const v = (err as unknown as Record<string, unknown>)[k];
    if (v !== undefined) clone[k] = v;
  }
  if (safeDetails !== undefined) clone['details'] = safeDetails;
  return clone as unknown as T;
}

export function extractErrorDetailsRecord(err: unknown): Record<string, unknown> {
  const raw = err && typeof err === 'object' && 'details' in err ? (err as { details?: unknown }).details : undefined;
  return raw && typeof raw === 'object' && !Array.isArray(raw) ? (raw as Record<string, unknown>) : {};
}
export function extractErrorCode(err: unknown): string | undefined {
  if (err instanceof AirlockError || err instanceof TaacError) return err.code;
  return err && typeof err === 'object' && typeof (err as { code?: unknown }).code === 'string' ? (err as { code: string }).code : undefined;
}
function parseJsonStringArray(raw: unknown, field: string): string[] {
  if (typeof raw !== 'string') return [];
  const parsed: unknown = JSON.parse(raw);
  if (!Array.isArray(parsed)) throw new AirlockError(AIRLOCK_ERROR_CODES.EXTERNAL_RUNTIME_FAILED, `Corrupt array in airlock_tx_recovery.${field}`, { status: 500, details: { field, wanEgressBytes: 0 } });
  return parsed.filter((item): item is string => typeof item === 'string');
}

function mapRecoveryRow(row: Record<string, unknown>): PartialUndoRecoveryRecord {
  return {
    transactionId: String(row['transaction_id'] ?? ''), groupUndoToken: String(row['group_undo_token'] ?? ''),
    tenantId: String(row['tenant_id'] ?? ''), callerId: String(row['caller_id'] ?? ''),
    status: String(row['status'] ?? 'COMMITTED') as AirlockTransactionRecoveryStatus,
    totalMutatingSteps: Number(row['total_mutating_steps'] ?? 0),
    allUndoTokens: parseJsonStringArray(row['all_undo_tokens_json'], 'all_undo_tokens_json'),
    rolledBackUndoTokens: parseJsonStringArray(row['rolled_back_undo_tokens_json'], 'rolled_back_undo_tokens_json'),
    uncompensatedUndoTokens: parseJsonStringArray(row['uncompensated_undo_tokens_json'], 'uncompensated_undo_tokens_json'),
    failedStepIndex: typeof row['failed_step_index'] === 'number' ? row['failed_step_index'] : null,
    failedToolId: typeof row['failed_tool_id'] === 'string' ? row['failed_tool_id'] : null,
    failureCode: typeof row['failure_code'] === 'string' ? row['failure_code'] : null,
    failureSummary: typeof row['failure_summary'] === 'string' ? row['failure_summary'] : null,
    createdAtIso: String(row['created_at_iso'] ?? ''), updatedAtIso: String(row['updated_at_iso'] ?? ''),
  };
}

export class AirlockRecoveryStore {
  private readonly ledger: SqliteWalUndoLedger;

  constructor(ledger: SqliteWalUndoLedger) {
    this.ledger = ledger;
    this.ledger.db.exec(`
      CREATE TABLE IF NOT EXISTS airlock_tx_recovery (
        transaction_id TEXT PRIMARY KEY, group_undo_token TEXT NOT NULL UNIQUE, tenant_id TEXT NOT NULL, caller_id TEXT NOT NULL,
        status TEXT NOT NULL CHECK(status IN ('COMMITTED', 'UNDO_PENDING', 'UNDO_FAILED', 'UNDONE')),
        total_mutating_steps INTEGER NOT NULL, all_undo_tokens_json TEXT NOT NULL,
        rolled_back_undo_tokens_json TEXT NOT NULL, uncompensated_undo_tokens_json TEXT NOT NULL,
        failed_step_index INTEGER, failed_tool_id TEXT, failure_code TEXT, failure_summary TEXT,
        created_at_iso TEXT NOT NULL, updated_at_iso TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_airlock_tx_recovery_tenant ON airlock_tx_recovery (tenant_id, status);
    `);
  }

  save(record: PartialUndoRecoveryRecord, vault?: PiiSessionVault): PartialUndoRecoveryRecord {
    const safeRecord = scrubStringsDeep(record, vault ?? new PiiSessionVault(), record.tenantId);
    assertZeroRawPiiInRecord(safeRecord, { includeCorporateTin: true });
    this.ledger.db.prepare(
      `INSERT INTO airlock_tx_recovery (
        transaction_id, group_undo_token, tenant_id, caller_id, status, total_mutating_steps,
        all_undo_tokens_json, rolled_back_undo_tokens_json, uncompensated_undo_tokens_json,
        failed_step_index, failed_tool_id, failure_code, failure_summary, created_at_iso, updated_at_iso
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(transaction_id) DO UPDATE SET
        group_undo_token = excluded.group_undo_token, status = excluded.status, total_mutating_steps = excluded.total_mutating_steps,
        all_undo_tokens_json = excluded.all_undo_tokens_json, rolled_back_undo_tokens_json = excluded.rolled_back_undo_tokens_json,
        uncompensated_undo_tokens_json = excluded.uncompensated_undo_tokens_json, failed_step_index = excluded.failed_step_index,
        failed_tool_id = excluded.failed_tool_id, failure_code = excluded.failure_code, failure_summary = excluded.failure_summary,
        updated_at_iso = excluded.updated_at_iso`,
    ).run(
      safeRecord.transactionId, safeRecord.groupUndoToken, safeRecord.tenantId, safeRecord.callerId, safeRecord.status,
      safeRecord.totalMutatingSteps, JSON.stringify(safeRecord.allUndoTokens), JSON.stringify(safeRecord.rolledBackUndoTokens),
      JSON.stringify(safeRecord.uncompensatedUndoTokens), safeRecord.failedStepIndex, safeRecord.failedToolId,
      safeRecord.failureCode, safeRecord.failureSummary, safeRecord.createdAtIso, safeRecord.updatedAtIso,
    );
    return safeRecord;
  }

  getByTransactionId(transactionId: string): PartialUndoRecoveryRecord | null {
    const row = this.ledger.db.prepare('SELECT * FROM airlock_tx_recovery WHERE transaction_id = ?').get(transactionId) as Record<string, unknown> | undefined;
    return row ? mapRecoveryRow(row) : null;
  }

  getByGroupUndoToken(groupUndoToken: string): PartialUndoRecoveryRecord | null {
    const row = this.ledger.db.prepare('SELECT * FROM airlock_tx_recovery WHERE group_undo_token = ?').get(groupUndoToken) as Record<string, unknown> | undefined;
    return row ? mapRecoveryRow(row) : null;
  }

  listByTenant(tenantId: string, status?: AirlockTransactionRecoveryStatus): readonly PartialUndoRecoveryRecord[] {
    const rows = status
      ? (this.ledger.db.prepare('SELECT * FROM airlock_tx_recovery WHERE tenant_id = ? AND status = ? ORDER BY created_at_iso ASC').all(tenantId, status) as Record<string, unknown>[])
      : (this.ledger.db.prepare('SELECT * FROM airlock_tx_recovery WHERE tenant_id = ? ORDER BY created_at_iso ASC').all(tenantId) as Record<string, unknown>[]);
    return rows.map(mapRecoveryRow);
  }
}

export async function writeSummaryJson(
  jsonPath: string, record: PartialUndoRecoveryRecord, card?: BilingualRuleWRecoveryCard, vault?: PiiSessionVault, tenantId?: string,
): Promise<void> {
  const payload = { schemaVersion: 'airlock-recovery-summary-v1', record, ...(card !== undefined ? { recoveryCard: card } : {}) };
  const scrubbed = scrubStringsDeep(payload, vault ?? new PiiSessionVault(), tenantId ?? record.tenantId);
  assertZeroRawPiiInRecord(scrubbed, { includeCorporateTin: true });
  await mkdir(path.dirname(jsonPath), { recursive: true });
  await writeFile(jsonPath, `${JSON.stringify(scrubbed, null, 2)}\n`, 'utf8');
}

export interface JFlightChainCursor {
  readonly chainId: string;
  seq: number;
  prevSha256: string;
}

export async function appendJFlightOcsfLine(
  jsonlPath: string, emitted: EmittedAirlockTelemetryEvent, vault: PiiSessionVault, cursor: JFlightChainCursor, tenantId?: string,
): Promise<JFlightOcsfRecord> {
  cursor.seq += 1;
  const scrubbedEvent = scrubStringsDeep(emitted.event, vault, tenantId);
  const recordSha256 = createHash('sha256').update(JSON.stringify({ eventUid: emitted.eventUid, event: scrubbedEvent, reversibilityReceipt: emitted.reversibilityReceipt ?? null })).digest('hex');
  const envelopeEntrySha256 = createHash('sha256').update(`${cursor.prevSha256}:${cursor.seq}:${recordSha256}`).digest('hex');
  cursor.prevSha256 = envelopeEntrySha256;

  const jflightRecord = JFlightOcsfRecordSchema.parse({
    flightRecordVersion: 'jflight-v1', eventUid: emitted.eventUid, timestampIso: emitted.event.time,
    envelopeChainId: cursor.chainId, envelopeSeq: cursor.seq, envelopeEntrySha256, recordSha256, ocsfEvent: scrubbedEvent,
    reversibilityReceipt: emitted.reversibilityReceipt ?? { tier: 'system', reversibility: 'not_applicable', reversible: false, wanEgressBytes: 0 },
    privacyReceipt: { vaultMode: 'mode1', tokensMinted: vault.size, rawBlockedCount: 0, categoriesDetected: [], placeholderIntegrity: 'verified', sessionWiped: false, zeroRawPiiVerified: true },
  });
  assertZeroRawPiiInRecord(jflightRecord, { includeCorporateTin: true });
  await mkdir(path.dirname(jsonlPath), { recursive: true });
  await appendFile(jsonlPath, `${JSON.stringify(jflightRecord)}\n`, 'utf8');
  return jflightRecord;
}

export interface WalPragmaStatus {
  readonly journalMode: string;
  readonly busyTimeoutMs: number;
  readonly synchronous: number;
  readonly isFileBacked: boolean;
}

export function verifyWalLedgerPragmas(ledger: SqliteWalUndoLedger): WalPragmaStatus {
  const dbList = ledger.db.prepare('PRAGMA database_list;').all() as Array<Record<string, unknown>>;
  const mainDb = dbList.find((row) => row['name'] === 'main');
  const isFileBacked = Boolean(mainDb && typeof mainDb['file'] === 'string' && mainDb['file'].length > 0);
  const journalMode = String((ledger.db.prepare('PRAGMA journal_mode;').get() as Record<string, unknown> | undefined)?.['journal_mode'] ?? 'unknown').toLowerCase();
  const busyTimeoutMs = Number((ledger.db.prepare('PRAGMA busy_timeout;').get() as Record<string, unknown> | undefined)?.['timeout'] ?? -1);
  const synchronous = Number((ledger.db.prepare('PRAGMA synchronous;').get() as Record<string, unknown> | undefined)?.['synchronous'] ?? -1);
  const modeOk = isFileBacked ? journalMode === 'wal' : journalMode === 'wal' || journalMode === 'memory';
  if (!modeOk || busyTimeoutMs !== 5000 || synchronous !== 1) {
    throw new AirlockError(AIRLOCK_ERROR_CODES.EXTERNAL_RUNTIME_FAILED, `SQLite WAL pragma check failed (${journalMode}/${busyTimeoutMs}/${synchronous})`, {
      status: 500, details: { journalMode, busyTimeoutMs, synchronous, isFileBacked, wanEgressBytes: 0 },
    });
  }
  return { journalMode, busyTimeoutMs, synchronous, isFileBacked };
}

export async function persistMidChainFailedGroupRecord(params: {
  readonly ledger: SqliteWalUndoLedger;
  readonly groupUndoToken: string;
  readonly txId: string;
  readonly tenantId: string;
  readonly callerId: string;
  readonly forwardTokens: readonly string[];
  readonly failedToolId: string | null;
  readonly failureMessage: string;
}): Promise<void> {
  const steps: TransactionStepRecord[] = [];
  for (let i = 0; i < params.forwardTokens.length; i += 1) {
    const rec = await params.ledger.getUndoRecord(params.forwardTokens[i]!);
    steps.push({ stepIndex: i, toolId: rec?.toolId ?? params.failedToolId ?? 'unknown', undoToken: params.forwardTokens[i]!, mutates: true, plane: 'plane-2' });
  }
  await params.ledger.recordUndo({
    undoToken: params.groupUndoToken, tenantId: params.tenantId, callerId: params.callerId, toolId: TRANSACTION_GROUP_TOOL_ID,
    executionId: params.groupUndoToken, createdAtMs: Date.now(), expiresAtMs: Date.now() + 86_400_000, status: 'ACTIVE',
    undoData: { __taacTransactionGroup: true, transactionId: params.txId, steps },
    receiptData: { transactionId: params.txId, groupUndoToken: params.groupUndoToken, status: 'COMPENSATION_FAILED', steps, piiScrubbed: true },
  });
  await params.ledger.markCompensationFailed(params.groupUndoToken, params.failureMessage);
}

export function makeRewindGroupTokenPrefix(tenantId: string): string {
  return `${GROUP_UNDO_TOKEN_PREFIX}${tenantId}_${Date.now().toString(36)}_`;
}

export function parseAirlockRewindArgv(argv: readonly string[]): {
  readonly transactionId?: string | undefined;
  readonly resume: boolean;
  readonly summaryJsonPath?: string | undefined;
  readonly jflightJsonlPath?: string | undefined;
} {
  let transactionId: string | undefined;
  let resume = false;
  let summaryJsonPath: string | undefined;
  let jflightJsonlPath: string | undefined;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    if (arg === '--resume') { resume = true; const next = argv[i + 1]; if (next && !next.startsWith('-') && !transactionId) { transactionId = next; i += 1; } }
    else if (arg === '--summary-json' && argv[i + 1]) summaryJsonPath = argv[++i];
    else if (arg.startsWith('--summary-json=')) summaryJsonPath = arg.slice(15);
    else if (arg === '--jflight-jsonl' && argv[i + 1]) jflightJsonlPath = argv[++i];
    else if (arg.startsWith('--jflight-jsonl=')) jflightJsonlPath = arg.slice(16);
    else if (!arg.startsWith('-') && !transactionId) transactionId = arg;
  }
  return { transactionId, resume, summaryJsonPath, jflightJsonlPath };
}

export function buildDoor2TelemetryInput(params: {
  readonly sessionId: string; readonly tenantId: string; readonly actorRole: Role; readonly airlockProfile: AirlockProfileId;
  readonly toolId: string; readonly action: string; readonly status: string; readonly httpStatus: number;
  readonly errorCode?: string | undefined;
  readonly ledgerStatus: 'ACTIVE' | 'UNDO_PENDING' | 'UNDONE' | 'EXPIRED' | 'COMPENSATION_FAILED';
  readonly undoToken: string | null; readonly lifoGroupId: string | null; readonly lifoStepIndex: number | null;
  readonly toctouDriftDetected?: boolean | undefined;
}): AirlockTelemetryEventInput {
  return {
    sessionId: params.sessionId, tenantId: params.tenantId, actorRole: params.actorRole, airlockDoor: 'door2_openapi',
    airlockProfile: params.airlockProfile, toolId: params.toolId, action: params.action, status: params.status,
    ...(params.errorCode !== undefined ? { errorCode: params.errorCode } : {}),
    httpStatus: params.httpStatus, severityId: params.httpStatus >= 400 ? 4 : 1, wanEgressBytes: 0,
    unmapped: { airlock_tier: 'tier_b_openapi', tool_reversibility: 'reversible', undo_ledger_status: params.ledgerStatus },
    reversibilityReceipt: {
      tier: 'tier_b_openapi', reversibility: 'reversible', reversible: true, dryRunTokenJti: null, preconditionStateHash: null,
      toctouDriftDetected: params.toctouDriftDetected === true, undoToken: params.undoToken,
      undoLedgerStatus: params.ledgerStatus, lifoGroupId: params.lifoGroupId, lifoStepIndex: params.lifoStepIndex,
    },
  };
}
