// SPDX-License-Identifier: Apache-2.0
import {
  buildPartialUndoRecoveryCard,
  type PartialUndoRecoveryRecord,
} from '@j-tech-sa/airlock/openapi';
import type { ActionStatus, AirlockRole, BilingualText, UiLocale } from './i18n.js';

export type PolicyGroupId = 'sar-cap' | 'zatca-pdpl' | 'rewind-drift' | 'tier-a';
export type NavViewId = 'queue' | 'rewind' | 'policy' | 'receipts';
export type ActionReviewKind =
  | 'diff_approval'
  | 'drift_block'
  | 'partial_rewind'
  | 'policy_block'
  | 'receipt'
  | 'readonly';
export type ActionRiskLevel = 'low' | 'medium' | 'high' | 'critical';
export type LifoStepState = 'undone' | 'failed' | 'pending';
export type DrawerActionKind = 'approve' | 'reject' | 'revert' | 'resume' | 'rerun';

export interface ActionChangeRow {
  readonly field: BilingualText;
  readonly value: BilingualText | string;
  readonly mono: boolean;
  readonly changeType?: 'added' | 'modified' | 'removed' | undefined;
}

export interface LifoRecoveryStep {
  readonly id: string;
  state: LifoStepState;
  readonly title: BilingualText;
  detail: BilingualText;
}

export interface ActionReceipt {
  readonly receiptId: string;
  readonly inputHash: string;
  readonly outputHash: string;
  readonly sigCheck: BilingualText;
  readonly executedAt: string;
  undone: boolean;
  readonly undoToken?: string | undefined;
}

export interface ActionCustodyMeta {
  readonly preconditionSha256: string;
  readonly ocsfAction: string;
  readonly signatureAlgo: string;
  readonly signatureCheck: BilingualText;
  readonly maskedIds: readonly string[];
  readonly rawPayload: string;
}

export interface ConsoleActionRecord {
  readonly id: string;
  readonly policyGroup: PolicyGroupId;
  readonly navViews: readonly NavViewId[];
  status: ActionStatus;
  readonly amountDisplay: string;
  readonly amountSar: number;
  readonly timeUtc: string;
  readonly reviewKind: ActionReviewKind;
  readonly risk: ActionRiskLevel;
  readonly reversible: boolean;
  readonly minRole: AirlockRole;
  readonly title: BilingualText;
  readonly policyLabel: BilingualText;
  readonly pdplTag: BilingualText;
  readonly errorBanner?: BilingualText | undefined;
  readonly changes?: readonly ActionChangeRow[] | undefined;
  readonly lifoSteps?: LifoRecoveryStep[] | undefined;
  readonly cliHint?: string | undefined;
  readonly requiresStepUp?: boolean | undefined;
  readonly stepUpLabel?: BilingualText | undefined;
  receipt: ActionReceipt | null;
  readonly custody: ActionCustodyMeta;
  allowedOps: readonly DrawerActionKind[];
}

export interface ConsoleHostSnapshot {
  readonly recoveryRecords: readonly PartialUndoRecoveryRecord[];
  readonly pendingActions?: readonly ConsoleActionRecord[] | undefined;
}

export interface ConsoleRecorderSnapshot {
  readonly keyId?: string | undefined;
  readonly sigAlg?: string | undefined;
  readonly anchorManifest?: { readonly tipEntrySha256?: string | undefined } | undefined;
  readonly maskedIds?: readonly string[] | undefined;
}

export interface GpuGateState {
  readonly available: boolean;
  readonly enabled: boolean;
  readonly status: 'off' | 'unavailable' | 'ready';
  readonly vramMib: number;
  readonly modelLabel: string;
}

export interface ConsolePendingActionInput {
  readonly id: string;
  readonly policyGroup: PolicyGroupId;
  readonly navViews: readonly NavViewId[];
  readonly status: ActionStatus;
  readonly amountDisplay: string;
  readonly amountSar: number;
  readonly timeUtc: string;
  readonly reviewKind: ActionReviewKind;
  readonly risk: ActionRiskLevel;
  readonly reversible: boolean;
  readonly minRole: AirlockRole;
  readonly title: BilingualText;
  readonly policyLabel: BilingualText;
  readonly pdplTag: BilingualText;
  readonly errorBanner?: BilingualText | undefined;
  readonly changes?: readonly ActionChangeRow[] | undefined;
  readonly lifoSteps?: readonly LifoRecoveryStep[] | undefined;
  readonly cliHint?: string | undefined;
  readonly toolId?: string | undefined;
  readonly toolInput?: unknown;
  readonly receipt?: ActionReceipt | null | undefined;
  readonly custody: ActionCustodyMeta;
  readonly undoToken?: string | undefined;
  readonly transactionId?: string | undefined;
  readonly requiresStepUp?: boolean | undefined;
  readonly stepUpLabel?: BilingualText | undefined;
  readonly onApprove?: ((ctx: { role: AirlockRole; confirmed: boolean; locale: UiLocale }) => Promise<ActionReceipt | void> | ActionReceipt | void) | undefined;
  readonly onReject?: ((ctx: { role: AirlockRole; reason?: string | undefined; locale: UiLocale }) => Promise<void> | void) | undefined;
  readonly onRevert?: ((ctx: { role: AirlockRole; locale: UiLocale }) => Promise<void> | void) | undefined;
  readonly onResume?: ((ctx: { role: AirlockRole; locale: UiLocale }) => Promise<void> | void) | undefined;
  readonly onRerun?: ((ctx: { role: AirlockRole; locale: UiLocale }) => Promise<void> | void) | undefined;
}

const bi = (en: string, ar: string): BilingualText => ({ en, ar });

export function computeAllowedOps(
  rec: Pick<ConsoleActionRecord, 'status' | 'reviewKind' | 'reversible' | 'receipt'>,
): readonly DrawerActionKind[] {
  if (rec.receipt && !rec.receipt.undone && rec.reversible) return ['revert'];
  if (rec.status === 'pending' && rec.reviewKind === 'diff_approval') return ['approve', 'reject', 'rerun'];
  if (rec.status === 'blocked' && (rec.reviewKind === 'drift_block' || rec.reviewKind === 'diff_approval')) return ['rerun'];
  if (rec.status === 'failed_undo' && rec.reviewKind === 'partial_rewind') return ['resume'];
  return [];
}

function formatIsoTimeUtc(iso: string): string {
  const idx = iso.indexOf('T');
  if (idx < 0) return iso;
  return iso.slice(idx + 1).replace(/\.\d{3}Z$/, 'Z');
}

function shortTokenLabel(token: string): string {
  return token.length > 18 ? `${token.slice(0, 12)}...${token.slice(-4)}` : token;
}

function mapRecoveryStatus(status: PartialUndoRecoveryRecord['status']): {
  readonly uiStatus: ActionStatus;
  readonly reviewKind: ActionReviewKind;
  readonly risk: ActionRiskLevel;
} {
  if (status === 'UNDO_FAILED') return { uiStatus: 'failed_undo', reviewKind: 'partial_rewind', risk: 'high' };
  if (status === 'UNDONE') return { uiStatus: 'rewound', reviewKind: 'partial_rewind', risk: 'low' };
  if (status === 'UNDO_PENDING') return { uiStatus: 'pending', reviewKind: 'partial_rewind', risk: 'medium' };
  return { uiStatus: 'applied', reviewKind: 'receipt', risk: 'low' };
}

function projectRecoveryToSteps(rec: PartialUndoRecoveryRecord): LifoRecoveryStep[] {
  const rolledSet = new Set(rec.rolledBackUndoTokens);
  const firstUncompensated = rec.uncompensatedUndoTokens[0];
  return [...rec.allUndoTokens].reverse().map((tok, idx) => {
    let state: LifoStepState = 'pending';
    let detail = bi('Pending Resume', 'بانتظار الاستئناف');
    if (rec.status === 'UNDONE' || rolledSet.has(tok)) {
      state = 'undone';
      detail = bi('Undone', 'تم التراجع');
    } else if (rec.status === 'UNDO_FAILED' && tok === firstUncompensated) {
      state = 'failed';
      const code = rec.failureCode ?? 'Failed';
      detail = bi(code, `فشل {{${code}}}`);
    }
    return {
      id: shortTokenLabel(tok),
      state,
      title: bi(`Step ${idx + 1}`, `الخطوة ${idx + 1}`),
      detail,
    };
  });
}

function projectSingleRecovery(
  rec: PartialUndoRecoveryRecord,
  recorder?: ConsoleRecorderSnapshot,
): ConsoleActionRecord {
  const id = rec.transactionId.startsWith('#') ? rec.transactionId : `#${rec.transactionId}`;
  const mapped = mapRecoveryStatus(rec.status);
  const card = buildPartialUndoRecoveryCard(rec);
  const anchorTip = recorder?.anchorManifest?.tipEntrySha256;
  const sigAlgo = recorder?.sigAlg === 'ed25519+ml-dsa-65'
    ? 'Ed25519 + ML-DSA-65'
    : (recorder?.sigAlg ?? 'Ed25519 + ML-DSA-65');
  const sigCheck = anchorTip
    ? bi('{{Ed25519 + ML-DSA-65}} · Anchored', '{{Ed25519 + ML-DSA-65}} · موثّق')
    : bi('Local Undo Anchor', 'مرجع سجل التراجع المحلي');
  const maskedSet = new Set<string>([rec.transactionId, ...(recorder?.maskedIds ?? [])]);
  const receipt: ActionReceipt | null = rec.status === 'COMMITTED'
    ? {
        receiptId: rec.groupUndoToken,
        inputHash: shortTokenLabel(anchorTip ?? rec.groupUndoToken),
        outputHash: shortTokenLabel(rec.groupUndoToken),
        sigCheck,
        executedAt: rec.updatedAtIso.replace('T', ' ').replace(/\.\d{3}Z$/, 'Z'),
        undone: false,
        undoToken: rec.groupUndoToken,
      }
    : null;
  const safePayload = JSON.stringify({
    transactionId: rec.transactionId,
    status: rec.status,
    groupUndoToken: rec.groupUndoToken,
    failedToolId: rec.failedToolId,
    failureCode: rec.failureCode,
    resumeCommand: card.resumeCommand,
    ...(recorder?.keyId ? { keyId: recorder.keyId } : {}),
    ...(anchorTip ? { anchorTipSha256: anchorTip } : {}),
  });
  const base: Omit<ConsoleActionRecord, 'allowedOps'> = {
    id,
    policyGroup: 'rewind-drift',
    navViews: mapped.uiStatus === 'applied' ? ['queue', 'receipts'] : ['queue', 'rewind', 'receipts'],
    status: mapped.uiStatus,
    amountDisplay: '0 SAR',
    amountSar: 0,
    timeUtc: formatIsoTimeUtc(rec.updatedAtIso),
    reviewKind: mapped.reviewKind,
    risk: mapped.risk,
    reversible: true,
    minRole: 'team',
    title: bi(card.titleEn, card.titleAr),
    policyLabel: bi(
      rec.status === 'UNDO_FAILED' ? `UNDO_FAILED · ${rec.failureCode ?? 'Resume Ready'}` : rec.status,
      rec.status === 'UNDO_FAILED' ? '{{UNDO_FAILED}} · جاهز للاستئناف' : `{{${rec.status}}}`,
    ),
    pdplTag: bi('PDPL Art. 29 · Masked', 'المادة 29 · مقنّع'),
    ...(rec.status === 'UNDO_FAILED' ? { errorBanner: bi(card.summaryEn, card.summaryAr) } : {}),
    ...(mapped.reviewKind === 'partial_rewind' ? { lifoSteps: projectRecoveryToSteps(rec), cliHint: card.resumeCommand } : {}),
    receipt,
    custody: {
      preconditionSha256: anchorTip ?? rec.groupUndoToken,
      ocsfAction: mapped.reviewKind === 'partial_rewind' ? 'airlock.ledger.rewind.partial' : 'airlock.ledger.transaction.committed',
      signatureAlgo: sigAlgo,
      signatureCheck: sigCheck,
      maskedIds: [...maskedSet],
      rawPayload: safePayload,
    },
  };
  return { ...base, allowedOps: computeAllowedOps(base) };
}

export function projectHostStateToConsoleRecords(
  hostSnapshot: ConsoleHostSnapshot,
  recorderSnapshot?: ConsoleRecorderSnapshot,
): ConsoleActionRecord[] {
  const out: ConsoleActionRecord[] = [];
  const seenIds = new Set<string>();
  for (const pending of hostSnapshot.pendingActions ?? []) {
    const cloned = structuredClone(pending);
    cloned.allowedOps = computeAllowedOps(cloned);
    out.push(cloned);
    seenIds.add(cloned.id);
  }
  for (const recovery of hostSnapshot.recoveryRecords) {
    const projected = projectSingleRecovery(recovery, recorderSnapshot);
    if (seenIds.has(projected.id)) continue;
    out.push(projected);
    seenIds.add(projected.id);
  }
  return out;
}
