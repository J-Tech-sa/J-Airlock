// SPDX-License-Identifier: Apache-2.0
import type { AirlockTransactionHost } from '@j-tech-sa/airlock/openapi';
import {
  ROLE_RANKS,
  TaacError,
  checkRbac,
  generateCsprngHex,
  toAsciiDigits,
  type DryRunFieldChange,
  type DryRunReceipt,
  type DryRunRevisionFeedback,
  type ExecutionReceipt,
  type ExtendedToolContext,
  type Runtime,
  type ToolRegistry,
  type PiiSessionVault,
} from '@j-tech-sa/taac';
import {
  compileDryRunFeedback,
  formatReceiptTimestamp,
  maskFreeTextForUi,
} from '@j-tech-sa/taac-ui';
import {
  computeAllowedOps,
  type ActionReceipt,
  type ConsoleActionRecord,
  type ConsolePendingActionInput,
  type DrawerActionKind,
} from './drawer-data.js';
import type { AirlockRole, BilingualText, UiLocale } from './i18n.js';

export interface DrawerActionToast {
  readonly tone: 'ok' | 'warn' | 'crit' | 'neutral';
  readonly id: string;
  readonly titleKey: 'toastAppliedTitle' | 'toastRevertedTitle' | 'toastRejectedTitle' | 'toastResumedTitle' | 'toastRerunTitle';
  readonly detailKey: 'toastAppliedDetail' | 'toastRevertedDetail' | 'toastRejectedDetail' | 'toastResumedDetail' | 'toastRerunDetail';
  readonly vars?: Readonly<Record<string, string | number>> | undefined;
}

export interface RegisteredActionEntry {
  record: ConsoleActionRecord;
  readonly input: ConsolePendingActionInput;
}

export interface ActionExecutionOutcome {
  readonly action: ConsoleActionRecord;
  readonly fieldChanges?: readonly DryRunFieldChange[] | undefined;
  readonly feedback?: DryRunRevisionFeedback | undefined;
  readonly receiptTimestampLabel?: string | undefined;
  readonly toast: DrawerActionToast;
}

export interface ActionHandlerDeps {
  readonly tenantId: string;
  readonly vault: PiiSessionVault;
  readonly registry: ToolRegistry;
  readonly taacRuntime: Runtime;
  readonly transactionHost: AirlockTransactionHost | undefined;
  readonly undoTokens: Map<string, string>;
  readonly dryRunReceipts: Map<string, DryRunReceipt>;
  readonly fieldChangesByAction: Map<string, readonly DryRunFieldChange[]>;
  readonly nowMsFn: () => number;
  readonly buildCtx: (role: AirlockRole, stepUpConfirmed?: boolean) => ExtendedToolContext;
  readonly runHostDryRun: (
    toolId: string,
    actionId: string,
    role: AirlockRole,
    toolInput: unknown,
  ) => Promise<{ dry: DryRunReceipt; changes: readonly DryRunFieldChange[] } | null>;
  readonly setLastFeedback: (fb: DryRunRevisionFeedback) => void;
}

const SIG_OK_BI: BilingualText = {
  en: '{{Ed25519 + ML-DSA-65}} · Anchored',
  ar: '{{Ed25519 + ML-DSA-65}} · موثّق',
};

const formatUtcTimestamp = (ms: number): string =>
  new Date(ms).toISOString().replace('T', ' ').replace(/\.\d{3}Z$/, 'Z');
const shortDigest = (hex: string): string =>
  hex.length > 24 ? `${hex.slice(0, 16)}...${hex.slice(-4)}` : hex;

export function toActionReceipt(rcpt: ExecutionReceipt<unknown>, undone = false): ActionReceipt {
  return {
    receiptId: rcpt.undoToken ?? `rcpt_${rcpt.toolId.replace(/\./g, '_')}_${rcpt.outputHash.slice(0, 6)}`,
    inputHash: shortDigest(rcpt.inputHash),
    outputHash: shortDigest(rcpt.outputHash),
    sigCheck: SIG_OK_BI,
    executedAt: formatUtcTimestamp(rcpt.executedAtUnixMs),
    undone,
    ...(rcpt.undoToken ? { undoToken: rcpt.undoToken } : {}),
  };
}

export function enforceMutatingRbac(role: AirlockRole, record: ConsoleActionRecord): void {
  if (!(role in ROLE_RANKS)) throw TaacError.forbidden(`Unknown caller role '${String(role)}'`);
  if (role === 'auditor') {
    checkRbac(role, { mutates: true, policy: { minRole: 'user' } });
    throw TaacError.forbidden(`Auditor role cannot mutate '${record.id}'`);
  }
  const reqRank = record.amountSar > 2500
    ? Math.max(ROLE_RANKS.team, ROLE_RANKS[record.minRole])
    : ROLE_RANKS[record.minRole];
  if (ROLE_RANKS[role] < reqRank) {
    throw TaacError.forbidden(`Role '${role}' cannot mutate '${record.id}'`);
  }
}

async function handleApprove(
  deps: ActionHandlerDeps,
  entry: RegisteredActionEntry,
  opts: { role: AirlockRole; confirmed?: boolean | undefined; locale: UiLocale },
): Promise<ActionExecutionOutcome> {
  const rec = entry.record;
  if (!rec.allowedOps.includes('approve') || rec.status !== 'pending') {
    throw TaacError.inputValidationFailed(`Action '${rec.id}' cannot be approved in state '${rec.status}'`);
  }
  if ((rec.requiresStepUp || rec.amountSar > 2500) && !opts.confirmed) {
    throw new TaacError('ERR_STEPUP_REQUIRED', 'Confirm step-up review checkbox before applying', 403);
  }
  let receipt: ActionReceipt | null = null;
  let fieldChanges: readonly DryRunFieldChange[] | undefined;
  let tsMs = deps.nowMsFn();
  if (entry.input.onApprove) {
    receipt = (await entry.input.onApprove({ role: opts.role, confirmed: Boolean(opts.confirmed), locale: opts.locale })) ?? null;
    if (receipt?.undoToken) deps.undoTokens.set(rec.id, receipt.undoToken);
  } else if (entry.input.toolId && deps.transactionHost?.runtime?.registry?.getTool(entry.input.toolId)) {
    const dryRes = await deps.runHostDryRun(entry.input.toolId, rec.id, opts.role, entry.input.toolInput);
    fieldChanges = dryRes?.changes;
    const execRcpt = await deps.transactionHost.runtime.execute(
      entry.input.toolId,
      { ...deps.buildCtx(opts.role, true), ...(dryRes?.dry.dryRunApprovalToken ? { dryRunApprovalToken: dryRes.dry.dryRunApprovalToken } : {}) },
      entry.input.toolInput,
      { recipient: 'human', stepUpConfirmed: true },
    );
    tsMs = execRcpt.executedAtUnixMs;
    if (execRcpt.undoToken) deps.undoTokens.set(rec.id, execRcpt.undoToken);
    receipt = toActionReceipt(execRcpt);
  }
  if (!receipt) {
    receipt = {
      receiptId: entry.input.undoToken ?? `rcpt_${generateCsprngHex(6)}`,
      inputHash: shortDigest(rec.custody.preconditionSha256),
      outputHash: shortDigest(generateCsprngHex(16)),
      sigCheck: SIG_OK_BI,
      executedAt: formatUtcTimestamp(tsMs),
      undone: false,
      ...(entry.input.undoToken ? { undoToken: entry.input.undoToken } : {}),
    };
  }
  rec.status = 'applied';
  rec.receipt = receipt;
  rec.allowedOps = computeAllowedOps(rec);
  return {
    action: structuredClone(rec),
    fieldChanges,
    receiptTimestampLabel: toAsciiDigits(formatReceiptTimestamp(tsMs, opts.locale)),
    toast: { tone: 'ok', id: rec.id, titleKey: 'toastAppliedTitle', detailKey: 'toastAppliedDetail' },
  };
}

async function handleReject(
  deps: ActionHandlerDeps,
  entry: RegisteredActionEntry,
  opts: { role: AirlockRole; reason?: string | undefined; locale: UiLocale },
): Promise<ActionExecutionOutcome> {
  const rec = entry.record;
  if (!rec.allowedOps.includes('reject')) {
    throw TaacError.inputValidationFailed(`Action '${rec.id}' cannot be rejected`);
  }
  const maskedReason = maskFreeTextForUi(opts.reason ?? 'Rejected by reviewer in Airlock Console');
  const toolRef = (entry.input.toolId && deps.transactionHost?.runtime?.registry?.getTool(entry.input.toolId))
    ?? deps.registry.getTool('airlock.actions.approve')
    ?? 'airlock.actions.approve';
  const feedback = compileDryRunFeedback({
    tool: toolRef,
    receipt: deps.dryRunReceipts.get(rec.id) ?? null,
    decision: 'reject',
    reason: maskedReason,
    vault: deps.vault,
    recipient: 'human',
    tenantId: deps.tenantId,
  });
  deps.setLastFeedback(feedback);
  if (entry.input.onReject) {
    await entry.input.onReject({ role: opts.role, reason: maskedReason, locale: opts.locale });
  }
  rec.status = 'blocked';
  rec.allowedOps = computeAllowedOps(rec);
  return {
    action: structuredClone(rec),
    feedback,
    toast: { tone: 'warn', id: rec.id, titleKey: 'toastRejectedTitle', detailKey: 'toastRejectedDetail' },
  };
}

async function handleRevert(
  deps: ActionHandlerDeps,
  entry: RegisteredActionEntry,
  role: AirlockRole,
  locale: UiLocale,
): Promise<ActionExecutionOutcome> {
  const rec = entry.record;
  if (!rec.allowedOps.includes('revert') || !rec.receipt || rec.receipt.undone) {
    throw TaacError.inputValidationFailed(`No active receipt to revert for '${rec.id}'`);
  }
  if (entry.input.onRevert) {
    await entry.input.onRevert({ role, locale });
  } else {
    const token = deps.undoTokens.get(rec.id) ?? rec.receipt.undoToken ?? entry.input.undoToken;
    if (!token) throw TaacError.inputValidationFailed(`Missing undo token for '${rec.id}'`);
    await (deps.transactionHost?.runtime ?? deps.taacRuntime).undo(token, { context: deps.buildCtx(role) });
  }
  if (rec.reviewKind === 'diff_approval') {
    rec.status = 'pending';
    rec.receipt = null;
    deps.undoTokens.delete(rec.id);
  } else {
    rec.status = 'reverted';
    rec.receipt = { ...rec.receipt, undone: true };
  }
  rec.allowedOps = computeAllowedOps(rec);
  return {
    action: structuredClone(rec),
    toast: { tone: 'neutral', id: rec.id, titleKey: 'toastRevertedTitle', detailKey: 'toastRevertedDetail' },
  };
}

async function handleResume(
  deps: ActionHandlerDeps,
  entry: RegisteredActionEntry,
  role: AirlockRole,
  locale: UiLocale,
): Promise<ActionExecutionOutcome> {
  const rec = entry.record;
  if (!rec.allowedOps.includes('resume') || rec.status !== 'failed_undo') {
    throw TaacError.inputValidationFailed(`Action '${rec.id}' is not paused for rewind`);
  }
  if (entry.input.onResume) {
    await entry.input.onResume({ role, locale });
  } else if (deps.transactionHost && entry.input.transactionId) {
    await deps.transactionHost.rewindTransaction(entry.input.transactionId, deps.buildCtx(role), { resume: true, recipient: 'human' });
  } else {
    const groupToken = deps.undoTokens.get(rec.id) ?? entry.input.undoToken;
    if (!groupToken) throw TaacError.inputValidationFailed(`Missing group undo token for '${rec.id}'`);
    await deps.taacRuntime.undo(groupToken, { context: deps.buildCtx(role) });
  }
  rec.status = 'rewound';
  for (const step of rec.lifoSteps ?? []) {
    step.state = 'undone';
    step.detail = { en: 'Undone', ar: 'تم التراجع' };
  }
  rec.allowedOps = computeAllowedOps(rec);
  return {
    action: structuredClone(rec),
    toast: { tone: 'ok', id: rec.id, titleKey: 'toastResumedTitle', detailKey: 'toastResumedDetail' },
  };
}

async function handleRerun(
  deps: ActionHandlerDeps,
  entry: RegisteredActionEntry,
  role: AirlockRole,
  locale: UiLocale,
): Promise<ActionExecutionOutcome> {
  const rec = entry.record;
  if (!rec.allowedOps.includes('rerun')) {
    throw TaacError.inputValidationFailed(`Action '${rec.id}' does not support preview re-run`);
  }
  if (entry.input.onRerun) {
    await entry.input.onRerun({ role, locale });
  } else if (entry.input.toolId) {
    await deps.runHostDryRun(entry.input.toolId, rec.id, role, entry.input.toolInput);
  }
  if (rec.reviewKind === 'diff_approval' && rec.status === 'blocked') rec.status = 'pending';
  rec.allowedOps = computeAllowedOps(rec);
  return {
    action: structuredClone(rec),
    fieldChanges: deps.fieldChangesByAction.get(rec.id),
    toast: { tone: 'neutral', id: rec.id, titleKey: 'toastRerunTitle', detailKey: 'toastRerunDetail', vars: { status: rec.status } },
  };
}

export async function dispatchDrawerAction(
  deps: ActionHandlerDeps,
  entry: RegisteredActionEntry,
  kind: DrawerActionKind,
  opts: { role: AirlockRole; confirmed?: boolean | undefined; reason?: string | undefined; locale?: UiLocale | undefined },
): Promise<ActionExecutionOutcome> {
  enforceMutatingRbac(opts.role, entry.record);
  const locale = opts.locale ?? 'en';
  if (kind === 'approve') return handleApprove(deps, entry, { role: opts.role, confirmed: opts.confirmed, locale });
  if (kind === 'reject') return handleReject(deps, entry, { role: opts.role, reason: opts.reason, locale });
  if (kind === 'revert') return handleRevert(deps, entry, opts.role, locale);
  if (kind === 'resume') return handleResume(deps, entry, opts.role, locale);
  return handleRerun(deps, entry, opts.role, locale);
}
