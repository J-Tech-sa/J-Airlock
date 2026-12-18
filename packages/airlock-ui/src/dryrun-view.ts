// SPDX-License-Identifier: Apache-2.0
import type { DryRunFieldChange } from '@j-tech-sa/taac';
import type { ActionRiskLevel, ConsoleActionRecord } from './drawer-data.js';
import type { AirlockRole, BilingualText, ConsoleI18nBundle, UiLocale } from './i18n.js';
import { escapeHtml, formatI18nTemplate, renderBidiText } from './i18n.js';

export interface DryRunCardRenderInput {
  readonly t: ConsoleI18nBundle;
  readonly locale: UiLocale;
  readonly role: AirlockRole;
  readonly rec: ConsoleActionRecord;
  readonly fieldChanges?: readonly DryRunFieldChange[] | undefined;
  readonly confirmChecked?: boolean | undefined;
  readonly confirmWarning?: boolean | undefined;
}

export interface ReceiptBarRenderInput {
  readonly t: ConsoleI18nBundle;
  readonly locale: UiLocale;
  readonly role: AirlockRole;
  readonly rec: ConsoleActionRecord;
}

function pickBi(val: BilingualText | string, locale: UiLocale): string {
  return typeof val === 'string' ? val : val[locale];
}

function normalizeChangeType(raw: string | undefined): 'added' | 'modified' | 'removed' {
  if (raw === 'added' || raw === 'removed') return raw;
  return 'modified';
}

function renderChangeRowHtml(
  label: string,
  val: string,
  mono: boolean,
  changeType: 'added' | 'modified' | 'removed',
): string {
  const valueHtml = mono
    ? `<span class="jt-mono"><bdi dir="ltr">${escapeHtml(val)}</bdi></span>`
    : `<span>${renderBidiText(val)}</span>`;
  return (
    `<div class="taac-diff-change-row">` +
    `<span class="taac-diff-change-meta">` +
    `<span class="taac-diff-change-dot" data-taac-change="${changeType}" aria-hidden="true"></span>` +
    `<span class="taac-diff-change-field">${escapeHtml(label)}</span>` +
    `</span>` +
    `${valueHtml}` +
    `</div>`
  );
}

function renderActionControls(input: DryRunCardRenderInput): string {
  const { t, locale, role, rec, confirmChecked, confirmWarning } = input;
  const isAuditor = role === 'auditor';
  const ops = rec.allowedOps;

  if (!isAuditor && ops.includes('approve')) {
    const needsStepUp = Boolean(rec.requiresStepUp || rec.amountSar > 2500);
    const labelText = rec.stepUpLabel
      ? rec.stepUpLabel[locale]
      : formatI18nTemplate(t.confirmCheckLabel, { label: `{{${rec.amountDisplay}}}` });
    const warnText = formatI18nTemplate(t.confirmCheckRequired, { id: `{{${rec.id}}}` });
    const checkbox = needsStepUp
      ? `<label class="jt-checkbox-label">` +
        `<input type="checkbox" id="confirm-review-chk" data-testid="confirm-review-chk" class="jt-checkbox"${confirmChecked ? ' checked' : ''} />` +
        `<span>${renderBidiText(labelText)}</span>` +
        `</label>` +
        (confirmWarning ? `<div class="jt-notice-banner" data-tone="warn">${renderBidiText(warnText)}</div>` : '')
      : '';
    const rejectBtn = ops.includes('reject')
      ? `<button type="button" data-action="reject-item" data-testid="diff-reject-btn" class="jt-btn jt-btn-secondary">${escapeHtml(t.rejectBtn)}</button>`
      : '';
    return (
      `${checkbox}` +
      `<div class="jt-row-inline">` +
      `<button type="button" data-action="confirm-apply" data-testid="diff-confirm-btn" class="jt-btn jt-btn-primary taac-primary-confirm">${escapeHtml(t.confirmApply)}</button>` +
      `${rejectBtn}` +
      `</div>`
    );
  }
  if (!isAuditor && ops.includes('rerun')) {
    return `<button type="button" data-action="rerun-preview" data-testid="rerun-preview-btn" class="jt-btn jt-btn-secondary">${escapeHtml(t.rerunPreview)}</button>`;
  }
  if (rec.reviewKind === 'readonly') {
    return `<div class="jt-notice-banner">${escapeHtml(t.nonReversibleNote)}</div>`;
  }
  return '';
}

export function renderDryRunCardHtml(input: DryRunCardRenderInput): string {
  const { t, locale, rec, fieldChanges } = input;
  const errHtml = rec.errorBanner
    ? `<div class="taac-error-banner">${renderBidiText(rec.errorBanner[locale])}</div>`
    : '';
  const rowsHtml = (rec.changes ?? [])
    .map((c, idx) => {
      const derivedType = fieldChanges?.[idx]?.changeType ?? c.changeType;
      return renderChangeRowHtml(
        c.field[locale],
        pickBi(c.value, locale),
        Boolean(c.mono),
        normalizeChangeType(derivedType),
      );
    })
    .join('');

  const riskLevel: ActionRiskLevel = rec.risk;
  const badge = rec.reversible
    ? `<span class="taac-risk-badge" data-taac-risk="${escapeHtml(riskLevel)}">${escapeHtml(t.statusLabels[rec.status])}</span>`
    : `<span class="taac-reversible-badge" data-taac-reversible="false">${escapeHtml(t.nonReversibleBadge)}</span>`;

  return (
    `<div class="taac-diff-card" data-testid="dry-run-diff-card">` +
    `<div class="taac-diff-header">` +
    `<div><div class="jt-heading">${escapeHtml(t.diffTitle)}</div>` +
    `<div class="jt-row-sub"><bdi dir="ltr"><code>${escapeHtml(rec.id)}</code></bdi> · ${escapeHtml(rec.title[locale])}</div></div>` +
    `<div class="jt-row-inline"><span class="taac-pdpl-badge">${renderBidiText(rec.pdplTag[locale])}</span>${badge}</div>` +
    `</div>` +
    `${errHtml}` +
    `<div class="taac-diff-changes-list">${rowsHtml}</div>` +
    `${renderActionControls(input)}` +
    `</div>`
  );
}

export function renderReceiptBarHtml(input: ReceiptBarRenderInput): string {
  const { t, locale, role, rec } = input;
  const rcpt = rec.receipt;
  if (!rcpt) return '';
  const undoBtn =
    !rcpt.undone && rec.allowedOps.includes('revert') && role !== 'auditor'
      ? `<button type="button" data-action="revert-receipt" data-testid="receipt-undo-btn" class="jt-btn jt-btn-secondary taac-undo-btn">${escapeHtml(t.revertChanges)}</button>`
      : '';
  return (
    `<div class="taac-receipt-bar" data-testid="execution-receipt-bar" data-taac-undone="${rcpt.undone ? 'true' : 'false'}">` +
    `<div class="taac-receipt-header">` +
    `<span class="jt-heading">${escapeHtml(rcpt.undone ? t.receiptUndoneTitle : t.receiptTitle)}</span>` +
    `<span class="taac-badge">${escapeHtml(rcpt.undone ? t.receiptUndoneBadge : t.receiptActiveBadge)}</span>` +
    `</div>` +
    `<div class="jt-row-sub"><bdi dir="ltr"><code>${escapeHtml(rec.id)}</code></bdi> · ${escapeHtml(rec.title[locale])} · <bdi dir="ltr">${escapeHtml(rec.amountDisplay)}</bdi></div>` +
    `<div class="taac-receipt-meta">` +
    `<div><div class="taac-receipt-meta-label">${escapeHtml(t.receiptInputLabel)}</div><div class="taac-receipt-meta-value"><bdi dir="ltr"><code>${escapeHtml(rcpt.inputHash)}</code></bdi></div></div>` +
    `<div><div class="taac-receipt-meta-label">${escapeHtml(t.receiptOutputLabel)}</div><div class="taac-receipt-meta-value"><bdi dir="ltr"><code>${escapeHtml(rcpt.outputHash)}</code></bdi></div></div>` +
    `<div><div class="taac-receipt-meta-label">${escapeHtml(t.receiptSigLabel)}</div><div class="taac-receipt-meta-value">${renderBidiText(pickBi(rcpt.sigCheck, locale))}</div></div>` +
    `<div><div class="taac-receipt-meta-label">${escapeHtml(t.receiptTimeLabel)}</div><div class="taac-receipt-meta-value"><bdi dir="ltr"><code>${escapeHtml(rcpt.executedAt)}</code></bdi></div></div>` +
    `</div>` +
    `${undoBtn}` +
    `</div>`
  );
}
