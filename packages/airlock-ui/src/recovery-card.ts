// SPDX-License-Identifier: Apache-2.0
import type { ConsoleActionRecord, LifoStepState } from './drawer-data.js';
import type { AirlockRole, ConsoleI18nBundle, UiLocale } from './i18n.js';
import { escapeHtml, renderBidiText } from './i18n.js';

export interface RecoveryCardRenderInput {
  readonly t: ConsoleI18nBundle;
  readonly locale: UiLocale;
  readonly role: AirlockRole;
  readonly rec: ConsoleActionRecord;
}

function dotToneForStep(state: LifoStepState): string {
  if (state === 'undone') return 'jt-dot-ok';
  if (state === 'failed') return 'jt-dot-crit';
  return 'jt-dot-warn';
}

export function renderRecoveryCardHtml(input: RecoveryCardRenderInput): string {
  const { t, locale, role, rec } = input;
  const errHtml =
    rec.status === 'failed_undo' && rec.errorBanner
      ? `<div class="taac-error-banner">${renderBidiText(rec.errorBanner[locale])}</div>`
      : '';

  const stepsHtml = (rec.lifoSteps ?? [])
    .map(
      (s) =>
        `<div class="taac-diff-change-row">` +
        `<span class="jt-status-cell">` +
        `<span class="jt-dot ${dotToneForStep(s.state)}" aria-hidden="true"></span>` +
        `<span><bdi dir="ltr"><code>${escapeHtml(s.id)}</code></bdi> · ${escapeHtml(s.title[locale])}</span>` +
        `</span>` +
        `<span class="jt-text-2">${renderBidiText(s.detail[locale])}</span>` +
        `</div>`,
    )
    .join('');

  const resumeBtn =
    rec.allowedOps.includes('resume') && role !== 'auditor'
      ? `<button type="button" data-action="resume-rewind" data-testid="resume-rewind-btn" class="jt-btn jt-btn-primary taac-primary-confirm">${escapeHtml(t.resumeRewind)}</button>`
      : '';

  const cliHtml = rec.cliHint
    ? `<div class="jt-stack-sm"><div class="jt-row-sub">${escapeHtml(t.recoveryCliLabel)}</div>` +
      `<div class="jt-code-block"><bdi dir="ltr"><code>${escapeHtml(rec.cliHint)}</code></bdi></div></div>`
    : '';

  const riskBadge = rec.status === 'rewound' ? 'low' : 'high';
  return (
    `<div class="taac-diff-card" data-testid="recovery-diff-card">` +
    `<div class="taac-diff-header">` +
    `<div><div class="jt-heading">${escapeHtml(t.recoveryTitle)}</div><div class="jt-row-sub">${escapeHtml(rec.title[locale])}</div></div>` +
    `<div class="jt-row-inline"><span class="taac-pdpl-badge">${renderBidiText(rec.pdplTag[locale])}</span>` +
    `<span class="taac-risk-badge" data-taac-risk="${riskBadge}">${escapeHtml(t.statusLabels[rec.status])}</span></div>` +
    `</div>` +
    `${errHtml}` +
    `<div class="taac-diff-changes-list">${stepsHtml}</div>` +
    `${cliHtml}` +
    `${resumeBtn}` +
    `</div>`
  );
}
