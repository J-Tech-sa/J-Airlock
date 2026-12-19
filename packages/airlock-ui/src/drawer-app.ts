// SPDX-License-Identifier: Apache-2.0
import type { AirlockProfileId } from '@j-tech-sa/airlock/schema';
import type { DryRunFieldChange } from '@j-tech-sa/taac';
import type { ConsoleActionRecord, NavViewId, PolicyGroupId } from './drawer-data.js';
import { renderDryRunCardHtml, renderReceiptBarHtml } from './dryrun-view.js';
import {
  CONSOLE_I18N,
  escapeHtml,
  renderBidiText,
  type AirlockRole,
  type ConsoleI18nBundle,
  type InspectorSize,
  type InspectorTab,
  type UiLocale,
  type UiTheme,
} from './i18n.js';
import { renderRecoveryCardHtml } from './recovery-card.js';

export const STRICT_CONSOLE_CSP =
  "default-src 'self'; font-src 'self'; img-src 'self'; script-src 'self'; style-src 'self'; style-src-attr 'none'; connect-src 'self' http://127.0.0.1:*";

export type StatusChipFilter = 'all' | 'pending' | 'blocked' | 'failed_undo';

export interface DrawerRenderOptions {
  readonly profileId?: AirlockProfileId | undefined;
  readonly locale?: UiLocale | undefined;
  readonly theme?: UiTheme | undefined;
  readonly role?: AirlockRole | undefined;
  readonly navView?: NavViewId | undefined;
  readonly statusFilter?: StatusChipFilter | undefined;
  readonly policyFilter?: 'all' | PolicyGroupId | undefined;
  readonly search?: string | undefined;
  readonly inspectorSize?: InspectorSize | undefined;
  readonly inspectorTab?: InspectorTab | undefined;
  readonly selectedId?: string | undefined;
  readonly records: readonly ConsoleActionRecord[];
  readonly fieldChangesByAction?: Readonly<Record<string, readonly DryRunFieldChange[]>> | undefined;
}

function dotClassForStatus(status: ConsoleActionRecord['status']): string {
  if (status === 'applied' || status === 'rewound') return 'jt-dot-ok';
  if (status === 'pending') return 'jt-dot-warn';
  if (status === 'blocked' || status === 'failed_undo') return 'jt-dot-crit';
  return 'jt-dot-muted';
}

function matchesNavView(rec: ConsoleActionRecord, navView: NavViewId): boolean {
  if (navView === 'queue') return true;
  if (navView === 'policy') return rec.navViews.includes('policy');
  return rec.navViews.includes(navView) || rec.status === 'applied' || rec.status === 'reverted' || rec.status === 'rewound';
}

function filterRecords(
  records: readonly ConsoleActionRecord[],
  navView: NavViewId,
  statusFilter: StatusChipFilter,
  policyFilter: 'all' | PolicyGroupId,
  search: string,
): ConsoleActionRecord[] {
  const q = search.trim().toLowerCase();
  return records.filter((r) => {
    if (!matchesNavView(r, navView)) return false;
    if (statusFilter !== 'all' && r.status !== statusFilter) return false;
    if (policyFilter !== 'all' && r.policyGroup !== policyFilter) return false;
    if (!q) return true;
    const hay = [r.id, r.title.en, r.title.ar, r.policyLabel.en, r.policyLabel.ar, r.custody.rawPayload, ...r.custody.maskedIds]
      .join(' ')
      .toLowerCase();
    return hay.includes(q);
  });
}

function renderTopbar(
  t: ConsoleI18nBundle,
  profileId: AirlockProfileId,
  dir: 'ltr' | 'rtl',
  theme: UiTheme,
  role: AirlockRole,
  inspectorSize: InspectorSize,
): string {
  const roleOptions = (['admin', 'team', 'user', 'auditor'] as const)
    .map((r) => `<option value="${r}"${role === r ? ' selected' : ''}>${escapeHtml(t.roles[r])}</option>`)
    .join('');
  const themeLabel = theme === 'dark' ? t.themeToLight : t.themeToDark;
  const sunCls = theme === 'dark' ? '' : ' class="jt-hidden"';
  const moonCls = theme === 'light' ? '' : ' class="jt-hidden"';
  const showCls = inspectorSize === 'hidden' ? 'jt-btn jt-btn-secondary' : 'jt-btn jt-btn-secondary jt-hidden';

  return (
    `<header class="jt-topbar">` +
    `<div class="jt-topbar-start">` +
    `<div class="jt-breadcrumb"><span class="jt-text-2">J-Airlock</span>` +
    `<span class="jt-text-2" aria-hidden="true"> / </span>` +
    `<span id="topbar-screen-title">${escapeHtml(t.screenTitle)}</span></div>` +
    `<span class="jt-brand-micro-tag"><bdi dir="ltr">${escapeHtml(profileId)}</bdi></span>` +
    `</div>` +
    `<div class="jt-topbar-end">` +
    `<div class="jt-select-wrap">` +
    `<label for="role-select" id="role-select-label" class="jt-sr-only">${escapeHtml(t.roleLabel)}</label>` +
    `<select id="role-select" data-testid="role-select" class="jt-select" dir="${dir}">${roleOptions}</select>` +
    `<svg class="jt-select-caret" width="14" height="14" viewBox="0 0 16 16" fill="none" aria-hidden="true">` +
    `<path d="M4 6l4 4 4-4" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" /></svg>` +
    `</div>` +
    `<button type="button" id="show-inspector-btn" data-testid="show-inspector-btn" class="${showCls}">${escapeHtml(t.showInspector)}</button>` +
    `<button type="button" id="theme-toggle-btn" data-testid="theme-toggle" class="jt-btn jt-icon-btn jt-btn-secondary" aria-label="${escapeHtml(themeLabel)}" title="${escapeHtml(themeLabel)}">` +
    `<svg id="icon-sun"${sunCls} width="15" height="15" viewBox="0 0 16 16" fill="none" aria-hidden="true"><circle cx="8" cy="8" r="3" stroke="currentColor" stroke-width="1.4" /><path d="M8 1.5v1.6M8 12.9v1.6M1.5 8h1.6M12.9 8h1.6M3.4 3.4l1.1 1.1M11.5 11.5l1.1 1.1M12.6 3.4l-1.1 1.1M4.5 11.5l-1.1 1.1" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" /></svg>` +
    `<svg id="icon-moon"${moonCls} width="15" height="15" viewBox="0 0 16 16" fill="none" aria-hidden="true"><path d="M13.2 9.8A5.5 5.5 0 0 1 6.2 2.8a5.6 5.6 0 1 0 7 7Z" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round" /></svg>` +
    `</button>` +
    `<button type="button" id="locale-toggle-btn" data-testid="locale-toggle" class="jt-btn jt-icon-btn jt-btn-secondary" aria-label="${escapeHtml(t.localeToggle)}" title="${escapeHtml(t.localeToggle)}">` +
    `<svg width="15" height="15" viewBox="0 0 16 16" fill="none" aria-hidden="true"><circle cx="8" cy="8" r="6" stroke="currentColor" stroke-width="1.4" /><ellipse cx="8" cy="8" rx="2.6" ry="6" stroke="currentColor" stroke-width="1.2" /><path d="M2.2 8h11.6M3.2 5h9.6M3.2 11h9.6" stroke="currentColor" stroke-width="1.2" /></svg>` +
    `</button></div></header>`
  );
}

function renderSidebar(t: ConsoleI18nBundle, records: readonly ConsoleActionRecord[], navView: NavViewId): string {
  const navHtml = (Object.entries(t.navItems) as Array<[NavViewId, string]>)
    .map(([key, label]) => {
      const cnt = records.filter((r) => matchesNavView(r, key)).length;
      return `<button type="button" data-nav="${key}" data-active="${String(navView === key)}" class="jt-nav-item"><span>${escapeHtml(label)}</span><span class="jt-nav-count">${cnt}</span></button>`;
    })
    .join('');
  return (
    `<aside class="jt-sidebar" aria-label="${escapeHtml(t.navTitle)}">` +
    `<div class="jt-sidebar-section"><div id="sidebar-label" class="jt-sidebar-label">${escapeHtml(t.navTitle)}</div>` +
    `<nav id="sidebar-nav" class="jt-sidebar-nav">${navHtml}</nav></div>` +
    `<div class="jt-sidebar-footer"><span class="jt-live-dot" aria-hidden="true"></span>` +
    `<bdi dir="ltr" id="sidebar-live-label" class="jt-mono jt-text-2">${escapeHtml(t.footerLive)}</bdi></div></aside>`
  );
}

function formatCompactRowId(id: string): string {
  return id.length > 14 ? `${id.slice(0, 7)}...${id.slice(-4)}` : id;
}

function renderMainTable(
  t: ConsoleI18nBundle,
  locale: UiLocale,
  dir: 'ltr' | 'rtl',
  records: readonly ConsoleActionRecord[],
  rows: readonly ConsoleActionRecord[],
  navView: NavViewId,
  statusFilter: StatusChipFilter,
  policyFilter: 'all' | PolicyGroupId,
  search: string,
  selectedId: string,
): string {
  const scoped = records.filter((r) => matchesNavView(r, navView));
  const counts: Record<StatusChipFilter, number> = { all: scoped.length, pending: 0, blocked: 0, failed_undo: 0 };
  for (const r of scoped) {
    if (r.status === 'pending' || r.status === 'blocked' || r.status === 'failed_undo') counts[r.status] += 1;
  }
  const chipsHtml = (Object.entries(t.chips) as Array<[StatusChipFilter, string]>)
    .map(
      ([k, label]) =>
        `<button type="button" data-status-filter="${k}" data-active="${String(statusFilter === k)}" class="jt-chip"><span>${escapeHtml(label)}</span><span class="jt-tabular">${counts[k]}</span></button>`,
    )
    .join('');
  const policyOptions = Object.entries(t.policies)
    .map(([v, l]) => `<option value="${escapeHtml(v)}"${policyFilter === v ? ' selected' : ''}>${escapeHtml(l)}</option>`)
    .join('');
  const tbodyHtml =
    rows.length === 0
      ? `<tr><td colspan="5" class="jt-text-2">${escapeHtml(records.length === 0 ? t.emptyInspectorNote : t.emptyState)}</td></tr>`
      : rows
          .map(
            (r) =>
              `<tr data-row-id="${escapeHtml(r.id)}" data-selected="${String(r.id === selectedId)}">` +
              `<td title="${escapeHtml(r.id)}"><bdi dir="ltr"><code>${escapeHtml(formatCompactRowId(r.id))}</code></bdi></td>` +
              `<td>${escapeHtml(r.title[locale])}</td>` +
              `<td><bdi dir="ltr" class="jt-mono jt-tabular">${escapeHtml(r.amountDisplay)}</bdi></td>` +
              `<td><span class="jt-status-cell"><span class="jt-dot ${dotClassForStatus(r.status)}" aria-hidden="true"></span><span>${escapeHtml(t.statusLabels[r.status])}</span></span></td>` +
              `<td><bdi dir="ltr" class="jt-mono jt-tabular jt-text-2">${escapeHtml(r.timeUtc)}</bdi></td></tr>`,
          )
          .join('');

  return (
    `<main class="jt-main">` +
    `<section class="jt-filter-bar" aria-label="Filters">` +
    `<div id="status-chips" class="jt-filter-group">${chipsHtml}</div>` +
    `<div class="jt-search-wrap"><label for="console-search" id="console-search-label" class="jt-sr-only">${escapeHtml(t.searchLabel)}</label>` +
    `<input id="console-search" data-testid="console-search" type="search" dir="auto" class="jt-input" value="${escapeHtml(search)}" placeholder="${escapeHtml(t.searchPlaceholder)}" /></div>` +
    `<div class="jt-select-wrap"><label for="policy-filter" id="policy-filter-label" class="jt-sr-only">${escapeHtml(t.policyFilterLabel)}</label>` +
    `<select id="policy-filter" data-testid="policy-filter" class="jt-select" dir="${dir}">${policyOptions}</select>` +
    `<svg class="jt-select-caret" width="14" height="14" viewBox="0 0 16 16" fill="none" aria-hidden="true"><path d="M4 6l4 4 4-4" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" /></svg></div>` +
    `</section>` +
    `<div class="jt-table-scroll"><div class="jt-table-wrap"><table class="jt-table" aria-label="Airlock Operations">` +
    `<thead><tr><th id="th-id">${escapeHtml(t.colId)}</th><th id="th-action">${escapeHtml(t.colAction)}</th><th id="th-amount">${escapeHtml(t.colAmount)}</th><th id="th-status">${escapeHtml(t.colStatus)}</th><th id="th-time">${escapeHtml(t.colTime)}</th></tr></thead>` +
    `<tbody id="console-table-body">${tbodyHtml}</tbody></table></div></div></main>`
  );
}

function renderInspectorBody(
  t: ConsoleI18nBundle,
  locale: UiLocale,
  role: AirlockRole,
  tab: InspectorTab,
  rec: ConsoleActionRecord | undefined,
  fieldChangesByAction: Readonly<Record<string, readonly DryRunFieldChange[]>> | undefined,
): string {
  const banner = role === 'auditor' ? `<div class="jt-notice-banner" data-testid="auditor-ro-banner">${escapeHtml(t.auditorBanner)}</div>` : '';
  if (!rec) {
    return (
      `${banner}<div class="jt-stack-sm" data-testid="empty-inspector">` +
      `<div class="jt-heading">${escapeHtml(t.emptyInspectorTitle)}</div>` +
      `<p class="jt-subtext">${escapeHtml(t.emptyInspectorNote)}</p></div>`
    );
  }
  if (tab === 'review') {
    const card = rec.receipt
      ? renderReceiptBarHtml({ t, locale, role, rec })
      : rec.reviewKind === 'partial_rewind'
        ? renderRecoveryCardHtml({ t, locale, role, rec })
        : renderDryRunCardHtml({ t, locale, role, rec, fieldChanges: fieldChangesByAction?.[rec.id] });
    return (
      `${banner}${card}` +
      `<details class="jt-details"><summary><span>${escapeHtml(t.foldPayloadSummary)}</span><span class="jt-mono jt-text-2">ocsf-agent-v1</span></summary>` +
      `<div class="jt-details-body"><pre class="jt-code-block jt-mono"><bdi dir="ltr"><code>${escapeHtml(rec.custody.rawPayload)}</code></bdi></pre></div></details>`
    );
  }
  const masked = rec.custody.maskedIds.map((m) => `<bdi dir="ltr"><code>${escapeHtml(m)}</code></bdi>`).join(' · ');
  const sigCheck = typeof rec.custody.signatureCheck === 'string' ? rec.custody.signatureCheck : rec.custody.signatureCheck[locale];
  return (
    `${banner}<div class="jt-kv-list">` +
    `<div class="jt-kv-row"><span class="jt-kv-key">${escapeHtml(t.colId)}</span><span class="jt-kv-val jt-mono"><bdi dir="ltr"><code>${escapeHtml(rec.id)}</code></bdi></span></div>` +
    `<div class="jt-kv-row"><span class="jt-kv-key">${escapeHtml(t.colPolicy)}</span><span class="jt-kv-val">${renderBidiText(rec.policyLabel[locale])}</span></div>` +
    `<div class="jt-kv-row"><span class="jt-kv-key">${escapeHtml(t.colStatus)}</span><span class="jt-kv-val">${escapeHtml(t.statusLabels[rec.status])}</span></div></div>` +
    `<details class="jt-details"><summary><span>${escapeHtml(t.foldCustodySummary)}</span><span class="jt-mono jt-text-2">ML-DSA-65</span></summary>` +
    `<div class="jt-details-body"><div class="jt-kv-list">` +
    `<div class="jt-kv-row"><span class="jt-kv-key">${escapeHtml(t.custodyDigest)}</span><span class="jt-kv-val jt-mono"><bdi dir="ltr"><code>${escapeHtml(rec.custody.preconditionSha256)}</code></bdi></span></div>` +
    `<div class="jt-kv-row"><span class="jt-kv-key">${escapeHtml(t.custodyAction)}</span><span class="jt-kv-val jt-mono"><bdi dir="ltr"><code>${escapeHtml(rec.custody.ocsfAction)}</code></bdi></span></div>` +
    `<div class="jt-kv-row"><span class="jt-kv-key">${escapeHtml(t.custodySig)}</span><span class="jt-kv-val"><bdi dir="ltr" class="jt-mono"><code>${escapeHtml(rec.custody.signatureAlgo)}</code></bdi> · ${renderBidiText(sigCheck)}</span></div>` +
    `<div class="jt-kv-row"><span class="jt-kv-key">${escapeHtml(t.custodyMasked)}</span><span class="jt-kv-val jt-mono">${masked}</span></div>` +
    `</div></div></details>`
  );
}

export function renderDrawerHtml(options: DrawerRenderOptions): string {
  const profileId: AirlockProfileId = options.profileId ?? 'saudi-sme';
  const locale: UiLocale = options.locale ?? 'en';
  const theme: UiTheme = options.theme ?? 'dark';
  const role: AirlockRole = options.role ?? 'team';
  const navView: NavViewId = options.navView ?? 'queue';
  const statusFilter: StatusChipFilter = options.statusFilter ?? 'all';
  const policyFilter = options.policyFilter ?? 'all';
  const search = options.search ?? '';
  const inspectorSize: InspectorSize = options.inspectorSize ?? 'default';
  const inspectorTab: InspectorTab = options.inspectorTab ?? 'review';
  const dir: 'ltr' | 'rtl' = locale === 'ar' ? 'rtl' : 'ltr';
  const t = CONSOLE_I18N[locale];
  const rows = filterRecords(options.records, navView, statusFilter, policyFilter, search);
  const selectedId = options.selectedId ?? rows[0]?.id ?? options.records[0]?.id ?? '';
  const selectedRec = rows.find((r) => r.id === selectedId) ?? options.records.find((r) => r.id === selectedId) ?? options.records[0];

  const szBtns = (
    [
      ['compact', t.sizeCompact],
      ['default', t.sizeDefault],
      ['wide', t.sizeWide],
    ] as const
  )
    .map(
      ([sz, label]) =>
        `<button type="button" data-inspector-size="${sz}" data-testid="inspector-size-${sz}" class="jt-btn jt-btn-sm ${inspectorSize === sz ? 'jt-btn-active' : 'jt-btn-ghost'}">${escapeHtml(label)}</button>`,
    )
    .join('');

  return (
    `<!doctype html><html lang="${locale}" dir="${dir}" data-theme="${theme}"><head>` +
    `<meta charset="utf-8" /><meta name="viewport" content="width=device-width, initial-scale=1.0" />` +
    `<meta http-equiv="Content-Security-Policy" content="${STRICT_CONSOLE_CSP}" />` +
    `<title>${escapeHtml(t.docTitle)}</title>` +
    `<link rel="stylesheet" href="/styles/jt-tokens.css" />` +
    `<link rel="stylesheet" href="/styles/jt-base.css" />` +
    `<link rel="stylesheet" href="/styles/jt-chrome.css" />` +
    `<link rel="stylesheet" href="/styles/jt-components.css" />` +
    `<link rel="stylesheet" href="/styles/taac-ui.css" />` +
    `<link rel="stylesheet" href="/styles/jt-taac-bridge.css" />` +
    `</head><body class="jt-root jt-shell jt-shell--console">` +
    `${renderTopbar(t, profileId, dir, theme, role, inspectorSize)}` +
    `<div class="jt-shell-body">${renderSidebar(t, options.records, navView)}` +
    `${renderMainTable(t, locale, dir, options.records, rows, navView, statusFilter, policyFilter, search, selectedId)}` +
    `<aside id="console-inspector" data-testid="console-inspector" class="jt-inspector" data-size="${inspectorSize}">` +
    `<div class="jt-inspector-bar"><div class="jt-inspector-sizes">${szBtns}</div>` +
    `<button type="button" id="hide-inspector-btn" data-inspector-size="hidden" data-testid="hide-inspector-btn" class="jt-btn jt-btn-sm jt-btn-ghost" aria-label="${escapeHtml(t.hideInspector)}">${escapeHtml(t.hideInspector)}</button></div>` +
    `<div class="jt-inspector-tabs" role="tablist">` +
    `<button type="button" role="tab" id="tab-review-btn" data-tab="review" data-testid="inspector-tab-review" data-active="${String(inspectorTab === 'review')}" class="jt-tab-btn">${escapeHtml(t.tabReview)}</button>` +
    `<button type="button" role="tab" id="tab-custody-btn" data-tab="custody" data-testid="inspector-tab-custody" data-active="${String(inspectorTab === 'custody')}" class="jt-tab-btn">${escapeHtml(t.tabCustody)}</button></div>` +
    `<div id="inspector-body" class="jt-inspector-body">${renderInspectorBody(t, locale, role, inspectorTab, selectedRec, options.fieldChangesByAction)}</div></aside></div>` +
    `<footer class="jt-statusbar" role="contentinfo"><span class="jt-brand-logo jt-brand-logo--statusbar">` +
    `<img src="/assets/brand/logo-cyan-rev.png" alt="J-Tech" class="jt-brand-logo__img jt-brand-logo__img--dark" />` +
    `<img src="/assets/brand/logo-cyan.png" alt="J-Tech" class="jt-brand-logo__img jt-brand-logo__img--light" /></span>` +
    `<bdi dir="ltr" class="jt-statusbar-meta jt-mono jt-text-2">0.0 B WAN · PDPL Art. 29 · 0.0 MiB VRAM · $0.00</bdi></footer>` +
    `<div id="toast-mount" aria-live="polite"></div>` +
    `<script type="module" src="/client/console-client.js"></script></body></html>`
  );
}
