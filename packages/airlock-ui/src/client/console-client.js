// SPDX-License-Identifier: Apache-2.0
const state = {
  theme: 'dark', lang: 'en', role: 'team', navView: 'queue', statusFilter: 'all', policyFilter: 'all',
  search: '', inspectorSize: 'default', inspectorTab: 'review', selectedId: null,
  confirmChecked: false, confirmWarning: false, toast: null, records: [], fieldChangesByAction: {}, i18n: null,
};

const $ = (id) => document.getElementById(id);
const esc = (v) => String(v).replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;').replaceAll('"', '&quot;').replaceAll("'", '&#39;');
const compactId = (id) => (id.length > 14 ? `${id.slice(0, 7)}...${id.slice(-4)}` : id);
const fmt = (tpl, vars) => String(tpl).replace(/\{([a-zA-Z0-9_]+)\}/g, (m, k) => (vars && Object.prototype.hasOwnProperty.call(vars, k) ? String(vars[k]) : m));
const renderBidi = (t) => esc(t).replace(/\{\{([^}]+)\}\}/g, '<bdi dir="ltr">$1</bdi>');
const pickBi = (v) => (typeof v === 'string' ? v : v[state.lang]);
const getOps = (rec) => (Array.isArray(rec?.allowedOps) ? rec.allowedOps : []);
const dotClassForStatus = (s) => (s === 'applied' || s === 'rewound' ? 'jt-dot-ok' : s === 'pending' ? 'jt-dot-warn' : s === 'blocked' || s === 'failed_undo' ? 'jt-dot-crit' : 'jt-dot-muted');

function matchesNavView(rec, navView) {
  if (navView === 'queue') return true;
  if (navView === 'policy') return rec.navViews.includes('policy');
  return rec.navViews.includes(navView) || rec.status === 'applied' || rec.status === 'reverted' || rec.status === 'rewound';
}

function getFilteredRecords() {
  const q = state.search.trim().toLowerCase();
  return state.records.filter((r) => {
    if (!matchesNavView(r, state.navView)) return false;
    if (state.statusFilter !== 'all' && r.status !== state.statusFilter) return false;
    if (state.policyFilter !== 'all' && r.policyGroup !== state.policyFilter) return false;
    if (!q) return true;
    return [r.id, r.title.en, r.title.ar, r.policyLabel.en, r.policyLabel.ar, r.custody.rawPayload, ...r.custody.maskedIds].join(' ').toLowerCase().includes(q);
  });
}

function renderChrome(t) {
  const html = document.documentElement;
  const dir = state.lang === 'ar' ? 'rtl' : 'ltr';
  html.lang = state.lang; html.dir = dir; html.setAttribute('data-theme', state.theme);
  document.title = t.docTitle; $('topbar-screen-title').textContent = t.screenTitle;
  $('role-select-label').textContent = t.roleLabel;
  const roleSel = $('role-select'); roleSel.dir = dir;
  for (const opt of roleSel.options) opt.textContent = t.roles[opt.value] || opt.value;
  roleSel.value = state.role;
  const showBtn = $('show-inspector-btn');
  showBtn.textContent = t.showInspector; showBtn.classList.toggle('jt-hidden', state.inspectorSize !== 'hidden');
  const themeLabel = state.theme === 'dark' ? t.themeToLight : t.themeToDark;
  $('theme-toggle-btn').setAttribute('aria-label', themeLabel); $('theme-toggle-btn').title = themeLabel;
  $('icon-sun').classList.toggle('jt-hidden', state.theme !== 'dark'); $('icon-moon').classList.toggle('jt-hidden', state.theme !== 'light');
  $('locale-toggle-btn').setAttribute('aria-label', t.localeToggle); $('locale-toggle-btn').title = t.localeToggle;
  $('sidebar-label').textContent = t.navTitle; $('sidebar-live-label').textContent = t.footerLive;
  $('console-search-label').textContent = t.searchLabel; $('console-search').placeholder = t.searchPlaceholder;
  $('policy-filter-label').textContent = t.policyFilterLabel;
  const polSel = $('policy-filter'); polSel.dir = dir;
  polSel.innerHTML = Object.entries(t.policies).map(([v, l]) => `<option value="${esc(v)}">${esc(l)}</option>`).join('');
  polSel.value = state.policyFilter;
  $('th-id').textContent = t.colId; $('th-action').textContent = t.colAction; $('th-amount').textContent = t.colAmount;
  $('th-status').textContent = t.colStatus; $('th-time').textContent = t.colTime;
  const insp = $('console-inspector'); insp.setAttribute('data-size', state.inspectorSize);
  const szMap = { compact: t.sizeCompact, default: t.sizeDefault, wide: t.sizeWide };
  for (const btn of insp.querySelectorAll('[data-inspector-size]')) {
    const sz = btn.getAttribute('data-inspector-size');
    if (sz === 'hidden') { btn.textContent = t.hideInspector; btn.setAttribute('aria-label', t.hideInspector); }
    else { btn.textContent = szMap[sz] || sz; btn.className = `jt-btn jt-btn-sm ${state.inspectorSize === sz ? 'jt-btn-active' : 'jt-btn-ghost'}`; }
  }
  $('tab-review-btn').textContent = t.tabReview; $('tab-custody-btn').textContent = t.tabCustody;
  $('tab-review-btn').setAttribute('data-active', String(state.inspectorTab === 'review'));
  $('tab-custody-btn').setAttribute('data-active', String(state.inspectorTab === 'custody'));
}

function renderSidebarAndFilters(t, rows) {
  $('sidebar-nav').innerHTML = Object.entries(t.navItems).map(([k, label]) => {
    const cnt = state.records.filter((r) => matchesNavView(r, k)).length;
    return `<button type="button" data-nav="${esc(k)}" data-active="${state.navView === k}" class="jt-nav-item"><span>${esc(label)}</span><span class="jt-nav-count">${cnt}</span></button>`;
  }).join('');
  const scoped = state.records.filter((r) => matchesNavView(r, state.navView));
  const counts = { all: scoped.length, pending: 0, blocked: 0, failed_undo: 0 };
  for (const r of scoped) if (counts[r.status] !== undefined) counts[r.status] += 1;
  $('status-chips').innerHTML = Object.entries(t.chips)
    .map(([k, label]) => `<button type="button" data-status-filter="${esc(k)}" data-active="${state.statusFilter === k}" class="jt-chip"><span>${esc(label)}</span><span class="jt-tabular">${counts[k]}</span></button>`)
    .join('');
  const tbody = $('console-table-body');
  if (rows.length === 0) {
    const msg = state.records.length === 0 ? t.emptyInspectorNote : t.emptyState;
    tbody.innerHTML = `<tr><td colspan="5" class="jt-text-2">${esc(msg)}</td></tr>`;
    return;
  }
  tbody.innerHTML = rows.map((r) => `<tr data-row-id="${esc(r.id)}" data-selected="${r.id === state.selectedId}">
    <td title="${esc(r.id)}"><bdi dir="ltr"><code>${esc(compactId(r.id))}</code></bdi></td><td>${esc(r.title[state.lang])}</td>
    <td><bdi dir="ltr" class="jt-mono jt-tabular">${esc(r.amountDisplay)}</bdi></td>
    <td><span class="jt-status-cell"><span class="jt-dot ${dotClassForStatus(r.status)}" aria-hidden="true"></span><span>${esc(t.statusLabels[r.status])}</span></span></td>
    <td><bdi dir="ltr" class="jt-mono jt-tabular jt-text-2">${esc(r.timeUtc)}</bdi></td></tr>`).join('');
}

function renderReceiptBlock(t, rec, isAuditor) {
  const rcpt = rec.receipt;
  const ops = getOps(rec);
  const undoBtn = !rcpt.undone && ops.includes('revert') && !isAuditor ? `<button type="button" data-action="revert-receipt" data-testid="receipt-undo-btn" class="jt-btn jt-btn-secondary taac-undo-btn">${esc(t.revertChanges)}</button>` : '';
  return `<div class="taac-receipt-bar" data-testid="execution-receipt-bar" data-taac-undone="${rcpt.undone ? 'true' : 'false'}">
    <div class="taac-receipt-header"><span class="jt-heading">${esc(rcpt.undone ? t.receiptUndoneTitle : t.receiptTitle)}</span><span class="taac-badge">${esc(rcpt.undone ? t.receiptUndoneBadge : t.receiptActiveBadge)}</span></div>
    <div class="jt-row-sub"><bdi dir="ltr"><code>${esc(rec.id)}</code></bdi> · ${esc(rec.title[state.lang])} · <bdi dir="ltr">${esc(rec.amountDisplay)}</bdi></div>
    <div class="taac-receipt-meta">
      <div><div class="taac-receipt-meta-label">${esc(t.receiptInputLabel)}</div><div class="taac-receipt-meta-value"><bdi dir="ltr"><code>${esc(rcpt.inputHash)}</code></bdi></div></div>
      <div><div class="taac-receipt-meta-label">${esc(t.receiptOutputLabel)}</div><div class="taac-receipt-meta-value"><bdi dir="ltr"><code>${esc(rcpt.outputHash)}</code></bdi></div></div>
      <div><div class="taac-receipt-meta-label">${esc(t.receiptSigLabel)}</div><div class="taac-receipt-meta-value">${renderBidi(pickBi(rcpt.sigCheck))}</div></div>
      <div><div class="taac-receipt-meta-label">${esc(t.receiptTimeLabel)}</div><div class="taac-receipt-meta-value"><bdi dir="ltr"><code>${esc(rcpt.executedAt)}</code></bdi></div></div>
    </div>${undoBtn}</div>`;
}

function renderRecoveryBlock(t, rec, isAuditor) {
  const ops = getOps(rec);
  const errHtml = rec.status === 'failed_undo' && rec.errorBanner ? `<div class="taac-error-banner">${renderBidi(rec.errorBanner[state.lang])}</div>` : '';
  const stepsHtml = (rec.lifoSteps || []).map((s) => {
    const tone = s.state === 'undone' ? 'jt-dot-ok' : s.state === 'failed' ? 'jt-dot-crit' : 'jt-dot-warn';
    return `<div class="taac-diff-change-row"><span class="jt-status-cell"><span class="jt-dot ${tone}" aria-hidden="true"></span><span><bdi dir="ltr"><code>${esc(s.id)}</code></bdi> · ${esc(s.title[state.lang])}</span></span><span class="jt-text-2">${renderBidi(s.detail[state.lang])}</span></div>`;
  }).join('');
  const cliHtml = rec.cliHint ? `<div class="jt-stack-sm"><div class="jt-row-sub">${esc(t.recoveryCliLabel)}</div><div class="jt-code-block"><bdi dir="ltr"><code>${esc(rec.cliHint)}</code></bdi></div></div>` : '';
  const resumeBtn = ops.includes('resume') && !isAuditor ? `<button type="button" data-action="resume-rewind" data-testid="resume-rewind-btn" class="jt-btn jt-btn-primary taac-primary-confirm">${esc(t.resumeRewind)}</button>` : '';
  return `<div class="taac-diff-card" data-testid="recovery-diff-card">
    <div class="taac-diff-header"><div><div class="jt-heading">${esc(t.recoveryTitle)}</div><div class="jt-row-sub">${esc(rec.title[state.lang])}</div></div>
      <div class="jt-row-inline"><span class="taac-pdpl-badge">${renderBidi(rec.pdplTag[state.lang])}</span><span class="taac-risk-badge" data-taac-risk="${rec.status === 'rewound' ? 'low' : 'high'}">${esc(t.statusLabels[rec.status])}</span></div>
    </div>${errHtml}<div class="taac-diff-changes-list">${stepsHtml}</div>${cliHtml}${resumeBtn}</div>`;
}

function renderDiffBlock(t, rec, isAuditor) {
  const ops = getOps(rec);
  const errHtml = rec.errorBanner ? `<div class="taac-error-banner">${renderBidi(rec.errorBanner[state.lang])}</div>` : '';
  const fc = state.fieldChangesByAction[rec.id] || [];
  const rowsHtml = (rec.changes || []).map((c, idx) => {
    const val = pickBi(c.value);
    const changeType = (fc[idx] && fc[idx].changeType) || c.changeType || 'modified';
    const valHtml = c.mono ? `<span class="jt-mono"><bdi dir="ltr">${esc(val)}</bdi></span>` : `<span>${renderBidi(val)}</span>`;
    return `<div class="taac-diff-change-row"><span class="taac-diff-change-meta"><span class="taac-diff-change-dot" data-taac-change="${esc(changeType)}" aria-hidden="true"></span><span class="taac-diff-change-field">${esc(c.field[state.lang])}</span></span>${valHtml}</div>`;
  }).join('');
  const badge = rec.reversible
    ? `<span class="taac-risk-badge" data-taac-risk="${esc(rec.risk)}">${esc(t.statusLabels[rec.status])}</span>`
    : `<span class="taac-reversible-badge" data-taac-reversible="false">${esc(t.nonReversibleBadge)}</span>`;
  let controls = '';
  if (!isAuditor && ops.includes('approve')) {
    const needsStepUp = Boolean(rec.requiresStepUp || rec.amountSar > 2500);
    const labelText = rec.stepUpLabel ? rec.stepUpLabel[state.lang] : fmt(t.confirmCheckLabel, { label: `{{${rec.amountDisplay}}}` });
    const warnText = fmt(t.confirmCheckRequired, { id: `{{${rec.id}}}` });
    const checkbox = needsStepUp
      ? `<label class="jt-checkbox-label"><input type="checkbox" id="confirm-review-chk" data-testid="confirm-review-chk" class="jt-checkbox" ${state.confirmChecked ? 'checked' : ''} /><span>${renderBidi(labelText)}</span></label>${state.confirmWarning ? `<div class="jt-notice-banner" data-tone="warn">${renderBidi(warnText)}</div>` : ''}`
      : '';
    const rejectBtn = ops.includes('reject') ? `<button type="button" data-action="reject-item" data-testid="diff-reject-btn" class="jt-btn jt-btn-secondary">${esc(t.rejectBtn)}</button>` : '';
    controls = `${checkbox}<div class="jt-row-inline"><button type="button" data-action="confirm-apply" data-testid="diff-confirm-btn" class="jt-btn jt-btn-primary taac-primary-confirm">${esc(t.confirmApply)}</button>${rejectBtn}</div>`;
  } else if (!isAuditor && ops.includes('rerun')) {
    controls = `<button type="button" data-action="rerun-preview" data-testid="rerun-preview-btn" class="jt-btn jt-btn-secondary">${esc(t.rerunPreview)}</button>`;
  } else if (rec.reviewKind === 'readonly') {
    controls = `<div class="jt-notice-banner">${esc(t.nonReversibleNote)}</div>`;
  }
  return `<div class="taac-diff-card" data-testid="dry-run-diff-card">
    <div class="taac-diff-header"><div><div class="jt-heading">${esc(t.diffTitle)}</div><div class="jt-row-sub"><bdi dir="ltr"><code>${esc(rec.id)}</code></bdi> · ${esc(rec.title[state.lang])}</div></div>
      <div class="jt-row-inline"><span class="taac-pdpl-badge">${renderBidi(rec.pdplTag[state.lang])}</span>${badge}</div></div>${errHtml}
    <div class="taac-diff-changes-list">${rowsHtml}</div>${controls}</div>`;
}

function renderInspector(t, rec) {
  const body = $('inspector-body');
  const isAuditor = state.role === 'auditor';
  const banner = isAuditor ? `<div class="jt-notice-banner" data-testid="auditor-ro-banner">${esc(t.auditorBanner)}</div>` : '';
  if (!rec) {
    body.innerHTML = `${banner}<div class="jt-stack-sm" data-testid="empty-inspector"><div class="jt-heading">${esc(t.emptyInspectorTitle)}</div><p class="jt-subtext">${esc(t.emptyInspectorNote)}</p></div>`;
    return;
  }
  if (state.inspectorTab === 'review') {
    const card = rec.receipt ? renderReceiptBlock(t, rec, isAuditor) : rec.reviewKind === 'partial_rewind' ? renderRecoveryBlock(t, rec, isAuditor) : renderDiffBlock(t, rec, isAuditor);
    body.innerHTML = `${banner}${card}<details class="jt-details"><summary><span>${esc(t.foldPayloadSummary)}</span><span class="jt-mono jt-text-2">ocsf-agent-v1</span></summary><div class="jt-details-body"><pre class="jt-code-block jt-mono"><bdi dir="ltr"><code>${esc(rec.custody.rawPayload)}</code></bdi></pre></div></details>`;
    return;
  }
  const masked = rec.custody.maskedIds.map((m) => `<bdi dir="ltr"><code>${esc(m)}</code></bdi>`).join(' · ');
  body.innerHTML = `${banner}<div class="jt-kv-list">
    <div class="jt-kv-row"><span class="jt-kv-key">${esc(t.colId)}</span><span class="jt-kv-val jt-mono"><bdi dir="ltr"><code>${esc(rec.id)}</code></bdi></span></div>
    <div class="jt-kv-row"><span class="jt-kv-key">${esc(t.colPolicy)}</span><span class="jt-kv-val">${renderBidi(rec.policyLabel[state.lang])}</span></div>
    <div class="jt-kv-row"><span class="jt-kv-key">${esc(t.colStatus)}</span><span class="jt-kv-val">${esc(t.statusLabels[rec.status])}</span></div></div>
    <details class="jt-details"><summary><span>${esc(t.foldCustodySummary)}</span><span class="jt-mono jt-text-2">ML-DSA-65</span></summary>
    <div class="jt-details-body"><div class="jt-kv-list">
      <div class="jt-kv-row"><span class="jt-kv-key">${esc(t.custodyDigest)}</span><span class="jt-kv-val jt-mono"><bdi dir="ltr"><code>${esc(rec.custody.preconditionSha256)}</code></bdi></span></div>
      <div class="jt-kv-row"><span class="jt-kv-key">${esc(t.custodyAction)}</span><span class="jt-kv-val jt-mono"><bdi dir="ltr"><code>${esc(rec.custody.ocsfAction)}</code></bdi></span></div>
      <div class="jt-kv-row"><span class="jt-kv-key">${esc(t.custodySig)}</span><span class="jt-kv-val"><bdi dir="ltr" class="jt-mono"><code>${esc(rec.custody.signatureAlgo)}</code></bdi> · ${renderBidi(pickBi(rec.custody.signatureCheck))}</span></div>
      <div class="jt-kv-row"><span class="jt-kv-key">${esc(t.custodyMasked)}</span><span class="jt-kv-val jt-mono">${masked}</span></div>
    </div></div></details>`;
}

function renderToast(t) {
  const mount = $('toast-mount');
  if (!state.toast) { mount.innerHTML = ''; return; }
  const rawDetail = state.toast.detailKey ? fmt(t[state.toast.detailKey], state.toast.vars || {}) : (state.toast.detailText || '');
  mount.innerHTML = `<div class="jt-toast" role="status" data-tone="${esc(state.toast.tone)}" data-testid="console-toast">
    <div class="jt-toast-head"><span class="jt-row-inline"><span class="jt-dot jt-dot-brand" aria-hidden="true"></span><span>${esc(state.toast.titleKey ? t[state.toast.titleKey] : state.toast.titleText)}</span></span>
    <button type="button" data-action="dismiss-toast" data-testid="toast-dismiss-btn" class="jt-btn jt-btn-sm jt-btn-secondary">${esc(t.dismissToast)}</button></div>
    <div class="jt-text-2"><bdi dir="ltr" class="jt-mono">${esc(state.toast.id)}</bdi> · ${renderBidi(rawDetail)}</div></div>`;
}

function render() {
  if (!state.i18n) return;
  const t = state.i18n[state.lang];
  const rows = getFilteredRecords();
  if (rows.length > 0 && !rows.some((r) => r.id === state.selectedId)) state.selectedId = rows[0].id;
  if (rows.length === 0) state.selectedId = null;
  const selected = state.selectedId ? (rows.find((r) => r.id === state.selectedId) || state.records.find((r) => r.id === state.selectedId) || null) : null;
  renderChrome(t); renderSidebarAndFilters(t, rows); renderInspector(t, selected); renderToast(t);
}

async function callServerAction(rec, op, body) {
  const res = await fetch(`/api/actions/${encodeURIComponent(rec.id)}/${op}`, {
    method: 'POST', headers: { 'Content-Type': 'application/json', 'x-caller-role': state.role },
    body: JSON.stringify({ role: state.role, locale: state.lang, ...body }),
  });
  const json = await res.json();
  if (!res.ok) {
    const code = json?.error?.code;
    state.toast = {
      tone: 'crit', id: rec.id, titleText: String(res.status),
      detailKey: res.status === 503 ? 'serverWeightsUnavailable503' : (res.status === 403 && code === 'ERR_STEPUP_REQUIRED' ? 'serverStepUpRequired' : 'serverForbidden403'),
    };
    render(); return;
  }
  state.records = json.state.records;
  state.fieldChangesByAction = json.state.fieldChangesByAction || {};
  state.toast = json.toast;
  if (op === 'approve' || op === 'reject' || op === 'revert') { state.confirmChecked = false; state.confirmWarning = false; }
  render();
}

async function handleInspectorAction(action) {
  const rec = state.records.find((r) => r.id === state.selectedId);
  if (!rec || state.role === 'auditor') return;
  const ops = getOps(rec);
  if (action === 'confirm-apply' && ops.includes('approve')) {
    const needsStepUp = Boolean(rec.requiresStepUp || rec.amountSar > 2500);
    if (needsStepUp && !state.confirmChecked) { state.confirmWarning = true; render(); return; }
    state.confirmWarning = false; await callServerAction(rec, 'approve', { confirmed: Boolean(state.confirmChecked) });
  } else if (action === 'revert-receipt' && ops.includes('revert') && rec.receipt) {
    await callServerAction(rec, 'revert', {});
  } else if (action === 'reject-item' && ops.includes('reject')) {
    await callServerAction(rec, 'reject', {});
  } else if (action === 'resume-rewind' && ops.includes('resume')) {
    await callServerAction(rec, 'resume', {});
  } else if (action === 'rerun-preview' && ops.includes('rerun')) {
    await callServerAction(rec, 'rerun', {});
  }
}

function wireEvents() {
  $('theme-toggle-btn').addEventListener('click', () => { state.theme = state.theme === 'dark' ? 'light' : 'dark'; render(); });
  $('locale-toggle-btn').addEventListener('click', () => { state.lang = state.lang === 'en' ? 'ar' : 'en'; render(); });
  $('role-select').addEventListener('change', (e) => { state.role = e.target.value; state.confirmWarning = false; render(); });
  $('policy-filter').addEventListener('change', (e) => { state.policyFilter = e.target.value; render(); });
  $('console-search').addEventListener('input', (e) => { state.search = e.target.value; render(); });
  $('sidebar-nav').addEventListener('click', (e) => { const b = e.target.closest('[data-nav]'); if (b) { state.navView = b.getAttribute('data-nav'); state.toast = null; render(); } });
  $('status-chips').addEventListener('click', (e) => { const c = e.target.closest('[data-status-filter]'); if (c) { state.statusFilter = c.getAttribute('data-status-filter'); render(); } });
  $('console-table-body').addEventListener('click', (e) => { const r = e.target.closest('tr[data-row-id]'); if (r) { state.selectedId = r.getAttribute('data-row-id'); state.confirmChecked = false; state.confirmWarning = false; render(); } });
  document.querySelector('.jt-inspector-bar').addEventListener('click', (e) => { const b = e.target.closest('[data-inspector-size]'); if (b) { state.inspectorSize = b.getAttribute('data-inspector-size'); render(); } });
  $('show-inspector-btn').addEventListener('click', () => { state.inspectorSize = 'default'; render(); });
  document.querySelector('.jt-inspector-tabs').addEventListener('click', (e) => { const t = e.target.closest('[data-tab]'); if (t) { state.inspectorTab = t.getAttribute('data-tab'); render(); } });
  $('inspector-body').addEventListener('change', (e) => { if (e.target.id === 'confirm-review-chk') { state.confirmChecked = e.target.checked; state.confirmWarning = false; render(); } });
  $('inspector-body').addEventListener('click', (e) => { const b = e.target.closest('[data-action]'); if (b) void handleInspectorAction(b.getAttribute('data-action')); });
  $('toast-mount').addEventListener('click', (e) => { if (e.target.closest('[data-action="dismiss-toast"]')) { state.toast = null; render(); } });
}

async function boot() {
  const data = await (await fetch('/api/state')).json();
  state.records = data.records || [];
  state.fieldChangesByAction = data.fieldChangesByAction || {};
  state.i18n = data.i18n;
  wireEvents();
  render();
}

void boot();
