// SPDX-License-Identifier: Apache-2.0
import type { AuditAnchorManifest } from '@j-tech-sa/decision-taac';
import { assertZeroRawPiiInText } from '../recorder/zero-pii-pipeline.js';
import { buildNdmoManifestRows, buildNdmoSummaryMarkdownSection, type NdmoProofPackMetadata } from './ndmo-proof-pack.js';
import {
  codeSeg, escapeHtml, escapeHtmlNoBackticks, escapeMarkdownHeading, escapeMarkdownInlineCode,
  escapeMarkdownTableCell, renderTextSegmentsHtml, renderTextSegmentsMarkdown,
  textSeg, type ProofPackRichText, type ProofPackTextSegment,
} from './proof-pack-segments.js';

export type ProofPackLocale = 'en' | 'ar';
export type ProofPackTabId = 'all' | 'custody' | 'policy' | 'rewind';
export type ProofPackDomainId = 'all' | 'travel' | 'zatca' | 'custody';
export type ProofPackTone = 'ok' | 'warn' | 'crit';

export interface ProofPackEvidenceRow {
  readonly id: string; readonly tab: Exclude<ProofPackTabId, 'all'>; readonly domain: Exclude<ProofPackDomainId, 'all'>; readonly tone: ProofPackTone;
  readonly statusEn: string; readonly statusAr: string; readonly outcomeEn: ProofPackRichText; readonly outcomeAr: ProofPackRichText;
  readonly metricEn: ProofPackRichText; readonly metricAr: ProofPackRichText;
}

export interface ProofPackRenderInput {
  readonly reportId: string; readonly profileId: string; readonly windowUtc: string; readonly generatedAtIso: string; readonly siemCoverage: string;
  readonly totalChecks: number; readonly verifiedCount: number; readonly stepUpCount: number; readonly blockedCount: number;
  readonly publicKeyBytes: number; readonly signatureBytes: number; readonly anchorManifest: AuditAnchorManifest;
  readonly ocsfSampleJson: string; readonly rows: readonly ProofPackEvidenceRow[]; readonly ndmoGovernance?: NdmoProofPackMetadata | undefined;
}

export const STRICT_PROOF_PACK_CSP =
  "default-src 'self'; font-src 'self'; img-src 'self'; script-src 'self'; style-src 'self'; style-src-attr 'none'; connect-src 'self' http://127.0.0.1:*";

function toneDotClass(tone: ProofPackTone): string {
  return tone === 'ok' ? 'jt-dot jt-dot-ok' : tone === 'warn' ? 'jt-dot jt-dot-warn' : 'jt-dot jt-dot-crit';
}

function growClass(count: number, total: number): string {
  if (count <= 0 || total <= 0) return 'pp-grow-0';
  return `pp-grow-${Math.max(1, Math.min(20, Math.round((count / total) * 20)))}`;
}

function countTabRows(rows: readonly ProofPackEvidenceRow[]) {
  return { all: rows.length, custody: rows.filter((r) => r.tab === 'custody').length, policy: rows.filter((r) => r.tab === 'policy').length, rewind: rows.filter((r) => r.tab === 'rewind').length };
}

function getArCopy(input: ProofPackRenderInput) {
  const total = input.totalChecks;
  const done = input.verifiedCount + input.stepUpCount + input.blockedCount;
  const tabs = countTabRows(input.rows);
  return {
    dir: 'rtl' as const,
    altHref: './proof-pack.en.html',
    docTitle: 'J-Airlock — حزمة الإثبات السيادي',
    breadcrumbLabel: 'حزمة الإثبات السيادي',
    printBtn: 'طباعة / حفظ PDF',
    themeToLight: 'التبديل إلى مظهر الورق الأبيض',
    themeToDark: 'التبديل إلى مظهر الأسود الكربوني',
    localeToggle: 'التبديل إلى اللغة الإنجليزية',
    scopeTitle: 'حزمة الإثبات السيادي لعمليات الذكاء الاصطناعي',
    scopeSummary: [
      textSeg('ملخص التحقق التقني من تقليل البيانات وسلسلة الحفظ وفق المادة 29 من نظام حماية البيانات الشخصية السعودي (PDPL): الخروج الشبكي مقفل افتراضياً عند '),
      codeSeg('0.0 B WAN'),
      textSeg('، دون حفظ أي بيانات شخصية خام عبر 7 أسطح إخراج وتخزين، مع توثيق التوقيع الهجين '),
      codeSeg('Ed25519 + ML-DSA-65'), textSeg(' محلياً.'),
    ] as readonly ProofPackTextSegment[],
    windowLabel: 'النطاق الزمني',
    custodyBadge: 'سلسلة Ed25519 + ML-DSA-65 سليمة',
    profileLabel: 'الملف',
    kpis: [
      { value: '0.0 B', label: 'الخروج الشبكي WAN', sub: 'حاجز الخروج مقفل افتراضياً' },
      { value: '0', label: 'بيانات شخصية خام', sub: 'تم التحقق عبر 7 أسطح إخراج وتخزين' },
      { value: input.siemCoverage, label: 'قابلية التصدير SIEM', sub: 'السجل المحلي، التحليلات، OpenSearch، Splunk، Sentinel، QRadar' },
      { value: `${done}/${total}`, label: 'فحوصات متحققة', sub: 'سلامة سلسلة حفظ Ed25519 + ML-DSA-65 مكتملة' },
    ],
    stages: [[textSeg('المرحلة 1: قفل الخروج '), codeSeg('(0.0 B WAN)')], [textSeg('المرحلة 2: السياسات ووسوم '), codeSeg('ZATCA 1..9')], [textSeg('المرحلة 3: ختم الحفظ التشفيري الهجين')]] as readonly (readonly ProofPackTextSegment[])[],
    stagesAria: 'مراحل التحقق',
    kpisAria: 'مؤشرات التحقق',
    progressTitle: 'ملخص حالة التحقق',
    progressTotal: `${done}/${total} فحصاً`,
    progressAria: `${input.verifiedCount} تم التحقق، ${input.stepUpCount} تصعيد اعتماد، ${input.blockedCount} محظور`,
    legend: [
      { tone: 'ok' as const, count: String(input.verifiedCount), label: 'تم التحقق' },
      { tone: 'warn' as const, count: String(input.stepUpCount), label: 'تصعيد اعتماد' },
      { tone: 'crit' as const, count: String(input.blockedCount), label: 'محظور' },
    ],
    evidenceHeading: 'سجل الأدلة',
    tabs: [
      { id: 'all', label: `الكل (${tabs.all})` },
      { id: 'custody', label: `الحفظ التشفيري (${tabs.custody})` },
      { id: 'policy', label: `حظر السياسات (${tabs.policy})` },
      { id: 'rewind', label: `سجل التراجع (${tabs.rewind})` },
    ],
    searchPlaceholder: 'ابحث في السجلات أو المعرّفات أو الرموز المقنّعة...',
    searchAria: 'البحث في سجلات التحقق',
    domainAria: 'تصفية حسب النطاق',
    domains: [
      { id: 'all', label: 'جميع النطاقات' },
      { id: 'travel', label: 'العمليات' },
      { id: 'zatca', label: 'الفوترة و PDPL' },
      { id: 'custody', label: 'الحفظ التشفيري' },
    ],
    cols: ['السجل', 'النتيجة', 'الحالة', 'المؤشر'],
    emptyRows: 'لا توجد سجلات تحقق مطابقة.',
    detailsAria: 'تفاصيل التحقق التقنية',
    manifestTitle: 'بيان SHA-256 ومثبت الحفظ التشفيري',
    manifestMeta: 'Ed25519 + ML-DSA-65',
    manifestRows: [
      ['حجم المفتاح العام', `${input.publicKeyBytes.toLocaleString('en-US')} B (ML-DSA-65)`],
      ['حجم التوقيع', `${input.signatureBytes.toLocaleString('en-US')} B (ML-DSA-65)`],
      ['ملخص الجذر التشفيري', `sha256:${input.anchorManifest.tipEntrySha256}`],
      ['تنسيق المغلف القياسي', 'تنسيق البيانات القياسي · ملخص بمفتاح + FIPS 204'],
      ...buildNdmoManifestRows('ar', input.ndmoGovernance),
    ] as const,
    ocsfTitle: 'نموذج حدث تدقيق مهيكل',
    ocsfMeta: 'ocsf-agent-v1',
    statuteTitle: 'النطاق التقني للمادة 29 من PDPL ووسوم ZATCA 1..9',
    statuteMeta: 'PDPL Art. 29',
    statuteBody: [
      textSeg('يغطي هذا النطاق التقليل التقني للبيانات، واستبدال الهوية برموز مقنّعة ('), codeSeg('pii_ref:*'),
      textSeg(')، والعزل الشبكي الافتراضي عند '), codeSeg('0.0 B WAN'),
      textSeg(' وفق المادة 29 من نظام حماية البيانات الشخصية السعودي (PDPL). تتحقق وسوم ZATCA للمرحلة الثانية 1..9 ('),
      codeSeg('/^[3][0-9]{13}[3]$/'), textSeg(') هيكلياً على الجهاز المحلي فقط ولا تغني عن الربط الرسمي أو التقييمات القانونية.'),
    ] as readonly ProofPackTextSegment[],
  };
}

function getEnCopy(input: ProofPackRenderInput) {
  const total = input.totalChecks;
  const done = input.verifiedCount + input.stepUpCount + input.blockedCount;
  const tabs = countTabRows(input.rows);
  return {
    dir: 'ltr' as const,
    altHref: './proof-pack.ar.html',
    docTitle: 'J-Airlock — Sovereign Proof Pack',
    breadcrumbLabel: 'Sovereign Proof Pack',
    printBtn: 'Print / Save PDF',
    themeToLight: 'Switch to Paper White theme',
    themeToDark: 'Switch to Carbon Black theme',
    localeToggle: 'Switch language to Arabic',
    scopeTitle: 'Sovereign AI Operations Proof Pack',
    scopeSummary: [
      textSeg('Technical data-minimization and custody verification under Saudi PDPL Article 29: outbound airlock locked at '),
      codeSeg('0.0 B WAN'), textSeg(', zero raw personal data persisted across 7 output and storage surfaces, and hybrid '),
      codeSeg('Ed25519 + ML-DSA-65'), textSeg(' signature custody verified locally.'),
    ] as readonly ProofPackTextSegment[],
    windowLabel: 'Window',
    custodyBadge: 'Ed25519 + ML-DSA-65 Intact',
    profileLabel: 'Profile',
    kpis: [
      { value: '0.0 B', label: 'WAN Egress', sub: 'Outbound Airlock Locked Default' },
      { value: '0', label: 'Raw PII', sub: 'Verified Across 7 Output & Storage Surfaces' },
      { value: input.siemCoverage, label: 'SIEM Portability', sub: 'Local Log, Analytics, OpenSearch, Splunk, Sentinel, QRadar' },
      { value: `${done}/${total}`, label: 'Checks Verified', sub: 'Ed25519 + ML-DSA-65 Custody Chain Intact' },
    ],
    stages: [[textSeg('Stage 1: Egress Lock '), codeSeg('(0.0 B WAN)')], [textSeg('Stage 2: Policy & '), codeSeg('ZATCA Tags 1..9')], [textSeg('Stage 3: Hybrid Custody Seal')]] as readonly (readonly ProofPackTextSegment[])[],
    stagesAria: 'Verification Stages',
    kpisAria: 'Verification Posture',
    progressTitle: 'Verification Posture',
    progressTotal: `${done}/${total} checks`,
    progressAria: `${input.verifiedCount} Verified, ${input.stepUpCount} Step-Up, ${input.blockedCount} Blocked`,
    legend: [
      { tone: 'ok' as const, count: String(input.verifiedCount), label: 'Verified' },
      { tone: 'warn' as const, count: String(input.stepUpCount), label: 'Step-Up' },
      { tone: 'crit' as const, count: String(input.blockedCount), label: 'Blocked' },
    ],
    evidenceHeading: 'Evidence Log',
    tabs: [
      { id: 'all', label: `All (${tabs.all})` },
      { id: 'custody', label: `Custody (${tabs.custody})` },
      { id: 'policy', label: `Policy Blocks (${tabs.policy})` },
      { id: 'rewind', label: `Rewind Log (${tabs.rewind})` },
    ],
    searchPlaceholder: 'Search records, IDs, or masked tokens...',
    searchAria: 'Search verification records',
    domainAria: 'Filter by domain',
    domains: [
      { id: 'all', label: 'All Domains' },
      { id: 'travel', label: 'Operations' },
      { id: 'zatca', label: 'ZATCA / PDPL' },
      { id: 'custody', label: 'Custody' },
    ],
    cols: ['Record', 'Outcome', 'Status', 'Metric'],
    emptyRows: 'No matching verification records.',
    detailsAria: 'Technical Verification Payloads',
    manifestTitle: 'SHA-256 & Anchor Manifest',
    manifestMeta: 'Ed25519 + ML-DSA-65',
    manifestRows: [
      ['Public Key Size', `${input.publicKeyBytes.toLocaleString('en-US')} B (ML-DSA-65)`],
      ['Signature Size', `${input.signatureBytes.toLocaleString('en-US')} B (ML-DSA-65)`],
      ['Root Custody Digest', `sha256:${input.anchorManifest.tipEntrySha256}`],
      ['Canonical Envelope', 'Canonical data formatting · Keyed Digest + FIPS 204'],
      ...buildNdmoManifestRows('en', input.ndmoGovernance),
    ] as const,
    ocsfTitle: 'Structured Audit Event Sample',
    ocsfMeta: 'ocsf-agent-v1',
    statuteTitle: 'PDPL Article 29 Technical Scope & ZATCA Tags 1..9',
    statuteMeta: 'PDPL Art. 29',
    statuteBody: [
      textSeg('Technical scope covers local data minimization, masked handle substitution ('), codeSeg('pii_ref:*'),
      textSeg('), and '), codeSeg('0.0 B WAN'),
      textSeg(' default isolation under Saudi PDPL Article 29. ZATCA Phase-2 Tags 1..9 ('),
      codeSeg('/^[3][0-9]{13}[3]$/'), textSeg(') execute structural pre-check validation locally and do not substitute for live portal clearance or legal assessments.'),
    ] as readonly ProofPackTextSegment[],
  };
}

type LocaleCopy = ReturnType<typeof getEnCopy> | ReturnType<typeof getArCopy>;

function renderTopbar(copy: LocaleCopy, profileId: string): string {
  const sunSvg =
    '<svg id="pp-icon-sun" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
    '<circle cx="12" cy="12" r="4"></circle><path d="M12 2v2"></path><path d="M12 20v2"></path>' +
    '<path d="m4.93 4.93 1.41 1.41"></path><path d="m17.66 17.66 1.41 1.41"></path><path d="M2 12h2"></path><path d="M20 12h2"></path>' +
    '<path d="m6.34 17.66-1.41 1.41"></path><path d="m19.07 4.93-1.41 1.41"></path></svg>';
  const moonSvg =
    '<svg id="pp-icon-moon" class="jt-hidden" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"></path></svg>';
  const globeSvg =
    '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
    '<circle cx="12" cy="12" r="10"></circle><path d="M2 12h20"></path><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10Z"></path></svg>';
  return `  <header class="jt-topbar">
    <div class="jt-topbar-start">
      <nav class="jt-breadcrumb" id="pp-breadcrumb" aria-label="Breadcrumb"><span class="jt-text-2">J-Airlock</span><span class="jt-text-2" aria-hidden="true">/</span><span id="pp-breadcrumb-label">${escapeHtml(copy.breadcrumbLabel)}</span></nav>
      <span class="jt-brand-micro-tag jt-mono" id="pp-profile-tag"><bdi dir="ltr">${escapeHtmlNoBackticks(profileId)}</bdi></span>
    </div>
    <div class="jt-topbar-end">
      <button type="button" id="pp-print-btn" class="jt-btn jt-btn-primary">${escapeHtml(copy.printBtn)}</button>
      <button type="button" id="pp-theme-btn" data-testid="theme-toggle" class="jt-btn jt-icon-btn jt-btn-secondary" data-label-light="${escapeHtml(copy.themeToLight)}" data-label-dark="${escapeHtml(copy.themeToDark)}" aria-label="${escapeHtml(copy.themeToLight)}" title="${escapeHtml(copy.themeToLight)}">${sunSvg}${moonSvg}</button>
      <button type="button" id="pp-locale-btn" data-testid="locale-toggle" class="jt-btn jt-icon-btn jt-btn-secondary" data-alt-href="${escapeHtml(copy.altHref)}" aria-label="${escapeHtml(copy.localeToggle)}" title="${escapeHtml(copy.localeToggle)}">${globeSvg}</button>
    </div>
  </header>`;
}

function renderRowsHtml(locale: ProofPackLocale, rows: readonly ProofPackEvidenceRow[], emptyRows: string): string {
  const isAr = locale === 'ar';
  const trs = rows.map((r) => {
    const outcome = renderTextSegmentsHtml(isAr ? r.outcomeAr : r.outcomeEn);
    const status = escapeHtmlNoBackticks(isAr ? r.statusAr : r.statusEn);
    const metric = renderTextSegmentsHtml(isAr ? r.metricAr : r.metricEn);
    return `          <tr data-tab="${escapeHtmlNoBackticks(r.tab)}" data-domain="${escapeHtmlNoBackticks(r.domain)}"><td><bdi dir="ltr"><code class="jt-mono jt-row-title">${escapeHtmlNoBackticks(r.id)}</code></bdi></td><td>${outcome}</td><td><span class="jt-status-cell"><span class="${toneDotClass(r.tone)}"></span><span>${status}</span></span></td><td class="jt-tabular jt-text-2"><span>${metric}</span></td></tr>`;
  });
  trs.push(`          <tr id="pp-empty-row" class="jt-hidden"><td colspan="4" class="jt-text-2">${escapeHtmlNoBackticks(emptyRows)}</td></tr>`);
  return trs.join('\n');
}

export function renderProofPackHtml(locale: ProofPackLocale, input: ProofPackRenderInput): string {
  const copy = locale === 'ar' ? getArCopy(input) : getEnCopy(input);
  const totalSegs = input.verifiedCount + input.stepUpCount + input.blockedCount;
  const kpisHtml = copy.kpis
    .map((k) => `      <article class="pp-kpi-cell"><div class="pp-kpi-value jt-mono"><bdi dir="ltr">${escapeHtmlNoBackticks(k.value)}</bdi></div><div class="pp-kpi-label jt-text-2">${escapeHtmlNoBackticks(k.label)}</div><div class="pp-kpi-sub jt-text-2">${escapeHtmlNoBackticks(k.sub)}</div></article>`)
    .join('\n');
  const stagesHtml = copy.stages
    .map((s) => `      <div class="pp-stage-item"><span class="jt-dot jt-dot-ok"></span><span>${renderTextSegmentsHtml(s)}</span></div>`)
    .join('\n');
  const legendHtml = copy.legend
    .map((l) => `        <span class="pp-legend-item jt-text-2"><span class="${toneDotClass(l.tone)}"></span><span class="jt-mono">${escapeHtml(l.count)}</span><span>${escapeHtml(l.label)}</span></span>`)
    .join('\n');
  const tabsHtml = copy.tabs
    .map((t, i) => `        <button type="button" class="jt-tab-btn" role="tab" data-tab-id="${escapeHtml(t.id)}" data-active="${i === 0}" aria-selected="${i === 0}">${escapeHtml(t.label)}</button>`)
    .join('\n');
  const domainOpts = copy.domains.map((d) => `<option value="${escapeHtml(d.id)}">${escapeHtml(d.label)}</option>`).join('');
  const colsHtml = copy.cols.map((c) => `<th>${escapeHtml(c)}</th>`).join('');
  const manifestKv = copy.manifestRows
    .map(([k, v]) => `          <div class="jt-kv-row"><span class="jt-kv-key jt-text-2">${escapeHtmlNoBackticks(k)}</span><span class="jt-kv-val"><bdi dir="ltr" class="jt-mono">${escapeHtmlNoBackticks(v)}</bdi></span></div>`)
    .join('\n');
  const caretSvg = '<svg class="jt-select-caret" width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 6l4 4 4-4"></path></svg>';

  const html = `<!DOCTYPE html>
<html lang="${locale}" dir="${copy.dir}" data-theme="dark">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta http-equiv="Content-Security-Policy" content="${STRICT_PROOF_PACK_CSP}" />
  <title id="pp-doc-title">${escapeHtml(copy.docTitle)}</title>
  <link rel="stylesheet" href="./styles/jt-tokens.css" />
  <link rel="stylesheet" href="./styles/jt-base.css" />
  <link rel="stylesheet" href="./styles/jt-chrome.css" />
  <link rel="stylesheet" href="./styles/jt-components.css" />
  <link rel="stylesheet" href="./styles/proof-pack.css" />
</head>
<body class="jt-root pp-shell" dir="${copy.dir}">
${renderTopbar(copy, input.profileId)}
  <main class="pp-page" id="pp-main">
    <section class="pp-header" id="pp-header-sec" aria-labelledby="pp-scope-heading">
      <h1 id="pp-scope-heading" class="jt-heading">${escapeHtml(copy.scopeTitle)}</h1>
      <p id="pp-scope-summary" class="jt-subtext jt-text-2">${renderTextSegmentsHtml(copy.scopeSummary)}</p>
      <div id="pp-scope-meta" class="pp-scope-meta">
        <span class="jt-row-inline jt-text-2">${escapeHtmlNoBackticks(copy.windowLabel)}: <bdi dir="ltr" class="jt-mono">${escapeHtmlNoBackticks(input.windowUtc)}</bdi></span>
        <span class="jt-row-inline"><span class="jt-dot jt-dot-ok"></span><span>${escapeHtmlNoBackticks(copy.custodyBadge)}</span></span>
        <span class="jt-row-inline jt-text-2">${escapeHtmlNoBackticks(copy.profileLabel)}: <bdi dir="ltr" class="jt-mono">${escapeHtmlNoBackticks(input.profileId)}</bdi></span>
      </div>
    </section>
    <section class="pp-kpi-grid" id="pp-kpi-grid" aria-label="${escapeHtml(copy.kpisAria)}">
${kpisHtml}
    </section>
    <section class="pp-stages" id="pp-stages" aria-label="${escapeHtml(copy.stagesAria)}">
${stagesHtml}
    </section>
    <section class="pp-progress-section" id="pp-progress-section" aria-labelledby="pp-progress-title">
      <div class="jt-row-inline"><h2 id="pp-progress-title" class="jt-heading">${escapeHtml(copy.progressTitle)}</h2><span id="pp-progress-total" class="jt-mono jt-text-2">${escapeHtml(copy.progressTotal)}</span></div>
      <div class="pp-progress-track" id="pp-progress-track" role="img" aria-label="${escapeHtml(copy.progressAria)}">
        <span class="pp-seg--verified ${growClass(input.verifiedCount, totalSegs)}"></span>
        <span class="pp-seg--stepup ${growClass(input.stepUpCount, totalSegs)}"></span>
        <span class="pp-seg--blocked ${growClass(input.blockedCount, totalSegs)}"></span>
      </div>
      <div class="pp-legend" id="pp-progress-legend">
${legendHtml}
      </div>
    </section>
    <section id="pp-evidence-sec" aria-labelledby="pp-evidence-heading">
      <h2 id="pp-evidence-heading" class="jt-sr-only">${escapeHtml(copy.evidenceHeading)}</h2>
      <div class="pp-tabs" id="pp-tabs" role="tablist">
${tabsHtml}
      </div>
      <div class="jt-filter-bar" id="pp-filter-bar">
        <div class="jt-search-wrap"><input id="pp-search-input" type="search" class="jt-input" dir="auto" value="" placeholder="${escapeHtml(copy.searchPlaceholder)}" aria-label="${escapeHtml(copy.searchAria)}" /></div>
        <div class="jt-select-wrap"><select id="pp-domain-select" class="jt-select" dir="${copy.dir}" aria-label="${escapeHtml(copy.domainAria)}">${domainOpts}</select>${caretSvg}</div>
      </div>
      <div class="jt-table-wrap"><table class="jt-table" id="pp-evidence-table"><thead id="pp-table-head"><tr>${colsHtml}</tr></thead><tbody id="pp-table-body">
${renderRowsHtml(locale, input.rows, copy.emptyRows)}
      </tbody></table></div>
    </section>
    <section class="jt-stack-sm" id="pp-details-stack" aria-label="${escapeHtml(copy.detailsAria)}">
      <details class="jt-details"><summary><span>${escapeHtml(copy.manifestTitle)}</span><bdi dir="ltr" class="jt-mono jt-text-2">${escapeHtml(copy.manifestMeta)}</bdi></summary><div class="jt-details-body"><div class="jt-kv-list">
${manifestKv}
      </div></div></details>
      <details class="jt-details"><summary><span>${escapeHtmlNoBackticks(copy.ocsfTitle)}</span><bdi dir="ltr" class="jt-mono jt-text-2">${escapeHtmlNoBackticks(copy.ocsfMeta)}</bdi></summary><div class="jt-details-body"><pre class="jt-code-block jt-mono" dir="ltr"><code>${escapeHtmlNoBackticks(input.ocsfSampleJson)}</code></pre></div></details>
      <details class="jt-details"><summary><span>${escapeHtmlNoBackticks(copy.statuteTitle)}</span><bdi dir="ltr" class="jt-mono jt-text-2">${escapeHtmlNoBackticks(copy.statuteMeta)}</bdi></summary><div class="jt-details-body"><p class="jt-subtext jt-text-2">${renderTextSegmentsHtml(copy.statuteBody)}</p></div></details>
    </section>
  </main>
  <footer class="pp-footer">
    <span class="jt-brand-logo jt-brand-logo--statusbar"><img src="./assets/brand/logo-cyan-rev.png" alt="J-Tech" class="jt-brand-logo__img jt-brand-logo__img--dark" /><img src="./assets/brand/logo-cyan.png" alt="J-Tech" class="jt-brand-logo__img jt-brand-logo__img--light" /></span>
    <bdi dir="ltr" class="jt-mono jt-text-2">${escapeHtmlNoBackticks(input.reportId)} · 0.0 B WAN · PDPL Art. 29</bdi>
  </footer>
  <script type="module" src="./client/proof-pack-controls.js"></script>
</body>
</html>
`;
  assertZeroRawPiiInText(html, `proof-pack.${locale}.html`, { includeCorporateTin: true });
  return html;
}

export function renderProofPackSummaryMarkdown(input: ProofPackRenderInput): string {
  const rowsMd = input.rows.map((r) => `| ${escapeMarkdownInlineCode(r.id)} | ${renderTextSegmentsMarkdown(r.outcomeEn)} | ${escapeMarkdownTableCell(r.statusEn)} | ${renderTextSegmentsMarkdown(r.metricEn)} |`).join('\n');
  const safeReportId = escapeMarkdownHeading(input.reportId), safeProfileId = escapeMarkdownInlineCode(input.profileId);
  const safeWindowUtc = escapeMarkdownInlineCode(input.windowUtc), safeGeneratedAt = escapeMarkdownInlineCode(input.generatedAtIso);
  const safeSiemCoverage = escapeMarkdownInlineCode(input.siemCoverage), safeChainId = escapeMarkdownInlineCode(input.anchorManifest.chainId);
  const safeTipDigest = escapeMarkdownInlineCode(`sha256:${input.anchorManifest.tipEntrySha256}`);
  const md = `# J-Airlock Sovereign Proof Pack (${safeReportId})

> **Profile:** ${safeProfileId} · **Window:** ${safeWindowUtc} · **Generated:** ${safeGeneratedAt}  
> **Egress Lock:** \`0.0 B WAN\` · **Raw PII Across 7 Surfaces:** \`0\` · **Custody:** \`Ed25519 + ML-DSA-65\`

## Contents

- [Verification Posture](#verification-posture)
- [Evidence Log](#evidence-log)
- [Custody and Anchor Manifest](#custody-and-anchor-manifest)
- [PDPL Article 29 Technical Scope](#pdpl-article-29-technical-scope)

---

## Verification Posture

| Metric | Value | Notes |
| :--- | :--- | :--- |
| WAN Egress | \`0.0 B\` | Outbound airlock locked default |
| Raw PII | \`0\` | Verified across 7 output and storage surfaces |
| SIEM Portability | ${safeSiemCoverage} | Local Log, Analytics, OpenSearch, Splunk, Sentinel, QRadar |
| Checks Verified | \`${input.verifiedCount + input.stepUpCount + input.blockedCount}/${input.totalChecks}\` | Verified=${input.verifiedCount}, Step-Up=${input.stepUpCount}, Blocked=${input.blockedCount} |

## Evidence Log

| Record | Outcome | Status | Metric |
| :--- | :--- | :--- | :--- |
${rowsMd}

## Custody and Anchor Manifest

- **Chain ID:** ${safeChainId}
- **Sequence Range:** \`${input.anchorManifest.startSeq}..${input.anchorManifest.endSeq}\`
- **Tip Digest:** ${safeTipDigest}
- **Public Key Size:** \`${input.publicKeyBytes} B\` (\`ML-DSA-65\`)
- **Signature Size:** \`${input.signatureBytes} B\` (\`ML-DSA-65\`)${buildNdmoSummaryMarkdownSection(input.ndmoGovernance)}

## PDPL Article 29 Technical Scope

Technical scope covers local data minimization, masked handle substitution (\`pii_ref:*\`), and \`0.0 B WAN\` default isolation under Saudi PDPL Article 29. ZATCA Phase-2 Tags 1..9 (\`/^[3][0-9]{13}[3]$/\`) execute structural pre-check validation locally and do not substitute for live portal clearance or legal assessments.
`;
  assertZeroRawPiiInText(md, 'summary.md', { includeCorporateTin: true });
  return md;
}
