// SPDX-License-Identifier: Apache-2.0

export type UiLocale = 'en' | 'ar';
export type UiTheme = 'dark' | 'light';
export type InspectorSize = 'compact' | 'default' | 'wide' | 'hidden';
export type InspectorTab = 'review' | 'custody';
export type AirlockRole = 'admin' | 'team' | 'user' | 'auditor';
export type ActionStatus =
  | 'pending'
  | 'blocked'
  | 'failed_undo'
  | 'applied'
  | 'reverted'
  | 'rewound'
  | 'completed';

export interface BilingualText {
  readonly en: string;
  readonly ar: string;
}

export interface ConsoleI18nBundle {
  readonly docTitle: string;
  readonly screenTitle: string;
  readonly roleLabel: string;
  readonly roles: Readonly<Record<AirlockRole, string>>;
  readonly showInspector: string;
  readonly themeToLight: string;
  readonly themeToDark: string;
  readonly localeToggle: string;
  readonly navTitle: string;
  readonly navItems: Readonly<Record<'queue' | 'rewind' | 'policy' | 'receipts', string>>;
  readonly footerLive: string;
  readonly chips: Readonly<Record<'all' | 'pending' | 'blocked' | 'failed_undo', string>>;
  readonly searchLabel: string;
  readonly searchPlaceholder: string;
  readonly policyFilterLabel: string;
  readonly policies: Readonly<Record<'all' | 'sar-cap' | 'zatca-pdpl' | 'rewind-drift' | 'tier-a', string>>;
  readonly colId: string; readonly colAction: string; readonly colPolicy: string;
  readonly colAmount: string; readonly colStatus: string; readonly colTime: string;
  readonly emptyState: string;
  readonly emptyInspectorTitle: string;
  readonly emptyInspectorNote: string;
  readonly statusLabels: Readonly<Record<ActionStatus, string>>;
  readonly sizeCompact: string; readonly sizeDefault: string; readonly sizeWide: string; readonly hideInspector: string;
  readonly tabReview: string; readonly tabCustody: string;
  readonly auditorBanner: string;
  readonly diffTitle: string;
  readonly confirmCheckLabel: string;
  readonly confirmCheckRequired: string;
  readonly confirmApply: string; readonly rejectBtn: string; readonly rerunPreview: string;
  readonly revertChanges: string; readonly resumeRewind: string;
  readonly receiptTitle: string; readonly receiptUndoneTitle: string;
  readonly receiptActiveBadge: string; readonly receiptUndoneBadge: string;
  readonly receiptInputLabel: string; readonly receiptOutputLabel: string;
  readonly receiptSigLabel: string; readonly receiptTimeLabel: string;
  readonly nonReversibleBadge: string;
  readonly nonReversibleNote: string;
  readonly recoveryTitle: string;
  readonly recoveryCliLabel: string;
  readonly foldPayloadSummary: string;
  readonly foldCustodySummary: string;
  readonly custodyDigest: string; readonly custodyAction: string;
  readonly custodySig: string; readonly custodyMasked: string;
  readonly dismissToast: string;
  readonly toastAppliedTitle: string; readonly toastAppliedDetail: string;
  readonly toastRevertedTitle: string; readonly toastRevertedDetail: string;
  readonly toastRejectedTitle: string; readonly toastRejectedDetail: string;
  readonly toastResumedTitle: string; readonly toastResumedDetail: string;
  readonly toastRerunTitle: string; readonly toastRerunDetail: string;
  readonly serverForbidden403: string;
  readonly serverStepUpRequired: string;
  readonly serverWeightsUnavailable503: string;
  readonly gpuGateLabel: string;
  readonly gpuGateOff: string;
  readonly gpuGateReady: string;
  readonly gpuGateUnavailable: string;
}

export const CONSOLE_I18N: Readonly<Record<UiLocale, ConsoleI18nBundle>> = Object.freeze({
  en: {
    docTitle: 'J-Airlock — Approval & Rewind Console',
    screenTitle: 'Approval & Rewind Console',
    roleLabel: 'Caller Role',
    roles: { admin: 'admin (40)', team: 'team (30)', user: 'user (20)', auditor: 'auditor (15)' },
    showInspector: 'Show Inspector',
    themeToLight: 'Switch to Paper White light theme',
    themeToDark: 'Switch to Carbon Black dark theme',
    localeToggle: 'Switch to Arabic (RTL)',
    navTitle: 'Operations',
    navItems: { queue: 'Approval Queue', rewind: 'Rewind Recovery', policy: 'Policy Rules', receipts: 'Audit Receipts' },
    footerLive: '0.0 B WAN · $0.00',
    chips: { all: 'All', pending: 'Pending Approval', blocked: 'Blocked', failed_undo: 'Failed Undo' },
    searchLabel: 'Filter actions',
    searchPlaceholder: 'Search ID, action, or ref...',
    policyFilterLabel: 'Policy filter',
    policies: {
      all: 'All Policies', 'sar-cap': 'SAR Spend Cap', 'zatca-pdpl': 'ZATCA & PDPL Art. 29',
      'rewind-drift': 'State Drift & Rewind', 'tier-a': 'Tier A Read-Only',
    },
    colId: 'ID', colAction: 'Action', colPolicy: 'Policy Guard',
    colAmount: 'Amount', colStatus: 'Status', colTime: 'Time (UTC)',
    emptyState: 'No airlock actions match the active filters.',
    emptyInspectorTitle: 'No action selected',
    emptyInspectorNote: 'Pending approvals, blocked operations, and partial unwind recoveries appear here automatically.',
    statusLabels: {
      pending: 'Pending Approval', blocked: 'Blocked', failed_undo: 'Failed Undo',
      applied: 'Applied', reverted: 'Reverted', rewound: 'Rewound', completed: 'Completed',
    },
    sizeCompact: 'Narrow', sizeDefault: 'Default', sizeWide: 'Wide', hideInspector: 'Hide ×',
    tabReview: 'Review', tabCustody: 'Custody & Trace',
    auditorBanner: 'Auditor (15) — Read-Only View · Mutations Blocked (403)',
    diffTitle: 'Review Proposed Changes',
    confirmCheckLabel: 'Confirm step-up review for {label}',
    confirmCheckRequired: 'Confirm the step-up review checkbox before applying {id}.',
    confirmApply: 'Confirm & Apply', rejectBtn: 'Reject', rerunPreview: 'Re-run Preview',
    revertChanges: 'Revert Changes', resumeRewind: 'Resume Rewind',
    receiptTitle: 'Execution Receipt', receiptUndoneTitle: 'Execution Reverted',
    receiptActiveBadge: 'Applied · Undo Ready', receiptUndoneBadge: 'Reverted in Undo Log',
    receiptInputLabel: 'Input Digest', receiptOutputLabel: 'Output Digest',
    receiptSigLabel: 'Custody Signature', receiptTimeLabel: 'Executed At',
    nonReversibleBadge: 'Not automatically reversible',
    nonReversibleNote: 'Tier A read-only inspection is logged with hybrid custody signatures and does not mutate external state.',
    recoveryTitle: 'Write-Safe Undo Log Recovery',
    recoveryCliLabel: 'CLI Resume Command',
    foldPayloadSummary: 'Structured Preview Payload',
    foldCustodySummary: 'Cryptographic Custody & Masked Identifiers',
    custodyDigest: 'Precondition SHA-256', custodyAction: 'Action Schema (ocsf-agent-v1)',
    custodySig: 'Hybrid Signature', custodyMasked: 'Masked Identifiers',
    dismissToast: 'Dismiss',
    toastAppliedTitle: 'Action Applied', toastAppliedDetail: 'Receipt anchored in local undo log.',
    toastRevertedTitle: 'Changes Reverted', toastRevertedDetail: 'Restored pre-apply state cleanly.',
    toastRejectedTitle: 'Request Rejected', toastRejectedDetail: 'Blocked with {{0.0 B WAN}} egress.',
    toastResumedTitle: 'Rewind Completed', toastResumedDetail: 'Remaining unwind steps completed in reverse order.',
    toastRerunTitle: 'Preview Refreshed', toastRerunDetail: 'Preview updated for status {{{status}}}.',
    serverForbidden403: '{{403 ERR_FORBIDDEN}} — Active role lacks permission to mutate this operation.',
    serverStepUpRequired: '{{403 ERR_STEPUP_REQUIRED}} — Confirm the step-up review checkbox before applying.',
    serverWeightsUnavailable503: '{{503}} — Optional local decision weights are not mounted; staying CPU-only.',
    gpuGateLabel: 'Decision Model',
    gpuGateOff: 'OFF',
    gpuGateReady: 'READY',
    gpuGateUnavailable: 'Unavailable',
  },
  ar: {
    docTitle: 'J-Airlock — وحدة الموافقات والتراجع',
    screenTitle: 'وحدة الموافقات والتراجع',
    roleLabel: 'دور المنفّذ',
    roles: { admin: 'admin (40)', team: 'team (30)', user: 'user (20)', auditor: 'auditor (15)' },
    showInspector: 'إظهار المفتّش',
    themeToLight: 'التبديل إلى المظهر الفاتح Paper White',
    themeToDark: 'التبديل إلى المظهر الداكن Carbon Black',
    localeToggle: 'التبديل إلى الإنجليزية (LTR)',
    navTitle: 'العمليات',
    navItems: { queue: 'قائمة الموافقات', rewind: 'استعادة التراجع', policy: 'قواعد السياسة', receipts: 'إيصالات التدقيق' },
    footerLive: '0.0 B WAN · $0.00',
    chips: { all: 'الكل', pending: 'بانتظار الموافقة', blocked: 'محظور', failed_undo: 'فشل التراجع' },
    searchLabel: 'تصفية العمليات',
    searchPlaceholder: 'ابحث بالمعرّف أو الإجراء أو الرمز...',
    policyFilterLabel: 'تصفية السياسة',
    policies: {
      all: 'جميع السياسات', 'sar-cap': 'حد الإنفاق (SAR)', 'zatca-pdpl': 'ZATCA والمادة 29',
      'rewind-drift': 'انحراف الحالة والتراجع', 'tier-a': 'قراءة فقط (Tier A)',
    },
    colId: 'المعرّف', colAction: 'الإجراء', colPolicy: 'ضابط السياسة',
    colAmount: 'المبلغ', colStatus: 'الحالة', colTime: 'الوقت (UTC)',
    emptyState: 'لا توجد عمليات مطابقة لمعايير التصفية الحالية.',
    emptyInspectorTitle: 'لا يوجد إجراء محدد',
    emptyInspectorNote: 'تظهر هنا تلقائياً طلبات الموافقة والعمليات المحظورة واستعادة التراجع الجزئي.',
    statusLabels: {
      pending: 'بانتظار الموافقة', blocked: 'محظور', failed_undo: 'فشل التراجع',
      applied: 'تم التطبيق', reverted: 'تم التراجع', rewound: 'تم التراجع بالكامل', completed: 'مكتمل',
    },
    sizeCompact: 'ضيق', sizeDefault: 'افتراضي', sizeWide: 'واسع', hideInspector: 'إخفاء ×',
    tabReview: 'المراجعة', tabCustody: 'الحفظ والتتبع',
    auditorBanner: 'مدقق (15) — عرض للقراءة فقط · التعديلات محظورة (403)',
    diffTitle: 'معاينة التغييرات المقترحة',
    confirmCheckLabel: 'تأكيد مراجعة التحقق الإضافي لـ {label}',
    confirmCheckRequired: 'يرجى تحديد مربع تأكيد المراجعة قبل تطبيق {id}.',
    confirmApply: 'تأكيد وتطبيق', rejectBtn: 'رفض', rerunPreview: 'إعادة المعاينة',
    revertChanges: 'تراجع عن التغييرات', resumeRewind: 'استئناف التراجع',
    receiptTitle: 'إيصال التنفيذ', receiptUndoneTitle: 'تم التراجع عن التنفيذ',
    receiptActiveBadge: 'مطبّق · قابل للتراجع', receiptUndoneBadge: 'تمت الاستعادة في سجل التراجع',
    receiptInputLabel: 'بصمة الإدخال', receiptOutputLabel: 'بصمة الإخراج',
    receiptSigLabel: 'توقيع الحفظ', receiptTimeLabel: 'وقت التنفيذ',
    nonReversibleBadge: 'غير قابل للتراجع تلقائياً',
    nonReversibleNote: 'عمليات الفحص للقراءة فقط من الفئة A تُوثّق بتوقيعات الحفظ الهجينة ولا تعدّل الحالة الخارجية.',
    recoveryTitle: 'استعادة سجل التراجع المحمي',
    recoveryCliLabel: 'أمر الاستئناف عبر سطر الأوامر',
    foldPayloadSummary: 'بيانات المعاينة المهيكلة',
    foldCustodySummary: 'بيانات الحفظ التشفيري والمعرّفات المقنّعة',
    custodyDigest: 'بصمة الشرط المسبق SHA-256', custodyAction: 'نوع الحدث (ocsf-agent-v1)',
    custodySig: 'التوقيع الهجين', custodyMasked: 'المعرّفات المقنّعة',
    dismissToast: 'إغلاق',
    toastAppliedTitle: 'تم التطبيق', toastAppliedDetail: 'تم تثبيت الإيصال في سجل التراجع المحلي.',
    toastRevertedTitle: 'تم التراجع عن التغييرات', toastRevertedDetail: 'استعيدت الحالة السابقة للتنفيذ بنجاح.',
    toastRejectedTitle: 'تم رفض الطلب', toastRejectedDetail: 'تم الحظر مع خروج شبكي {{0.0 B WAN}}.',
    toastResumedTitle: 'اكتمل التراجع', toastResumedDetail: 'اكتملت خطوات التراجع المتبقية بالترتيب العكسي.',
    toastRerunTitle: 'تم تحديث المعاينة', toastRerunDetail: 'تم تحديث المعاينة للحالة {{{status}}}.',
    serverForbidden403: '{{403 ERR_FORBIDDEN}} — الدور الحالي لا يملك صلاحية تنفيذ هذا التعديل.',
    serverStepUpRequired: '{{403 ERR_STEPUP_REQUIRED}} — يرجى تأكيد مراجعة التحقق الإضافي قبل التطبيق.',
    serverWeightsUnavailable503: '{{503}} — أوزان نموذج القرار الاختيارية غير متوفرة؛ العمل يستمر على المعالج فقط.',
    gpuGateLabel: 'نموذج القرار',
    gpuGateOff: 'متوقف',
    gpuGateReady: 'جاهز',
    gpuGateUnavailable: 'غير متوفر',
  },
});

export const RULE_W_CS_TERMS = [
  'AST', 'DAG', 'DDL', 'JCS', 'NDJSON', 'MRL', 'UDS', 'BPE', 'WAL',
] as const;

export const RULE_W_CI_TERMS = [
  'Tarjan', 'Myers diff', 'QVAC', 'SIMD', 'Synthesis', 'synthesized', 'GBNF',
  'Float64', 'FP64', 'HMAC', 'TOCTOU', 'Bitmask', 'AsyncLocalStorage', 'KV cache',
  'POSIX', 'mTLS', 'LoRA', 'DPO', 'EWC', 'SQLite', 'Wasm',
] as const;

const RULE_W_CS_REGEXES = RULE_W_CS_TERMS.map((t) => [t, new RegExp(`\\b${t}\\b`)] as const);
const RULE_W_CI_REGEXES = RULE_W_CI_TERMS.map((t) => {
  const body = t === 'Bitmask' ? 'Bitmasks?' : t.replace(/\s+/g, '[\\s_-]+');
  return [t, new RegExp(`\\b${body}\\b`, 'i')] as const;
});
const LEGAL_BAN_RE = new RegExp('\\bArt(?:icle|\\.)\\s*3' + '3\\b|المادة\\s*(?:3' + '3|٣' + '٣)', 'i');
const AR_PHONETICS_RE = /(?:جاي|جي)[\s-]*(?:تك|تيك|إيرلوك|ايرلوك|سيجما|تاسك|ديسيجن|أيجنت|ايجنت|سايبر|ستار)|(?:أوبن|اوبن)[\s-]*كلو/;
const PART0607_STRINGS = ['Sign In', 'Remember this device', 'Forgot password'] as const;
const AR_EN_LEAKS = [/\bSAR cap\b/i, /\bLocal Ledger\b/i, /\bNot automatically reversible\b/i, /\bValid\b/, /\bVerified\b/] as const;

export function formatI18nTemplate(
  template: string,
  vars: Readonly<Record<string, string | number>>,
): string {
  return template.replace(/\{([a-zA-Z0-9_]+)\}/g, (match, key: string) =>
    Object.prototype.hasOwnProperty.call(vars, key) ? String(vars[key]) : match,
  );
}

export function scanUiTextHygiene(text: string, locale: UiLocale = 'en'): string[] {
  if (!text) return [];
  const hits: string[] = [];
  for (const [term, re] of RULE_W_CS_REGEXES) if (re.test(text)) hits.push(`RuleW:${term}`);
  for (const [term, re] of RULE_W_CI_REGEXES) if (re.test(text)) hits.push(`RuleW:${term}`);
  if (LEGAL_BAN_RE.test(text)) hits.push('Legal:BannedStatute3' + '3');
  if (AR_PHONETICS_RE.test(text)) hits.push('RuleR:ArabicPhonetics');
  for (const phrase of PART0607_STRINGS) if (text.includes(phrase)) hits.push(`Scope:${phrase}`);
  if (locale === 'ar') {
    for (const leakRe of AR_EN_LEAKS) if (leakRe.test(text)) hits.push(`ArLeak:${leakRe.source}`);
  }
  return hits;
}

export function escapeHtml(val: string): string {
  return String(val)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

export function renderBidiText(text: string): string {
  return escapeHtml(text).replace(/\{\{([^}]+)\}\}/g, '<bdi dir="ltr">$1</bdi>');
}
