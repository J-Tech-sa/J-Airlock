// SPDX-License-Identifier: Apache-2.0
import { createHash } from 'node:crypto';

const bi = (en, ar) => ({ en, ar });

function digestHex(seed) {
  return createHash('sha256').update(seed).digest('hex');
}

function makeCustody(ocsfAction, seed, maskedIds, payloadObj) {
  return {
    preconditionSha256: digestHex(seed),
    ocsfAction,
    signatureAlgo: 'Ed25519 + ML-DSA-65',
    signatureCheck: bi('{{Ed25519 + ML-DSA-65}} · Anchored', '{{Ed25519 + ML-DSA-65}} · موثّق'),
    maskedIds,
    rawPayload: JSON.stringify(payloadObj),
  };
}

function buildTravelApprovalAction(consoleHost, demo) {
  const refId = consoleHost.vault.tokenize(demo.subjectNationalId, 'national_id', consoleHost.tenantId);
  const refIban = consoleHost.vault.tokenize(demo.iban, 'saudi_iban', consoleHost.tenantId);
  const refPhone = consoleHost.vault.tokenize(demo.phone, 'phone', consoleHost.tenantId);
  return {
    id: demo.id,
    policyGroup: 'sar-cap',
    navViews: ['queue', 'policy'],
    status: 'pending',
    amountDisplay: demo.amountDisplay,
    amountSar: demo.amountSar,
    timeUtc: '09:15:00Z',
    reviewKind: 'diff_approval',
    risk: 'medium',
    reversible: true,
    minRole: 'team',
    requiresStepUp: true,
    stepUpLabel: bi('Confirm team (30) approval for 3,200 SAR travel booking', 'تأكيد اعتماد مشرف الفريق (30) لحجز السفر بقيمة {{3,200 SAR}}'),
    title: bi('Corporate Travel Booking Approval', 'اعتماد حجز سفر عمل'),
    policyLabel: bi('> 2,500 SAR · team (30) required', 'يتجاوز {{2,500 SAR}} · يتطلب {{team (30)}}'),
    pdplTag: bi('PDPL Art. 29 · Masked', 'المادة 29 · مقنّع'),
    changes: [
      { field: bi('Flight Route', 'مسار الرحلة'), value: `${demo.flightCode} (${demo.route})`, mono: true, changeType: 'added' },
      { field: bi('Hotel Stay', 'الإقامة الفندقية'), value: `${demo.hotelCode} · ${demo.nights} nights`, mono: true, changeType: 'added' },
      { field: bi('Traveler ID', 'هوية المسافر'), value: refId, mono: true, changeType: 'modified' },
      { field: bi('Settlement Account', 'حساب التسوية'), value: refIban, mono: true, changeType: 'modified' },
      { field: bi('Contact Phone', 'رقم التواصل'), value: refPhone, mono: true, changeType: 'modified' },
    ],
    custody: makeCustody('airlock.travel.book', 'trv-204', [refId, refIban, refPhone], {
      id: demo.id,
      amountSar: demo.amountSar,
      flightCode: demo.flightCode,
      travelerRef: refId,
      ibanRef: refIban,
    }),
    onApprove: () => ({
      receiptId: 'rcpt_trv_204',
      inputHash: `${digestHex('trv-204-in').slice(0, 16)}...204a`,
      outputHash: `${digestHex('trv-204-out').slice(0, 16)}...204b`,
      sigCheck: bi('{{Ed25519 + ML-DSA-65}} · Anchored', '{{Ed25519 + ML-DSA-65}} · موثّق'),
      executedAt: '2026-12-18 09:15:30Z',
      undone: false,
      undoToken: 'undo_trv_204_demo',
    }),
  };
}

function buildFareDriftAction(consoleHost, demo) {
  const refIqama = consoleHost.vault.tokenize(demo.subjectIqama, 'iqama', consoleHost.tenantId);
  return {
    id: demo.id,
    policyGroup: 'rewind-drift',
    navViews: ['queue', 'policy'],
    status: 'blocked',
    amountDisplay: demo.amountDisplay,
    amountSar: demo.amountSar,
    timeUtc: '09:18:12Z',
    reviewKind: 'drift_block',
    risk: 'high',
    reversible: true,
    minRole: 'user',
    title: bi('Hotel & Fare Change Blocked Before Apply', 'إيقاف الحجز بسبب تغيّر السعر قبل التنفيذ'),
    policyLabel: bi('409 Fare Drift Guard', 'حماية تغيّر السعر {{409}}'),
    pdplTag: bi('PDPL Art. 29 · Masked', 'المادة 29 · مقنّع'),
    errorBanner: bi(
      '{{409 ERR_DRYRUN_STATE_DRIFT}} — Quoted fare moved from 850 SAR to 1,125 SAR before apply.',
      '{{409 ERR_DRYRUN_STATE_DRIFT}} — تغيّر السعر من {{850 SAR}} إلى {{1,125 SAR}} قبل التنفيذ.',
    ),
    changes: [
      { field: bi('Previewed Fare', 'السعر عند المعاينة'), value: '850 SAR', mono: true, changeType: 'removed' },
      { field: bi('Current Fare', 'السعر الحالي'), value: '1,125 SAR', mono: true, changeType: 'added' },
      { field: bi('Guest Reference', 'مرجع النزيل'), value: refIqama, mono: true, changeType: 'modified' },
    ],
    custody: makeCustody('airlock.travel.drift_block', 'htl-882', [refIqama], {
      id: demo.id,
      flightCode: demo.flightCode,
      initialFareSar: demo.initialFareSar,
      driftedFareSar: demo.driftedFareSar,
      guestRef: refIqama,
    }),
  };
}

function buildPartialRewindAction(consoleHost, demo) {
  const refId = consoleHost.vault.tokenize(demo.subjectNationalId, 'national_id', consoleHost.tenantId);
  const refTin = consoleHost.vault.tokenize(demo.zatcaTin, 'zatca_tin', consoleHost.tenantId);
  return {
    id: demo.id,
    policyGroup: 'rewind-drift',
    navViews: ['queue', 'rewind', 'receipts'],
    status: 'failed_undo',
    amountDisplay: demo.amountDisplay,
    amountSar: demo.amountSar,
    timeUtc: '09:22:45Z',
    reviewKind: 'partial_rewind',
    risk: 'high',
    reversible: true,
    minRole: 'team',
    transactionId: demo.transactionId,
    title: bi('Partial Trip Rollback Needs Resume', 'تراجع جزئي عن رحلة يحتاج إلى استئناف'),
    policyLabel: bi('UNDO_FAILED · HTTP 500 · Resume Ready', '{{UNDO_FAILED}} · {{HTTP 500}} · جاهز للاستئناف'),
    pdplTag: bi('PDPL Art. 29 · Masked', 'المادة 29 · مقنّع'),
    errorBanner: bi(
      'Hotel cancel returned HTTP 500 while unwinding in reverse order. Expense void succeeded; run --resume to finish safely.',
      'أرجع إلغاء الفندق الخطأ {{HTTP 500}} أثناء التراجع بالترتيب العكسي. تم إلغاء المصروف؛ استخدم {{--resume}} لإكمال التراجع بأمان.',
    ),
    cliHint: `j-airlock rewind --resume ${demo.transactionId}`,
    lifoSteps: [
      { id: 'step_3_expense', state: 'undone', title: bi('Void expense claim', 'إلغاء مطالبة المصروف'), detail: bi('Undone', 'تم التراجع') },
      { id: 'step_2_hotel', state: 'failed', title: bi('Cancel hotel room', 'إلغاء غرفة الفندق'), detail: bi('HTTP 500 · Retry ready', '{{HTTP 500}} · جاهز لإعادة المحاولة') },
      { id: 'step_1_flight', state: 'pending', title: bi('Release flight hold', 'إلغاء حجز الرحلة'), detail: bi('Waiting for step 2', 'بانتظار الخطوة 2') },
    ],
    custody: makeCustody('airlock.ledger.rewind.partial', 'trv-198', [refId, refTin], {
      id: demo.id,
      transactionId: demo.transactionId,
      faultHttpStatus: demo.faultHttpStatus,
      travelerRef: refId,
      taxRef: refTin,
    }),
    onResume: async () => undefined,
  };
}

export function createTravelDemoSeeder(opts = {}) {
  const scenarios = opts.scenarios ?? [];
  return async function seedDemoHost(consoleHost) {
    const builders = {
      '#TRV-204': buildTravelApprovalAction,
      '#HTL-882': buildFareDriftAction,
      '#TRV-198': buildPartialRewindAction,
    };
    for (const demo of scenarios) {
      const builder = builders[demo.id];
      if (!builder) continue;
      await consoleHost.registerPendingAction(builder(consoleHost, demo));
    }
  };
}
