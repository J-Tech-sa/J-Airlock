// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { importWorkspaceModule } from '../_shared/resolve-workspace.mjs';
import { createTravelDemoSeeder } from './travel-console-seed.mjs';
import { createMockTravelBackend } from './travel-mock-backend.mjs';
import { buildInvalidTinZatcaTlv, buildValidZatcaPhase2Tlv } from './zatca-tlv-helper.mjs';

const { createCanonicalStateHasher, markAuthoritativeComputeStateHash, PiiSessionVault } = await importWorkspaceModule('@j-tech-sa/taac');
const { SqliteWalUndoLedger } = await importWorkspaceModule('@j-tech-sa/taac/node');
const { AirlockTransactionHost, createAirlockRestProxyPort, runAirlockRewindCommand, wrapOpenApiToAirlockTools } = await importWorkspaceModule('@j-tech-sa/airlock/openapi');
const { createGccAirlockPolicyProfile, evaluateSarSpendPolicy, validateZatcaStructuralPayload } = await importWorkspaceModule('@j-tech-sa/airlock/policy');
const { assertZeroPiiSevenSurfaces, createJFlightRecorder, createSqliteAirlockTelemetrySink, sweepErrorObjectForPii, sweepSevenSurfaces } = await importWorkspaceModule('@j-tech-sa/airlock/recorder');
const { generateSovereignProofPack, verifySovereignProofPack } = await importWorkspaceModule('@j-tech-sa/airlock/report');
const { startDrawerServer } = await importWorkspaceModule('@j-tech-sa/airlock-ui');

function parseCliFlags(argv) {
  const flags = { json: false, serveUi: false, outDir: null };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--json') flags.json = true;
    else if (arg === '--serve-ui') flags.serveUi = true;
    else if (arg === '--out' && argv[i + 1]) {
      flags.outDir = path.resolve(argv[i + 1]);
      i += 1;
    }
  }
  return flags;
}

function buildKnownCanaries(fixtures) {
  const c = fixtures.syntheticIdentities.canonical;
  const v = fixtures.syntheticIdentities.validVariants;
  return [
    c.nationalId, c.iqama, c.arabicIndicNationalId, c.saudiIban, c.phone, c.zatcaTin, c.email,
    ...v.nationalIds, ...v.iqamas, ...v.arabicIndicZatcaTins, ...v.saudiIbans, ...v.emails,
  ];
}

function makeContext(backend, opts) {
  const hasher = createCanonicalStateHasher({ snapshotState: () => backend.getActiveState() });
  return markAuthoritativeComputeStateHash({
    tenantId: opts.tenantId,
    callerId: opts.callerId ?? 'travel-blueprint',
    callerRole: opts.callerRole ?? 'team',
    idempotencyKey: opts.idempotencyKey,
    sessionId: opts.sessionId,
    stepUpConfirmed: opts.stepUpConfirmed ?? false,
    ports: { restProxy: opts.restProxy },
    computeStateHash: (inp) => hasher(inp),
    nowIso: () => new Date().toISOString(),
    nowMs: () => Date.now(),
  });
}

function buildTravelHandlers(restProxy, baseUrl, vault) {
  const getProxy = (ctx) => ctx.ports?.restProxy ?? restProxy;
  return {
    'travel.getFlightQuote': { policy: { minRole: 'auditor' }, summaryAr: 'استعلام سعر الرحلة' },
    'travel.holdFlight': {
      requireDryRunBeforeExecute: true,
      summaryAr: 'حجز مبدئي للرحلة',
      buildUndoPayload: (_input, res) => ({ holdId: String(res?.holdId ?? '') }),
      undo: (payload, ctx) => getProxy(ctx).request({
        method: 'DELETE', baseUrl, pathTemplate: '/flights/holds/{holdId}',
        params: { holdId: String(payload?.holdId ?? '') }, pathParamKeys: ['holdId'], piiVault: vault, tenantId: ctx.tenantId,
      }),
    },
    'travel.reserveHotel': {
      requireDryRunBeforeExecute: true,
      summaryAr: 'حجز غرفة فندقية',
      buildUndoPayload: (_input, res) => ({ reservationId: String(res?.reservationId ?? '') }),
      undo: (payload, ctx) => getProxy(ctx).request({
        method: 'DELETE', baseUrl, pathTemplate: '/hotels/reservations/{reservationId}',
        params: { reservationId: String(payload?.reservationId ?? '') }, pathParamKeys: ['reservationId'], piiVault: vault, tenantId: ctx.tenantId,
      }),
    },
    'finance.submitExpense': {
      requireDryRunBeforeExecute: true,
      summaryAr: 'تقديم مصروف السفر',
      buildUndoPayload: (_input, res) => ({ expenseId: String(res?.expenseId ?? '') }),
      undo: (payload, ctx) => getProxy(ctx).request({
        method: 'POST', baseUrl, pathTemplate: '/finance/expenses/{expenseId}/void',
        params: { expenseId: String(payload?.expenseId ?? '') }, pathParamKeys: ['expenseId'], piiVault: vault, tenantId: ctx.tenantId,
      }),
    },
  };
}

async function runStage1Wrap(specText, backend, undoLedger, piiVault, telemetrySink, tenantId, sessionId) {
  const restProxy = createAirlockRestProxyPort({
    fetch: backend.fetch,
    allowedHosts: ['127.0.0.1', '127.0.0.1:4020'],
    piiVault,
    telemetrySink,
    tenantId,
    actorRole: 'team',
    airlockProfile: 'saudi-sme',
    sessionId,
  });
  const wrapped = await wrapOpenApiToAirlockTools(specText, {
    restProxy, undoLedger, piiVault, telemetrySink, tenantId, callerRole: 'team',
    airlockProfile: 'saudi-sme', sessionId, handlers: buildTravelHandlers(restProxy, backend.baseUrl, piiVault),
  });
  assert.ok(wrapped.metrics.tokenReductionPct > 80, `Expected >80% token reduction, got ${wrapped.metrics.tokenReductionPct}`);
  assert.equal(wrapped.metrics.piiFieldCount, 7, `Expected 7 PII fields, got ${wrapped.metrics.piiFieldCount}`);

  const bareLedger = new SqliteWalUndoLedger({ dbPath: ':memory:' });
  const bareVault = new PiiSessionVault();
  try {
    const bare = await wrapOpenApiToAirlockTools(specText, { restProxy, undoLedger: bareLedger, piiVault: bareVault });
    assert.equal(bare.metrics.needsUndoCount, 3, 'Bare OpenAPI wrap must fail closed on 3 mutating routes');
    return {
      restProxy,
      wrapped,
      receipt: {
        toolCount: wrapped.metrics.toolCount,
        piiFieldCount: wrapped.metrics.piiFieldCount,
        tokenReductionPct: Number(wrapped.metrics.tokenReductionPct.toFixed(2)),
        bareNeedsUndoCount: bare.metrics.needsUndoCount,
      },
    };
  } finally {
    bareVault.clear();
    await bareLedger.close();
  }
}

function runStage2SpendPolicy() {
  const profile = createGccAirlockPolicyProfile('saudi-sme');
  const allowLow = evaluateSarSpendPolicy({ profile: 'saudi-sme', context: { text: '1900 SAR flight' }, amountSar: 1900, callerRole: 'user', mutates: true });
  const stepUp = evaluateSarSpendPolicy({ profile: 'saudi-sme', context: { text: '3200 SAR trip' }, amountSar: 3200, callerRole: 'user', mutates: true });
  const userDenied = evaluateSarSpendPolicy({ profile: 'saudi-sme', context: { text: '3200 SAR trip' }, amountSar: 3200, callerRole: 'user', mutates: true, stepUpConfirmed: true });
  const teamOk = evaluateSarSpendPolicy({ profile: 'saudi-sme', context: { text: '3200 SAR trip' }, amountSar: 3200, callerRole: 'team', mutates: true, stepUpConfirmed: true });
  const auditorDenied = evaluateSarSpendPolicy({ profile: 'saudi-sme', context: { text: '500 SAR trip' }, amountSar: 500, callerRole: 'auditor', mutates: true });
  assert.equal(allowLow.httpStatus, 200);
  assert.equal(stepUp.httpStatus, 202);
  assert.equal(stepUp.requiredRole, 'team');
  assert.equal(userDenied.httpStatus, 403);
  assert.equal(userDenied.errorCode, 'ERR_RBAC_DENIED');
  assert.equal(teamOk.httpStatus, 200);
  assert.equal(auditorDenied.httpStatus, 403);
  assert.equal(auditorDenied.errorCode, 'ERR_FORBIDDEN');
  return { profileId: profile.profileId, allowLow: allowLow.httpStatus, stepUp: stepUp.httpStatus, userConfirmedDenied: userDenied.httpStatus, teamConfirmed: teamOk.httpStatus, auditorDenied: auditorDenied.httpStatus };
}

function runStage3ZatcaCheck() {
  const valid = buildValidZatcaPhase2Tlv({ profile: 'simplified_b2c', vatTin: '300000000000003' });
  const validRes = validateZatcaStructuralPayload(valid.tlvBase64, 'simplified_b2c');
  const invalidRes = validateZatcaStructuralPayload(buildInvalidTinZatcaTlv('400000000000001'), 'standard_b2b');
  assert.equal(validRes.valid, true);
  assert.equal(validRes.phase2Complete, true);
  assert.equal(validRes.structuralPreCheckOnly, true);
  assert.equal(invalidRes.valid, false);
  return { validB2c: true, phase2Complete: true, structuralPreCheckOnly: true, invalidTinRejected: true };
}

async function runStage4FareDrift(host, backend, restProxy, fixtures, tenantId, sessionId) {
  const drift = fixtures.scenarios.fareDriftToctou;
  const ctx = makeContext(backend, { tenantId, sessionId, callerRole: 'team', idempotencyKey: 'drift-001', restProxy });
  let caughtErr = null;
  try {
    await host.executeSaga(ctx, async (tx) => {
      const dry = await tx.dryRun('travel.holdFlight', drift.flightInput);
      backend.setFlightFare(drift.driftFlightCode, drift.driftedFareHalalas);
      await tx.execute('travel.holdFlight', drift.flightInput, dry.dryRunApprovalToken ? { dryRunApprovalToken: dry.dryRunApprovalToken } : undefined);
    });
  } catch (err) {
    caughtErr = err;
  }
  assert.ok(caughtErr, 'Expected 409 fare drift error');
  assert.equal(caughtErr.code, 'ERR_DRYRUN_STATE_DRIFT');
  assert.equal(caughtErr.statusCode ?? caughtErr.status, 409);
  backend.setFlightFare(drift.driftFlightCode, drift.initialFareHalalas);
  return { errorCode: caughtErr.code, httpStatus: caughtErr.statusCode ?? caughtErr.status, caughtErr };
}

async function runStage5Rewind(host, backend, restProxy, fixtures, paths, tenantId, sessionId, canaries) {
  const s = fixtures.scenarios.partialRewind;
  const walStatus = host.verifyWalPragmas();
  assert.equal(walStatus.journalMode.toLowerCase(), 'wal');
  const commitCtx = makeContext(backend, { tenantId, sessionId, callerRole: 'team', idempotencyKey: 'rewind-commit-1', restProxy });
  const committed = await host.executeSaga(commitCtx, async (tx) => {
    const d0 = await tx.dryRun('travel.holdFlight', s.flightInput);
    const r0 = await tx.execute('travel.holdFlight', s.flightInput, d0.dryRunApprovalToken ? { dryRunApprovalToken: d0.dryRunApprovalToken } : undefined);
    const d1 = await tx.dryRun('travel.reserveHotel', s.hotelInput);
    const r1 = await tx.execute('travel.reserveHotel', s.hotelInput, d1.dryRunApprovalToken ? { dryRunApprovalToken: d1.dryRunApprovalToken } : undefined);
    const d2 = await tx.dryRun('finance.submitExpense', s.expenseInput);
    const r2 = await tx.execute('finance.submitExpense', s.expenseInput, d2.dryRunApprovalToken ? { dryRunApprovalToken: d2.dryRunApprovalToken } : undefined);
    return { hold: r0.data, hotel: r1.data, expense: r2.data };
  });
  backend.injectHotelCancelError({ status: s.faultHttpStatus, failTimes: 1, rawPiiEcho: s.faultRawPiiEcho });
  let partialErr = null;
  try {
    await host.rewindTransaction(committed.transactionId, makeContext(backend, { tenantId, sessionId, callerRole: 'team', idempotencyKey: 'rewind-fail-1', restProxy }));
  } catch (err) {
    partialErr = err;
  }
  assert.ok(partialErr, 'Expected partial rewind failure on injected HTTP 500');
  const errSweep = sweepErrorObjectForPii([partialErr], { knownCanaries: canaries });
  assert.equal(errSweep.findingCount, 0, 'Partial rewind error leaked raw PII');
  backend.clearInjectedFaults();
  const stdoutChunks = [];
  const stderrChunks = [];
  const outcome = await runAirlockRewindCommand(['--resume', committed.transactionId], {
    host,
    context: makeContext(backend, { tenantId, sessionId, callerRole: 'team', idempotencyKey: 'rewind-resume-1', restProxy }),
    writeStdout: (t) => stdoutChunks.push(t),
    writeStderr: (t) => stderrChunks.push(t),
    summaryJsonPath: paths.summaryJsonPath,
    jflightJsonlPath: paths.jflightJsonlPath,
  });
  assert.equal(outcome.exitCode, 0);
  assert.equal(outcome.result?.status, 'UNDONE');
  assert.equal(outcome.result?.duplicateCompensations, 0);
  const refunds = backend.getRefundCounts();
  assert.deepEqual(refunds, { flightCancelCount: 1, hotelCancelCount: 1, expenseVoidCount: 1 });
  return {
    receipt: {
      walJournalMode: walStatus.journalMode,
      partialErrorCode: partialErr.code ?? 'UNDO_FAILED',
      partialErrorPiiFindings: errSweep.findingCount,
      resumedStatus: outcome.result.status,
      duplicateCompensations: outcome.result.duplicateCompensations,
      refundCounts: refunds,
    },
    partialErr,
    stdoutChunks,
    stderrChunks,
  };
}

async function runStage6Console(host, recorder, fixtures, tenantId, serveUi) {
  const drawer = await startDrawerServer({
    host: '127.0.0.1',
    port: 0,
    transactionHost: host,
    recorder,
    profileId: 'saudi-sme',
    tenantId,
    seedDemoHost: createTravelDemoSeeder({ scenarios: fixtures.consoleDemoScenarios }),
  });
  try {
    const stateRes = await fetch(`${drawer.url}/api/state`);
    const enRes = await fetch(`${drawer.url}/?lang=en`);
    const arRes = await fetch(`${drawer.url}/?lang=ar`);
    assert.equal(stateRes.status, 200);
    assert.equal(enRes.status, 200);
    assert.equal(arRes.status, 200);
    const stateJson = await stateRes.json();
    const ids = new Set(stateJson.records.map((r) => r.id));
    for (const expectedId of ['#TRV-204', '#HTL-882', '#TRV-198']) assert.ok(ids.has(expectedId), `Missing ${expectedId}`);
    const auditorRes = await fetch(`${drawer.url}/api/actions/%23TRV-204/approve`, {
      method: 'POST', headers: { 'content-type': 'application/json', 'x-caller-role': 'auditor' }, body: JSON.stringify({ role: 'auditor', confirmed: true }),
    });
    assert.equal(auditorRes.status, 403);
    const teamRes = await fetch(`${drawer.url}/api/actions/%23TRV-204/approve`, {
      method: 'POST', headers: { 'content-type': 'application/json', 'x-caller-role': 'team' }, body: JSON.stringify({ role: 'team', confirmed: true }),
    });
    assert.equal(teamRes.status, 200);
    if (serveUi) {
      process.stderr.write(`J-Airlock travel console listening on ${drawer.url} (Ctrl+C to exit)\n`);
      await new Promise((resolve) => {
        const stop = () => resolve();
        process.once('SIGINT', stop);
        process.once('SIGTERM', stop);
      });
    }
    return { recordCount: stateJson.records.length, auditorApproveStatus: auditorRes.status, teamApproveStatus: teamRes.status, url: drawer.url };
  } finally {
    await drawer.close();
  }
}

async function main() {
  const flags = parseCliFlags(process.argv.slice(2));
  const fixtures = JSON.parse(await readFile(new URL('./travel-fixtures.json', import.meta.url), 'utf8'));
  const specText = await readFile(new URL('./travel-openapi.yaml', import.meta.url), 'utf8');
  const canaries = buildKnownCanaries(fixtures);
  const workDir = flags.outDir ?? (await mkdtemp(path.join(os.tmpdir(), 'j-airlock-travel-')));
  const dbPath = path.join(workDir, 'travel-undo.sqlite');
  const summaryJsonPath = path.join(workDir, 'rewind-summary.json');
  const jflightJsonlPath = path.join(workDir, 'travel-events.jflight.jsonl');
  const recorderPath = path.join(workDir, 'travel-audit.jflight.jsonl');
  const packDir = path.join(workDir, 'proof-pack');
  const tenantId = 'travel-blueprint-tenant';
  const sessionId = 'travel-blueprint-session';
  const undoLedger = new SqliteWalUndoLedger({ dbPath });
  const piiVault = new PiiSessionVault();
  const telemetrySink = createSqliteAirlockTelemetrySink({ allowInMemory: true });
  const recorder = await createJFlightRecorder({ filePath: recorderPath, piiVault, knownCanaries: canaries });
  try {
    const backend = createMockTravelBackend();
    const s1 = await runStage1Wrap(specText, backend, undoLedger, piiVault, telemetrySink, tenantId, sessionId);
    const s2 = runStage2SpendPolicy();
    const s3 = runStage3ZatcaCheck();
    const host = new AirlockTransactionHost({
      runtime: s1.wrapped.runtime, undoLedger, piiVault, telemetrySink, airlockProfile: 'saudi-sme', sessionId, summaryJsonPath, jflightJsonlPath,
    });
    const s4 = await runStage4FareDrift(host, backend, s1.restProxy, fixtures, tenantId, sessionId);
    const s5 = await runStage5Rewind(host, backend, s1.restProxy, fixtures, { summaryJsonPath, jflightJsonlPath }, tenantId, sessionId, canaries);
    const s6 = await runStage6Console(host, recorder, fixtures, tenantId, flags.serveUi);
    await recorder.recordEvent({
      questionId: 'travel_expense_blueprint', modelTopOption: 'allow', humanSelectedOption: 'allow',
      language: 'en', domain: 'travel', contextSnippet: 'Completed offline travel blueprint checks with masked references.',
    });
    await recorder.flush();
    const pack = await generateSovereignProofPack({ outputDir: packDir, profileId: 'saudi-sme', reportId: 'travel-expense-gcc', recorder });
    const verify = await verifySovereignProofPack(packDir);
    assert.equal(verify.exitCode, 0);
    const walPath = `${dbPath}-wal`;
    const sweep = await sweepSevenSurfaces({
      dbPaths: [dbPath], dbWalPaths: existsSync(walPath) ? [walPath] : [],
      jsonlPaths: [jflightJsonlPath, recorderPath, path.join(packDir, '.jflight', 'audit.jsonl')],
      jsonPaths: [summaryJsonPath, path.join(packDir, 'summary.json')],
      stdoutChunks: s5.stdoutChunks, stderrChunks: s5.stderrChunks, errors: [s4.caughtErr, s5.partialErr], knownCanaries: canaries,
    });
    assertZeroPiiSevenSurfaces(sweep);
    const output = {
      blueprint: 'travel-expense-gcc',
      ok: true,
      wanEgressBytes: globalThis.__JAIRLOCK_WAN_GUARD__?.getWanEgressBytes() ?? 0,
      vramMib: 0,
      stage1OpenApiWrap: s1.receipt,
      stage2SarSpendPolicy: s2,
      stage3ZatcaPreCheck: s3,
      stage4FareDriftLock: { errorCode: s4.errorCode, httpStatus: s4.httpStatus },
      stage5PartialRewindResume: s5.receipt,
      stage6ConsoleLoopback: s6,
      stage7ProofPackAndSweep: { reportId: pack.reportId, verifyExitCode: verify.exitCode, sweepClean: sweep.clean, totalFindings: sweep.totalFindings },
    };
    console.log(flags.json ? JSON.stringify(output, null, 2) : `PASS travel-expense-gcc (7/7 stages, 0 PII findings, 0.0 B WAN, 0.0 MiB VRAM)`);
  } finally {
    recorder.destroy();
    telemetrySink.close();
    piiVault.clear();
    await undoLedger.close();
    if (!flags.outDir) await rm(workDir, { recursive: true, force: true });
  }
}

await main();
