// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { generateTraceId, isValidTraceId, parseTraceparent, resolveTraceContext } from '@j-tech-sa/taac';
import {
  AIRLOCK_ERROR_CODES,
  AirlockError,
  NDMO_DATA_CLASSIFICATIONS,
  NdmoClassificationDeniedError,
} from '../../schema/index.js';
import {
  PROFILE_NDMO_POLICIES,
  assertNdmoEgressPolicy,
  createAirlockRiskGateHost,
  createGccAirlockPolicyProfile,
  createNdmoClassificationRule,
  parseNdmoClassification,
  resolveNdmoGovernancePolicy,
  validateNdmoRetentionDays,
} from '../index.js';
import {
  createDoor1EgressAirlock,
  isNonBypassFailoverError,
  routeLocalFirstWithFailover,
} from '../../egress/index.js';
import {
  InMemoryAirlockTelemetrySink,
  buildJFlightOcsfRecord,
  computeJFlightRecordSha256,
  exportAirlockSigmaPack,
  verifyJFlightRecordBinding,
} from '../../recorder/index.js';
import {
  generateSovereignProofPack,
  verifySovereignProofPack,
} from '../../report/index.js';

const JARGON_RE = /\b(?:AST|DAG|WAL|HMAC|TOCTOU|SQLite)\b/;

test('NDMO policy covers all 4 tiers, internal vs external, unlabeled fail-closed, and retention bounds', () => {
  assert.deepEqual([...NDMO_DATA_CLASSIFICATIONS], ['public', 'restricted', 'confidential', 'top_secret']);
  assert.equal(PROFILE_NDMO_POLICIES['saudi-sme'].maxExternalClassification, 'public');
  assert.equal(PROFILE_NDMO_POLICIES['gcc-enterprise'].allowExternalForUnlabeled, true);
  assert.equal(PROFILE_NDMO_POLICIES['strict-airgap'].maxExternalClassification, 'public');

  assert.equal(parseNdmoClassification(undefined), undefined);
  assert.equal(parseNdmoClassification('  RESTRICTED  '), 'restricted');
  assert.throws(() => parseNdmoClassification('secret'), /ERR_INVALID_NDMO_CLASSIFICATION/);
  assert.throws(() => parseNdmoClassification('   '), /ERR_INVALID_NDMO_CLASSIFICATION/);

  assert.equal(validateNdmoRetentionDays(undefined), undefined);
  assert.equal(validateNdmoRetentionDays(0), 0);
  assert.equal(validateNdmoRetentionDays(36500), 36500);
  for (const invalid of [-1, 36501, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
    assert.throws(() => validateNdmoRetentionDays(invalid), /ERR_INVALID_NDMO_RETENTION_DAYS/);
  }

  for (const tier of NDMO_DATA_CLASSIFICATIONS) {
    const internal = assertNdmoEgressPolicy({
      classification: tier,
      retentionDays: 90,
      boundaryContext: 'internal_onprem',
      policy: { maxExternalClassification: 'public', allowExternalForUnlabeled: false },
    });
    assert.equal(internal.allowed, true);
    assert.equal(internal.classification, tier);
    assert.equal(internal.retentionDays, 90);
  }

  const publicExt = assertNdmoEgressPolicy({
    classification: 'public',
    boundaryContext: 'external_egress',
    policy: { maxExternalClassification: 'public', allowExternalForUnlabeled: false, defaultRetentionDays: 30 },
  });
  assert.equal(publicExt.retentionDays, 30);

  for (const blocked of ['restricted', 'confidential', 'top_secret'] as const) {
    assert.throws(
      () => assertNdmoEgressPolicy({ classification: blocked, retentionDays: 180, boundaryContext: 'external_egress' }),
      (err: unknown) =>
        err instanceof NdmoClassificationDeniedError &&
        err.code === AIRLOCK_ERROR_CODES.NDMO_CLASSIFICATION_DENIED &&
        err.status === 403 &&
        err.classification === blocked &&
        err.maxAllowedExternalClassification === 'public' &&
        err.details?.['retentionDays'] === 180 &&
        err.details?.['wanEgressBytes'] === 0,
    );
  }

  assert.throws(
    () =>
      assertNdmoEgressPolicy({
        boundaryContext: 'external_egress',
        policy: { maxExternalClassification: 'restricted', allowExternalForUnlabeled: false },
      }),
    (err: unknown) =>
      err instanceof NdmoClassificationDeniedError &&
      err.classification === 'unlabeled' &&
      err.maxAllowedExternalClassification === 'restricted',
  );

  const policy = resolveNdmoGovernancePolicy('gcc-enterprise', {
    maxExternalClassification: 'restricted',
    defaultRetentionDays: 60,
  });
  assert.equal(policy.maxExternalClassification, 'restricted');
  assert.equal(policy.defaultRetentionDays, 60);
});

test('Door 1 enforces 403 ERR_NDMO_CLASSIFICATION_DENIED before vault scrubbing and before 503 disabled', async () => {
  const airlock = createDoor1EgressAirlock({
    config: { profile: 'gcc-enterprise', ndmoPolicy: { maxExternalClassification: 'public', allowExternalForUnlabeled: false } },
  });
  try {
    let scrubCalls = 0;
    const origScrubPayload = airlock.privacyStack.scrubOutboundPayload.bind(airlock.privacyStack);
    const origScrubText = airlock.privacyStack.scrubOutboundText.bind(airlock.privacyStack);
    airlock.privacyStack.scrubOutboundPayload = async (...args) => {
      scrubCalls += 1;
      return origScrubPayload(...args);
    };
    airlock.privacyStack.scrubOutboundText = async (...args) => {
      scrubCalls += 1;
      return origScrubText(...args);
    };

    // Door 1 default OFF -> 403 NDMO must beat 503 ERR_AIRLOCK_EGRESS_DISABLED on invoke, stream, and invokeMcpRelay
    await assert.rejects(
      () => airlock.invoke({ runtime: 'openai', prompt: 'Synthetic ref 1099000001', ndmoClassification: 'confidential' }),
      (err: unknown) => err instanceof NdmoClassificationDeniedError && err.status === 403,
    );
    await assert.rejects(
      async () => {
        for await (const _chunk of airlock.stream({
          request: { runtime: 'openai', prompt: 'Synthetic ref 1099000001', ndmoClassification: 'top_secret' },
        })) {
          // drain
        }
      },
      (err: unknown) => err instanceof NdmoClassificationDeniedError && err.status === 403,
    );
    await assert.rejects(
      () =>
        airlock.invokeMcpRelay({
          action: 'list_tools',
          endpoint: 'https://mcp.example.invalid/rpc',
          ndmoClassification: 'restricted',
        }),
      (err: unknown) => err instanceof NdmoClassificationDeniedError && err.status === 403,
    );
    assert.equal(scrubCalls, 0, '403 NDMO deny must execute before privacy vault minting/scrubbing');

    // Unlabeled denied when allowExternalForUnlabeled: false
    await assert.rejects(
      () => airlock.invoke({ runtime: 'openai', prompt: 'Unlabeled request' }),
      (err: unknown) => err instanceof NdmoClassificationDeniedError && err.classification === 'unlabeled',
    );

    // Non-bypass failover check on 403
    const deniedErr = new NdmoClassificationDeniedError('blocked', 'confidential', 'public');
    assert.equal(isNonBypassFailoverError(deniedErr), true);
    let localCalled = false;
    await assert.rejects(
      () =>
        routeLocalFirstWithFailover({
          toggleStore: airlock.toggleStore,
          request: { runtime: 'openai', prompt: 'test', ndmoClassification: 'confidential' },
          localTrunkFn: async () => {
            localCalled = true;
            throw new Error('should not be called');
          },
        }),
      (err: unknown) => err instanceof NdmoClassificationDeniedError && err.status === 403,
    );
    assert.equal(localCalled, false);

    // Public label passes policy and reaches 503 disabled
    await assert.rejects(
      () => airlock.invoke({ runtime: 'openai', prompt: 'Public request', ndmoClassification: 'public' }),
      (err: unknown) => err instanceof AirlockError && err.code === AIRLOCK_ERROR_CODES.EGRESS_DISABLED && err.status === 503,
    );

    // Deny telemetry captured with valid unmapped attrs and zero PII
    const events = airlock.sigmaEvaluator.listEvents();
    assert.ok(events.length >= 4);
    assert.ok(events.some((e) => e.event.error_code === AIRLOCK_ERROR_CODES.NDMO_CLASSIFICATION_DENIED));
  } finally {
    await airlock.close();
  }
});

test('AirlockRiskGateHost integrates NDMO Layer 0 rule without breaking default unlabeled flows', async () => {
  const defaultProfile = createGccAirlockPolicyProfile('saudi-sme');
  assert.ok(defaultProfile.ruleIds.includes('airlock_ndmo_classification_saudi-sme'));
  assert.equal(defaultProfile.ndmoPolicy.maxExternalClassification, 'public');

  const rule = createNdmoClassificationRule({
    profileId: 'gcc-enterprise',
    policy: { maxExternalClassification: 'restricted', allowExternalForUnlabeled: false },
  });
  const mkCtx = (metadata?: Record<string, string | number | boolean>) => ({
    questionId: 'policy_violation',
    question: { type: 'noul' as const, instructions: 'Should this request be denied?' },
    language: 'en' as const,
    optionKeys: ['yes', 'no'] as const,
    context: { text: 'synthetic request', ...(metadata !== undefined ? { metadata } : {}) },
  });

  assert.equal(rule.evaluate(mkCtx({ ndmoClassification: 'restricted', boundaryContext: 'external_egress' })), null);
  assert.equal(rule.evaluate(mkCtx({ ndmoClassification: 'top_secret', boundaryContext: 'internal_onprem' })), null);
  assert.ok(rule.evaluate(mkCtx({ ndmoClassification: 'confidential', boundaryContext: 'external_egress' })) !== null);
  assert.ok(rule.evaluate(mkCtx({ boundaryContext: 'external_egress' })) !== null);
  assert.ok(rule.evaluate(mkCtx({ retentionDays: -5 })) !== null);

  const host = createAirlockRiskGateHost(
    createGccAirlockPolicyProfile('saudi-sme', {
      ndmoPolicy: { maxExternalClassification: 'public', allowExternalForUnlabeled: true },
    }),
  );
  const res = await host.evaluate({
    request: {
      questions: {
        policy_violation: { type: 'noul', instructions: 'Should this request be denied?' },
      },
      context: {
        text: 'synthetic payload',
        language: 'en',
        metadata: { ndmoClassification: 'confidential', boundaryContext: 'external_egress' },
      },
    },
  });
  assert.equal(res.gateDecision.action, 'deny');
  assert.equal(res.httpStatus, 403);
  assert.equal(res.verdictReceiptVerified, true);
  assert.equal(res.gateReceiptVerified, true);
});

test('ocsf-agent-v1 telemetry stamping and JFlightOcsfRecord ndmoGovernance hash binding', () => {
  const sink = new InMemoryAirlockTelemetrySink();
  const emitted = sink.emit({
    eventUid: 'ndmo-evt-1',
    sessionId: 'sess-ndmo',
    airlockDoor: 'door1_egress',
    ndmoClassification: 'restricted',
    retentionDays: 90,
  });
  assert.equal(emitted.event.unmapped?.['ndmo_classification'], 'restricted');
  assert.equal(emitted.event.unmapped?.['ndmo_retention_days'], '90');
  assert.throws(
    () => sink.emit({ sessionId: 'sess-ndmo', unmapped: { disallowed_ndmo_key: 'x' } }),
    /ERR_SIGMA_UNMAPPED_FIELD/,
  );

  const baseInput = {
    eventUid: 'evt-ndmo-jflight',
    timestampIso: '2026-12-23T12:00:00.000Z',
    envelopeChainId: 'chain-ndmo',
    envelopeSeq: 1,
    envelopeEntrySha256: 'a'.repeat(64),
    ocsfEvent: {
      event_uid: 'evt-ndmo-jflight',
      time: '2026-12-23T12:00:00.000Z',
      logsource_product: 'j-airlock',
      logsource_category: 'egress_airlock',
      session_id: 'sess-ndmo',
    },
    reversibilityReceipt: {
      tier: 'egress' as const,
      reversibility: 'not_applicable' as const,
      reversible: false as const,
      wanEgressBytes: 0,
    },
    privacyReceipt: {
      vaultMode: 'off' as const,
      tokensMinted: 0,
      rawBlockedCount: 0,
      categoriesDetected: [],
      placeholderIntegrity: 'not_applicable' as const,
      sessionWiped: true,
      zeroRawPiiVerified: true as const,
    },
  };

  // v1.0.0 backward-compatible hash when ndmoGovernance is omitted
  const legacyRec = buildJFlightOcsfRecord(baseInput);
  assert.equal(legacyRec.ndmoGovernance, undefined);
  assert.equal(
    legacyRec.recordSha256,
    computeJFlightRecordSha256({
      flightRecordVersion: 'jflight-v1',
      eventUid: baseInput.eventUid,
      timestampIso: baseInput.timestampIso,
      ocsfEvent: baseInput.ocsfEvent,
      reversibilityReceipt: baseInput.reversibilityReceipt,
      privacyReceipt: baseInput.privacyReceipt,
    }),
  );
  assert.equal(verifyJFlightRecordBinding(legacyRec).valid, true);

  const ndmoRec = buildJFlightOcsfRecord({
    ...baseInput,
    ndmoGovernance: { classification: 'restricted', retentionDays: 90 },
  });
  assert.notEqual(ndmoRec.recordSha256, legacyRec.recordSha256);
  assert.equal(verifyJFlightRecordBinding(ndmoRec).valid, true);

  // Tampering ndmoGovernance invalidates recordSha256
  const tampered = verifyJFlightRecordBinding({
    ...ndmoRec,
    ndmoGovernance: { classification: 'public', retentionDays: 90 },
  });
  assert.equal(tampered.valid, false);
});

test('Proof Pack stamps NDMO metadata cleanly (0 internal jargon, 0 backticks) and audit-verify handles v1.0.0 + malformed NDMO', async () => {
  const tmp = await mkdtemp(path.join(os.tmpdir(), 'airlock-ndmo-pp-'));
  try {
    const packDir = path.join(tmp, 'pack');
    await generateSovereignProofPack({
      outputDir: packDir,
      profileId: 'gcc-enterprise',
      reportId: 'NDMO-TEST-01',
      ndmoClassification: 'restricted',
      retentionDays: 90,
    });

    const summaryPath = path.join(packDir, 'summary.json');
    const summaryRaw = await readFile(summaryPath, 'utf8');
    const summaryObj = JSON.parse(summaryRaw) as Record<string, unknown>;
    assert.deepEqual(summaryObj['ndmoGovernance'], { classification: 'restricted', retentionDays: 90 });
    const ocsfSample = summaryObj['ocsfSample'] as { unmapped_attrs?: Record<string, string> };
    assert.equal(ocsfSample.unmapped_attrs?.['ndmo_classification'], 'restricted');
    assert.equal(ocsfSample.unmapped_attrs?.['ndmo_retention_days'], '90');

    const [md, enHtml, arHtml] = await Promise.all([
      readFile(path.join(packDir, 'summary.md'), 'utf8'),
      readFile(path.join(packDir, 'proof-pack.en.html'), 'utf8'),
      readFile(path.join(packDir, 'proof-pack.ar.html'), 'utf8'),
    ]);
    assert.match(md, /NDMO Classification/);
    assert.match(md, /90 days/);
    assert.equal(JARGON_RE.test(md), false);
    assert.match(enHtml, /NDMO Classification/);
    assert.match(enHtml, /<bdi dir="ltr" class="jt-mono">restricted<\/bdi>/);
    assert.match(enHtml, /90 days/);
    assert.equal(enHtml.includes('`'), false);
    assert.equal(JARGON_RE.test(enHtml), false);
    assert.match(arHtml, /تصنيف البيانات \(NDMO\)/);
    assert.match(arHtml, /90 يوماً/);
    assert.equal(arHtml.includes('`'), false);
    assert.equal(JARGON_RE.test(arHtml), false);

    const okRes = await verifySovereignProofPack(packDir);
    assert.equal(okRes.exitCode, 0);
    assert.equal(okRes.ok, true);

    // v1.0.0 backward compatibility: deleting ndmoGovernance passes with exitCode 0
    const legacySummary = { ...summaryObj };
    delete legacySummary['ndmoGovernance'];
    await writeFile(summaryPath, `${JSON.stringify(legacySummary, null, 2)}\n`, 'utf8');
    const legacyRes = await verifySovereignProofPack(packDir);
    assert.equal(legacyRes.exitCode, 0);
    assert.equal(legacyRes.ok, true);

    // Malformed ndmoGovernance entries return exitCode 1 with ERR_INVALID_NDMO_METADATA
    const badValues: readonly unknown[] = [
      {},
      { classification: 'secret' },
      { retentionDays: -1 },
      { retentionDays: 1.5 },
      { retentionDays: 36501 },
    ];
    for (const bad of badValues) {
      await writeFile(summaryPath, `${JSON.stringify({ ...summaryObj, ndmoGovernance: bad }, null, 2)}\n`, 'utf8');
      const badRes = await verifySovereignProofPack(packDir);
      assert.equal(badRes.exitCode, 1);
      assert.equal(badRes.ok, false);
      assert.ok(badRes.issues.some((iss) => iss.code === 'ERR_INVALID_NDMO_METADATA'));
    }

    const missingRes = await verifySovereignProofPack(path.join(tmp, 'does-not-exist'));
    assert.equal(missingRes.exitCode, 2);
  } finally {
    await rm(tmp, { recursive: true, force: true });
  }
});

test('J-Sigma v1.1.0 provenance fields and J-TaaC v0.7.0 W3C traceparent compatibility smoke', () => {
  const pack = exportAirlockSigmaPack({ dialects: ['sqlite', 'sentinel_kql'] });
  assert.equal(pack.passedCompilations, 56);
  for (const entry of pack.entries) {
    assert.match(entry.sourceSha256 ?? '', /^[0-9a-f]{64}$/);
    assert.ok(typeof entry.level === 'string' && entry.level.length > 0);
    assert.ok(Array.isArray(entry.tags));
    assert.equal(entry.schemaProfileId, 'ocsf-agent-v1');
  }

  const traceId = generateTraceId();
  assert.equal(isValidTraceId(traceId), true);
  const parsed = parseTraceparent(`00-${traceId}-00f067aa0ba902b7-01`);
  assert.ok(parsed !== undefined);
  assert.equal(parsed.traceId, traceId);
  assert.equal(parsed.parentId, '00f067aa0ba902b7');
  assert.equal(parseTraceparent('invalid-traceparent'), undefined);
  const ctx = resolveTraceContext([{ traceparent: `00-${traceId}-00f067aa0ba902b7-01` }]);
  assert.equal(ctx.traceId, traceId);
  assert.equal(ctx.parentSpanId, '00f067aa0ba902b7');
});
