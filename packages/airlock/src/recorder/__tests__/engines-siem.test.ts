// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { createRegistry, createRuntime } from '@j-tech-sa/taac';
import { extractSigmaErrorCode, type OcsfEventRecord } from '@j-tech-sa/sigma';
import {
  AIRLOCK_ERROR_CODES,
  AirlockError,
  OCSF_AGENT_SCHEMA_PROFILE,
  PdplUnmaskedPiiError,
  type AirlockSigmaRuleEntry,
} from '../../schema/index.js';
import {
  AIRLOCK_SIEM_DIALECTS,
  ALL_AIRLOCK_SIGMA_RULES,
  AirlockSigmaEvaluator,
  assertNoLogsourceCategoryCollisions,
  assertZeroRawPiiInRecord,
  computeCanonicalMatchesSha256,
  createExportSiemPackTool,
  createSqliteAirlockTelemetrySink,
  exportAirlockSigmaPack,
  generateSyntheticOcsfReplayEvents,
  getAirlockSigmaRuleByName,
  runDuckDbReplay,
  verifySqliteDuckDbParity,
} from '../index.js';

function makeTargeted28RuleFixture(): readonly OcsfEventRecord[] {
  const akiaValue = 'AKIA' + 'IOSFODNN7EXAMPLE';
  const baseEvents = generateSyntheticOcsfReplayEvents(28 * 20, { seed: 4242, batchTag: 'targeted28' });
  const alertRows: OcsfEventRecord[] = [];
  for (let i = 0; i < 28; i += 1) {
    const row = baseEvents[i * 20]!;
    if (i === 3) {
      // airlock-egress-004 direct regex trigger
      alertRows.push({
        ...row,
        tool_arguments_scrubbed: `{"awsKey":"${akiaValue}"}`,
        unmapped: { pii_vault_mode: 'mode1' },
      });
    } else if (i === 12) {
      // airlock-mcp-006 direct regex trigger
      alertRows.push({
        ...row,
        tool_id: 'http_fetch',
        tool_arguments_scrubbed: `{"token":"${akiaValue}"}`,
        unmapped: { airlock_tier: 'tier_a_mcp' },
      });
    } else {
      alertRows.push(row);
    }
  }
  return alertRows;
}

test('exportAirlockSigmaPack compiles 168/168 across 6 dialects, exposes J-TaaC tool, and fails closed on unmapped fields', async () => {
  assert.equal(ALL_AIRLOCK_SIGMA_RULES.length, 28);
  assert.equal(OCSF_AGENT_SCHEMA_PROFILE.columns.length, 99);
  assert.equal(OCSF_AGENT_SCHEMA_PROFILE.unmappedFieldAliases.size, 298);
  assert.equal(OCSF_AGENT_SCHEMA_PROFILE.allowArbitraryUnmappedKeys, false);
  assert.doesNotThrow(() => assertNoLogsourceCategoryCollisions(ALL_AIRLOCK_SIGMA_RULES));

  const packA = exportAirlockSigmaPack();
  const packB = exportAirlockSigmaPack();

  assert.equal(packA.schemaProfileId, 'ocsf-agent-v1');
  assert.equal(packA.totalRules, 28);
  assert.equal(packA.totalCompilations, 168);
  assert.equal(packA.passedCompilations, 168);
  assert.equal(packA.failedCompilations, 0);
  assert.equal(packA.regexWarningCount, 0);
  assert.equal(packA.dialects.length, 6);
  assert.match(packA.packSha256, /^[0-9a-f]{64}$/);
  assert.equal(packA.packSha256, packB.packSha256);

  for (const dialect of AIRLOCK_SIEM_DIALECTS) {
    const summary = packA.byDialect[dialect];
    assert.equal(summary.total, 28);
    assert.equal(summary.passed, 28);
    assert.equal(summary.failed, 0);
    assert.equal(summary.regexWarningCount, 0);
    for (const compiled of summary.rules) {
      assert.equal(compiled.valid, true);
      assert.match(compiled.sourceSha256 ?? '', /^[0-9a-f]{64}$/);
      assert.ok(typeof compiled.level === 'string' && compiled.level.length > 0);
      assert.ok(Array.isArray(compiled.tags));
      assert.equal(compiled.schemaProfileId, 'ocsf-agent-v1');
      if (dialect === 'opensearch_dsl') {
        assert.equal(typeof compiled.query, 'object');
        assert.notEqual(compiled.query, null);
      } else {
        assert.equal(typeof compiled.query, 'string');
        assert.ok((compiled.query as string).length > 0);
      }
    }
  }

  // J-TaaC defineTool + createRegistry (goldenTests) + createRuntime execution as auditor
  const exportTool = createExportSiemPackTool();
  const registry = await createRegistry([exportTool]);
  const runtime = createRuntime({ registry });
  const receipt = await runtime.execute(
    'airlock.sigma.exportSiemPack',
    {
      tenantId: 'tenant-siem',
      callerId: 'auditor-01',
      callerRole: 'auditor',
      idempotencyKey: 'export-siem-pack-1',
      computeStateHash: async () => 'state-hash-siem',
      nowIso: () => '2026-12-18T12:00:00.000Z',
      nowMs: () => 1797595200000,
      ports: {},
    },
    {},
  );
  assert.equal(receipt.data.totalCompilations, 168);
  assert.equal(receipt.data.passedCompilations, 168);
  assert.equal(receipt.data.packSha256, packA.packSha256);

  // Unmapped field negative guard
  const badRule: AirlockSigmaRuleEntry = {
    id: 'f1000099-9999-4000-9e00-000000000099',
    name: 'airlock-bad-unmapped',
    pack: 'pack_a_egress',
    category: 'egress_airlock',
    level: 'high',
    license: 'Apache-2.0',
    yaml: String.raw`title: Invalid Unmapped Field Rule
id: f1000099-9999-4000-9e00-000000000099
name: airlock-bad-unmapped
status: stable
license: Apache-2.0
logsource:
  product: j-airlock
  category: egress_airlock
detection:
  sel:
    unknown_unmapped_field: suspicious_value
  condition: sel
level: high`,
  };

  assert.throws(
    () => exportAirlockSigmaPack({ rules: [badRule], strict: true }),
    (err: unknown) => err instanceof AirlockError && err.code === AIRLOCK_ERROR_CODES.EXTERNAL_RUNTIME_FAILED,
  );
  const nonStrict = exportAirlockSigmaPack({ rules: [badRule], strict: false });
  assert.equal(nonStrict.failedCompilations, 6);
  assert.equal(nonStrict.passedCompilations, 0);
  for (const entry of nonStrict.entries) {
    assert.equal(entry.valid, false);
    assert.ok(entry.errors.some((e) => e.includes('ERR_SIGMA_UNMAPPED_FIELD')));
  }
});

test('AirlockSigmaEvaluator rejects raw PII, fires 9/9 spec smoke alerts and 2/2 direct AKIA triggers', () => {
  const evaluator = createSqliteAirlockTelemetrySink();
  try {
    assert.equal(evaluator.getRuleNames().length, 28);
    assert.equal(evaluator.getSchemaProfile().columns.length, 99);

    assert.throws(
      () =>
        evaluator.emit({
          sessionId: 'sess-pii-reject',
          airlockDoor: 'door1_egress',
          rawMessage: 'Saudi ID 1099000000',
        }),
      (err: unknown) => err instanceof PdplUnmaskedPiiError && err.code === AIRLOCK_ERROR_CODES.PDPL_UNMASKED_PII,
    );
    assert.equal(evaluator.countEngineEvents(), 0);

    // 4 events across all 4 categories triggering 9 canonical smoke rules
    evaluator.emit({
      eventUid: 'smoke-egress-1',
      sessionId: 'sess-smoke',
      airlockDoor: 'door1_egress',
      actorRole: 'user',
      errorCode: AIRLOCK_ERROR_CODES.PRC_EXTERNAL_DENIED,
      httpStatus: 403,
      action: 'deny',
      unmapped: { prc_block_reason: 'prc_host' },
    });
    evaluator.emit({
      eventUid: 'smoke-mcp-1',
      sessionId: 'sess-smoke',
      airlockDoor: 'door2_mcp',
      actorRole: 'team',
      toolId: 'shell.run',
      processName: 'sh',
      processCmdLine: 'ls /tmp && whoami',
      filePath: '../../etc/passwd',
      toolArgumentsScrubbed: '{"path":"../../etc/passwd"}',
    });
    evaluator.emit({
      eventUid: 'smoke-openapi-1',
      sessionId: 'sess-smoke',
      airlockDoor: 'door2_openapi',
      actorRole: 'user',
      toolId: 'finance.transfer',
      amountSarHalalas: 350_000,
      sessionSpendSarHalalas: 350_000,
      riyadhHourLocal: 22,
      sessionMutationCount: 6,
      loopRepeatCount: 4,
      unmapped: {
        gate_action: 'allow',
        tool_mutates: 'true',
        business_domain: 'finance',
        is_riyadh_business_hours: 'false',
        riyadh_day_of_week: 'fri',
      },
    });
    evaluator.emit({
      eventUid: 'smoke-policy-1',
      sessionId: 'sess-smoke',
      airlockDoor: 'policy_gate',
      actorRole: 'auditor',
      airlockProfile: 'gcc-enterprise',
      errorCode: AIRLOCK_ERROR_CODES.FORBIDDEN,
      unmapped: {
        tool_mutates: 'true',
        gate_action: 'deny',
        gate_reason_code: 'OOD_MANIFOLD_SHIFT',
        flight_integrity_status: 'tamper_detected',
        flight_sig_alg: 'ed25519',
      },
    });

    assert.equal(evaluator.countEvents(), 4);
    assert.equal(evaluator.countEngineEvents(), 4);

    const batch = evaluator.evaluateAll();
    const expectedNine = [
      'airlock-biz-001',
      'airlock-biz-002',
      'airlock-biz-003',
      'airlock-egress-001',
      'airlock-mcp-002',
      'airlock-mcp-003',
      'airlock-pol-003',
      'airlock-pol-005',
      'airlock-pol-007',
    ];
    for (const name of expectedNine) {
      assert.ok((batch.matchesByRuleName[name]?.length ?? 0) >= 1, `Expected rule ${name} to match`);
    }
    assert.deepEqual(batch.matchedRuleNames, expectedNine);
    assert.equal(batch.totalMatches, 9);
    assert.equal(batch.resultSha256, computeCanonicalMatchesSha256(batch.matchesByRuleId));

    const singleRule = evaluator.evaluateRuleByName('airlock-egress-001');
    assert.deepEqual(singleRule.matchedEventUids, ['smoke-egress-1']);

    evaluator.clear();
    assert.equal(evaluator.countEvents(), 0);
    assert.equal(evaluator.countEngineEvents(), 0);
  } finally {
    evaluator.close();
  }

  // 2/2 direct AKIA regex triggers via loadRawOcsfEvents(..., { skipSecretPatterns: true })
  const akiaValue = 'AKIA' + 'IOSFODNN7EXAMPLE';
  const akiaEval = new AirlockSigmaEvaluator({ allowInMemory: true });
  try {
    const akiaEvents: readonly OcsfEventRecord[] = [
      {
        event_uid: 'akia-egress-1',
        time: '2026-12-18T12:00:00.000Z',
        logsource_product: 'j-airlock',
        logsource_category: 'egress_airlock',
        class_uid: 4002,
        category_uid: 4,
        severity_id: 4,
        session_id: 'sess-akia',
        tenant_id: 'default',
        airlock_door: 'door1_egress',
        airlock_profile: 'saudi-sme',
        tool_arguments_scrubbed: `{"awsKey":"${akiaValue}"}`,
      },
      {
        event_uid: 'akia-mcp-1',
        time: '2026-12-18T12:00:01.000Z',
        logsource_product: 'j-airlock',
        logsource_category: 'mcp_airlock',
        class_uid: 6003,
        category_uid: 6,
        severity_id: 4,
        session_id: 'sess-akia',
        tenant_id: 'default',
        airlock_door: 'door2_mcp',
        airlock_profile: 'saudi-sme',
        tool_id: 'http_fetch',
        tool_arguments_scrubbed: `{"token":"${akiaValue}"}`,
      },
    ];

    assert.throws(
      () => akiaEval.loadRawOcsfEvents(akiaEvents),
      (err: unknown) => err instanceof PdplUnmaskedPiiError && err.code === AIRLOCK_ERROR_CODES.PDPL_UNMASKED_PII,
    );
    assert.equal(akiaEval.countEngineEvents(), 0);

    const loaded = akiaEval.loadRawOcsfEvents(akiaEvents, { skipSecretPatterns: true });
    assert.equal(loaded, 2);
    const akiaBatch = akiaEval.evaluateAll();
    assert.deepEqual(akiaBatch.matchesByRuleName['airlock-egress-004'], ['akia-egress-1']);
    assert.deepEqual(akiaBatch.matchesByRuleName['airlock-mcp-006'], ['akia-mcp-1']);
  } finally {
    akiaEval.close();
  }

  // Persistent dbPath refuses clear()
  const tempDir = mkdtempSync(path.join(tmpdir(), 'airlock-sigma-persist-'));
  try {
    const dbPath = path.join(tempDir, 'events.db');
    const persistent = new AirlockSigmaEvaluator({ dbPath, allowInMemory: false });
    try {
      assert.throws(
        () => persistent.clear(),
        (err: unknown) => err instanceof AirlockError && err.code === AIRLOCK_ERROR_CODES.FORBIDDEN,
      );
    } finally {
      persistent.close();
    }
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

test('targeted 28-rule fixture passes SQLite/DuckDB parity across all 28 rules including direct AKIA triggers', async () => {
  const targeted = makeTargeted28RuleFixture();
  assert.equal(targeted.length, 28);

  const parity = await verifySqliteDuckDbParity(targeted, { memoryLimit: '256MB' });
  assert.equal(parity.totalEvents, 28);
  assert.equal(parity.totalRules, 28);
  assert.equal(parity.parity, true);
  assert.equal(parity.sqliteSha256, parity.duckdbSha256);
  assert.deepEqual(parity.mismatchedRuleIds, []);

  for (const rule of ALL_AIRLOCK_SIGMA_RULES) {
    assert.ok((parity.sqliteMatchesByRuleId[rule.id]?.length ?? 0) >= 1, `SQLite missing match for ${rule.name}`);
    assert.ok((parity.duckdbMatchesByRuleId[rule.id]?.length ?? 0) >= 1, `DuckDB missing match for ${rule.name}`);
    assert.ok(getAirlockSigmaRuleByName(rule.name) !== undefined);
  }
});

test('100,000-row synthetic ocsf-agent-v1 DuckDB replay & SQLite parity pass with 0.0 B raw PII', async () => {
  const events = generateSyntheticOcsfReplayEvents(100_000, { seed: 20261218, batchTag: 'a2-replay' });
  assert.equal(events.length, 100_000);

  // Sample across benign and all 28 periodic alert slots to verify 0.0 B raw PDPL PII/secrets
  for (let i = 0; i < events.length; i += 20) {
    assertZeroRawPiiInRecord(events[i], { includeCorporateTin: true });
    if (i + 1 < events.length) {
      assertZeroRawPiiInRecord(events[i + 1], { includeCorporateTin: true });
    }
  }

  const replay = await runDuckDbReplay(events, { memoryLimit: '256MB' });
  assert.equal(replay.dialect, 'duckdb');
  assert.equal(replay.totalEvents, 100_000);
  assert.equal(replay.totalRules, 28);
  assert.equal(replay.matchedRuleNames.length, 28);
  assert.ok(replay.totalMatches > 0);
  assert.match(replay.resultSha256, /^[0-9a-f]{64}$/);

  const parity = await verifySqliteDuckDbParity(events, { memoryLimit: '256MB' });
  assert.equal(parity.totalEvents, 100_000);
  assert.equal(parity.totalRules, 28);
  assert.equal(parity.parity, true);
  assert.equal(parity.sqliteSha256, parity.duckdbSha256);
  assert.equal(parity.duckdbSha256, replay.resultSha256);
  assert.deepEqual(parity.mismatchedRuleIds, []);
});

test('runDuckDbReplay fails closed with ERR_SIGMA_DUCKDB_UNAVAILABLE when moduleLoader rejects', async () => {
  const tiny = generateSyntheticOcsfReplayEvents(4, { seed: 1, batchTag: 'failclosed' });
  await assert.rejects(
    () =>
      runDuckDbReplay(tiny, {
        moduleLoader: async () => {
          throw new Error('Simulated missing optional @duckdb/node-api');
        },
      }),
    (err: unknown) => extractSigmaErrorCode(err) === 'ERR_SIGMA_DUCKDB_UNAVAILABLE',
  );
});

test('ESM import of schema and recorder emits 0 B stderr (zero ExperimentalWarning: SQLite on import)', () => {
  const schemaUrl = new URL('../../schema/index.js', import.meta.url).href;
  const recorderUrl = new URL('../index.js', import.meta.url).href;
  const script = [
    `const s = await import(${JSON.stringify(schemaUrl)});`,
    `const r = await import(${JSON.stringify(recorderUrl)});`,
    `if (!s.OCSF_AGENT_SCHEMA_PROFILE || !r.AirlockSigmaEvaluator || !r.exportAirlockSigmaPack || !r.runDuckDbReplay) process.exit(2);`,
    `process.stdout.write('OK');`,
  ].join(' ');

  const res = spawnSync(process.execPath, ['--input-type=module', '-e', script], {
    encoding: 'utf8',
    env: { ...process.env, CUDA_VISIBLE_DEVICES: '' },
  });
  assert.equal(res.status, 0, `Subprocess exited ${String(res.status)}: ${res.stderr}`);
  assert.equal(res.stderr, '');
  assert.equal(res.stdout, 'OK');
});
