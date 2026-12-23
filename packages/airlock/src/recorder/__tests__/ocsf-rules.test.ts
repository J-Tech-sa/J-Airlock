// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import test from 'node:test';
import { detectUnmaskedPii } from '@j-tech-sa/decision-taac';
import {
  AIRLOCK_ERROR_CODES,
  AirlockError,
  JFlightOcsfRecordSchema,
  OCSF_AGENT_SCHEMA_PROFILE,
  PdplUnmaskedPiiError,
  type JFlightOcsfRecord,
} from '../../schema/index.js';
import {
  ALL_AIRLOCK_SIGMA_RULES,
  ALL_AIRLOCK_SIGMA_RULE_YAMLS,
  assertNoLogsourceCategoryCollisions,
  buildJFlightOcsfRecord,
  computeJFlightRecordSha256,
  getAirlockSigmaRuleByName,
  verifyJFlightRecordBinding,
} from '../jflight-ocsf-schema.js';
import { PACK_A_EGRESS_RULES, PACK_A_EGRESS_RULE_YAMLS } from '../rules-pack-a.js';
import { PACK_B_MCP_RULES, PACK_B_MCP_RULE_YAMLS } from '../rules-pack-b.js';
import { PACK_C_OPENAPI_BIZ_RULES, PACK_C_OPENAPI_BIZ_RULE_YAMLS } from '../rules-pack-c.js';
import { PACK_D_POLICY_GATE_RULES, PACK_D_POLICY_GATE_RULE_YAMLS } from '../rules-pack-d.js';

function flipFirstHexChar(hex: string): string {
  const first = hex.charAt(0);
  const replacement = first === '0' ? '1' : '0';
  return `${replacement}${hex.slice(1)}`;
}

test('28 Apache-2.0 Sigma-for-Agents rules load cleanly with zero duplicates and AKIA{16,} guard', () => {
  assert.equal(PACK_A_EGRESS_RULES.length, 7);
  assert.equal(PACK_A_EGRESS_RULE_YAMLS.length, 7);
  assert.equal(PACK_B_MCP_RULES.length, 7);
  assert.equal(PACK_B_MCP_RULE_YAMLS.length, 7);
  assert.equal(PACK_C_OPENAPI_BIZ_RULES.length, 7);
  assert.equal(PACK_C_OPENAPI_BIZ_RULE_YAMLS.length, 7);
  assert.equal(PACK_D_POLICY_GATE_RULES.length, 7);
  assert.equal(PACK_D_POLICY_GATE_RULE_YAMLS.length, 7);

  assert.equal(ALL_AIRLOCK_SIGMA_RULES.length, 28);
  assert.equal(ALL_AIRLOCK_SIGMA_RULE_YAMLS.length, 28);

  const ids = new Set<string>();
  const names = new Set<string>();
  for (const rule of ALL_AIRLOCK_SIGMA_RULES) {
    assert.equal(rule.license, 'Apache-2.0');
    assert.equal(ids.has(rule.id), false);
    assert.equal(names.has(rule.name), false);
    ids.add(rule.id);
    names.add(rule.name);
    assert.equal(getAirlockSigmaRuleByName(rule.name)?.id, rule.id);
  }
  assert.equal(getAirlockSigmaRuleByName('nonexistent-rule'), undefined);

  const egress004 = getAirlockSigmaRuleByName('airlock-egress-004');
  const mcp006 = getAirlockSigmaRuleByName('airlock-mcp-006');
  assert.ok(egress004 !== undefined);
  assert.ok(mcp006 !== undefined);
  assert.ok(egress004.yaml.includes('AKIA[0-9A-Z]{16,}'));
  assert.ok(mcp006.yaml.includes('AKIA[0-9A-Z]{16,}'));
  assert.equal(/AKIA\[0-9A-Z\]\{16\}(?!,)/.test(egress004.yaml), false);
  assert.equal(/AKIA\[0-9A-Z\]\{16\}(?!,)/.test(mcp006.yaml), false);
});

test('assertNoLogsourceCategoryCollisions passes on all 28 rules and fails closed on legacy alias categories', () => {
  assert.doesNotThrow(() => assertNoLogsourceCategoryCollisions(ALL_AIRLOCK_SIGMA_RULES));

  const firstRule = ALL_AIRLOCK_SIGMA_RULES[0];
  assert.ok(firstRule !== undefined);

  const syntheticProxyRule = {
    ...firstRule,
    id: 'f1000001-a101-4000-9e00-000000000099',
    name: 'airlock-synthetic-proxy-collision',
    yaml: firstRule.yaml.replace('category: egress_airlock', 'category: proxy'),
  };

  assert.throws(
    () => assertNoLogsourceCategoryCollisions([syntheticProxyRule]),
    (err: unknown) => err instanceof AirlockError && err.code === AIRLOCK_ERROR_CODES.FORBIDDEN,
  );

  assert.throws(
    () => assertNoLogsourceCategoryCollisions([firstRule, { ...firstRule, name: 'dup-id' }]),
    (err: unknown) =>
      err instanceof AirlockError && err.code === AIRLOCK_ERROR_CODES.EXTERNAL_RUNTIME_FAILED,
  );
});

test('all 28 rules contain zero unmasked PDPL PII and OCSF_AGENT_SCHEMA_PROFILE matches 99 cols / 298 aliases', () => {
  for (const rule of ALL_AIRLOCK_SIGMA_RULES) {
    const piiMatches = detectUnmaskedPii(rule.yaml, { includeCorporateTin: true });
    assert.equal(piiMatches.length, 0, `Rule ${rule.name} unexpectedly matched PII`);
  }

  assert.equal(OCSF_AGENT_SCHEMA_PROFILE.id, 'ocsf-agent-v1');
  assert.equal(OCSF_AGENT_SCHEMA_PROFILE.columns.length, 99);
  assert.ok(OCSF_AGENT_SCHEMA_PROFILE.unmappedFieldAliases instanceof Map);
  assert.equal(OCSF_AGENT_SCHEMA_PROFILE.unmappedFieldAliases.size, 298);
  assert.equal(OCSF_AGENT_SCHEMA_PROFILE.allowArbitraryUnmappedKeys, false);
});

test('buildJFlightOcsfRecord and verifyJFlightRecordBinding enforce Tier A/B honesty, SHA-256 binding, and zero PDPL PII', () => {
  const tierADefault = buildJFlightOcsfRecord({
    eventUid: 'evt-tier-a-default',
    timestampIso: '2026-12-17T10:00:00.000Z',
    envelopeChainId: 'chain-a2',
    envelopeSeq: 1,
    envelopeEntrySha256: '1'.repeat(64),
    ocsfEvent: {
      event_uid: 'evt-tier-a-default',
      time: '2026-12-17T10:00:00.000Z',
      logsource_product: 'j-airlock',
      logsource_category: 'mcp_airlock',
      session_id: 'sess-001',
      tool_id: 'postgres.query',
    },
    reversibilityReceipt: {
      tier: 'tier_a_mcp',
      reversibility: 'irreversible',
      reversible: false,
      compensateRegistered: false,
      compensateHookId: null,
      undoToken: null,
      undoLedgerStatus: 'NONE',
    },
    privacyReceipt: {
      vaultMode: 'mode1',
      tokensMinted: 1,
      rawBlockedCount: 0,
      categoriesDetected: ['saudi_national_id'],
      placeholderIntegrity: 'verified',
      sessionWiped: false,
      zeroRawPiiVerified: true,
    },
  });
  assert.deepEqual(verifyJFlightRecordBinding(tierADefault), { valid: true, record: tierADefault });

  // Deterministic canonical JSON ordering regardless of input property insertion order
  const shaOrderA = computeJFlightRecordSha256({
    flightRecordVersion: 'jflight-v1',
    eventUid: 'evt-canon',
    timestampIso: '2026-12-17T10:00:00.000Z',
    ocsfEvent: { z: 2, a: { d: 4, c: 3 } },
    reversibilityReceipt: {
      tier: 'egress',
      reversibility: 'not_applicable',
      reversible: false,
      wanEgressBytes: 0,
    },
    privacyReceipt: {
      vaultMode: 'off',
      tokensMinted: 0,
      rawBlockedCount: 0,
      categoriesDetected: [],
      placeholderIntegrity: 'not_applicable',
      sessionWiped: true,
      zeroRawPiiVerified: true,
    },
  });
  const shaOrderB = computeJFlightRecordSha256({
    privacyReceipt: {
      zeroRawPiiVerified: true,
      sessionWiped: true,
      placeholderIntegrity: 'not_applicable',
      categoriesDetected: [],
      rawBlockedCount: 0,
      tokensMinted: 0,
      vaultMode: 'off',
    },
    reversibilityReceipt: {
      wanEgressBytes: 0,
      reversible: false,
      reversibility: 'not_applicable',
      tier: 'egress',
    },
    ocsfEvent: { a: { c: 3, d: 4 }, z: 2 },
    timestampIso: '2026-12-17T10:00:00.000Z',
    eventUid: 'evt-canon',
    flightRecordVersion: 'jflight-v1',
  });
  assert.equal(shaOrderA, shaOrderB);

  const tierACompensated = buildJFlightOcsfRecord({
    eventUid: 'evt-tier-a-comp',
    timestampIso: '2026-12-17T10:01:00.000Z',
    envelopeChainId: 'chain-a2',
    envelopeSeq: 2,
    envelopeEntrySha256: '2'.repeat(64),
    ocsfEvent: {
      event_uid: 'evt-tier-a-comp',
      time: '2026-12-17T10:01:00.000Z',
      logsource_product: 'j-airlock',
      logsource_category: 'mcp_airlock',
      session_id: 'sess-001',
      tool_id: 'calendar.createEvent',
    },
    reversibilityReceipt: {
      tier: 'tier_a_mcp',
      reversibility: 'reversible',
      reversible: true,
      compensateRegistered: true,
      compensateHookId: 'hook-cal-delete',
      undoToken: 'undo-tier-a-1',
      undoLedgerStatus: 'ACTIVE',
    },
    privacyReceipt: {
      vaultMode: 'mode1',
      tokensMinted: 0,
      rawBlockedCount: 0,
      categoriesDetected: [],
      placeholderIntegrity: 'verified',
      sessionWiped: false,
      zeroRawPiiVerified: true,
    },
  });
  assert.equal(verifyJFlightRecordBinding(tierACompensated).valid, true);

  const tierBRecord = buildJFlightOcsfRecord({
    eventUid: 'evt-tier-b',
    timestampIso: '2026-12-17T10:02:00.000Z',
    envelopeChainId: 'chain-a2',
    envelopeSeq: 3,
    envelopeEntrySha256: '3'.repeat(64),
    ocsfEvent: {
      event_uid: 'evt-tier-b',
      time: '2026-12-17T10:02:00.000Z',
      logsource_product: 'j-airlock',
      logsource_category: 'openapi_airlock',
      session_id: 'sess-001',
      tool_id: 'travel.holdFlight',
    },
    reversibilityReceipt: {
      tier: 'tier_b_openapi',
      reversibility: 'reversible',
      reversible: true,
      dryRunTokenJti: 'jti-dryrun-001',
      preconditionStateHash: '4'.repeat(64),
      toctouDriftDetected: false,
      undoToken: 'undo-tier-b-1',
      undoLedgerStatus: 'UNDONE',
      lifoGroupId: 'lifo-grp-1',
      lifoStepIndex: 0,
    },
    privacyReceipt: {
      vaultMode: 'mode1',
      tokensMinted: 2,
      rawBlockedCount: 0,
      categoriesDetected: ['saudi_national_id', 'saudi_iban'],
      placeholderIntegrity: 'verified',
      sessionWiped: true,
      zeroRawPiiVerified: true,
    },
    riskGateReceipt: {
      action: 'stepUp',
      reasonCode: 'HIGH_VALUE_RESERVATION',
      recommendedEscalation: 'human_in_the_loop',
      gateReceiptSha256: '5'.repeat(64),
      verdictReceiptSha256: '6'.repeat(64),
      decisionBackend: 'layer0_only',
    },
  });
  assert.equal(verifyJFlightRecordBinding(tierBRecord).valid, true);

  // Reject fake Tier A reversible: true without compensateRegistered
  assert.throws(() =>
    buildJFlightOcsfRecord({
      eventUid: 'evt-tier-a-fake',
      timestampIso: '2026-12-17T10:03:00.000Z',
      envelopeChainId: 'chain-a2',
      envelopeSeq: 4,
      envelopeEntrySha256: '7'.repeat(64),
      ocsfEvent: { event_uid: 'evt-tier-a-fake', session_id: 'sess-001' },
      reversibilityReceipt: {
        tier: 'tier_a_mcp',
        reversibility: 'reversible',
        reversible: true,
        compensateRegistered: false,
        compensateHookId: null,
        undoToken: null,
        undoLedgerStatus: 'NONE',
      },
      privacyReceipt: tierADefault.privacyReceipt,
    }),
  );

  const fakeTierABinding = verifyJFlightRecordBinding({
    ...tierADefault,
    reversibilityReceipt: {
      tier: 'tier_a_mcp',
      reversibility: 'reversible',
      reversible: true,
      compensateRegistered: false,
      compensateHookId: null,
      undoToken: null,
      undoLedgerStatus: 'NONE',
    },
  });
  assert.equal(fakeTierABinding.valid, false);

  // Reject 1-bit recordSha256 tampering
  const tamperedSha = verifyJFlightRecordBinding({
    ...tierADefault,
    recordSha256: flipFirstHexChar(tierADefault.recordSha256),
  });
  assert.equal(tamperedSha.valid, false);
  if (!tamperedSha.valid) {
    assert.ok(tamperedSha.reason.includes('recordSha256 mismatch'));
  }

  // Reject raw PDPL PII in both buildJFlightOcsfRecord and verifyJFlightRecordBinding
  assert.throws(
    () =>
      buildJFlightOcsfRecord({
        eventUid: 'evt-raw-pii',
        timestampIso: '2026-12-17T10:04:00.000Z',
        envelopeChainId: 'chain-a2',
        envelopeSeq: 5,
        envelopeEntrySha256: '8'.repeat(64),
        ocsfEvent: {
          event_uid: 'evt-raw-pii',
          session_id: 'sess-001',
          raw_message: 'Citizen ID 1099000000',
        },
        reversibilityReceipt: tierADefault.reversibilityReceipt,
        privacyReceipt: tierADefault.privacyReceipt,
      }),
    (err: unknown) => err instanceof PdplUnmaskedPiiError && err.code === AIRLOCK_ERROR_CODES.PDPL_UNMASKED_PII,
  );

  const rawPiiPayload: Omit<
    JFlightOcsfRecord,
    'envelopeChainId' | 'envelopeSeq' | 'envelopeEntrySha256' | 'recordSha256'
  > = {
    flightRecordVersion: 'jflight-v1',
    eventUid: 'evt-raw-pii-verify',
    timestampIso: '2026-12-17T10:05:00.000Z',
    ocsfEvent: {
      event_uid: 'evt-raw-pii-verify',
      session_id: 'sess-001',
      raw_message: 'Corporate VAT 300000000000003',
    },
    reversibilityReceipt: tierADefault.reversibilityReceipt,
    privacyReceipt: tierADefault.privacyReceipt,
  };
  const validShaForRawPii = computeJFlightRecordSha256(rawPiiPayload);
  const rawPiiCandidate = JFlightOcsfRecordSchema.parse({
    ...rawPiiPayload,
    envelopeChainId: 'chain-a2',
    envelopeSeq: 6,
    envelopeEntrySha256: '9'.repeat(64),
    recordSha256: validShaForRawPii,
  });
  const piiBinding = verifyJFlightRecordBinding(rawPiiCandidate);
  assert.equal(piiBinding.valid, false);
  if (!piiBinding.valid) {
    assert.ok(piiBinding.reason.includes('ERR_PDPL_UNMASKED_PII'));
  }
});
