// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import test from 'node:test';
import { AIRLOCK_ERROR_CODES, AirlockError, PdplUnmaskedPiiError } from '../../schema/index.js';
import { InMemoryAirlockTelemetrySink, assertZeroRawPiiInRecord } from '../index.js';

test('assertZeroRawPiiInRecord permits tokenized handles and rejects raw PDPL PII or secrets without echoing', () => {
  assert.doesNotThrow(() =>
    assertZeroRawPiiInRecord({
      sessionId: 'sess-001',
      nested: [{ scrubbed: 'Citizen pii_ref:0123456789abcdef with pii_hash:fedcba9876543210' }],
    }),
  );

  const hostileSamples: Array<[string, unknown]> = [
    ['1099000000', { nested: { text: 'National ID 1099000000' } }],
    ['SA0380000000608010167519', { iban: ['SA0380000000608010167519'] }],
    ['citizen@example.sa', { contact: { mail: 'citizen@example.sa' } }],
    ['+966550000001', { tel: '+966550000001' }],
    ['AKIAIOSFODNN7EXAMPLE', { payload: 'key=AKIAIOSFODNN7EXAMPLE' }],
    ['ASIA1234567890ABCDEF99', { payload: 'sts=ASIA1234567890ABCDEF99' }],
    ['ABIA1234567890ABCDEF', { payload: 'ab=ABIA1234567890ABCDEF' }],
    ['ACCA1234567890ABCDEFGH', { payload: 'ac=ACCA1234567890ABCDEFGH' }],
    [
      'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0',
      { auth: 'Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig' },
    ],
    ['BEGIN PRIVATE KEY', { pem: '-----BEGIN PRIVATE KEY-----' }],
  ];

  for (const [secretNeedle, sample] of hostileSamples) {
    assert.throws(
      () => assertZeroRawPiiInRecord(sample),
      (err: unknown) => {
        if (!(err instanceof PdplUnmaskedPiiError)) return false;
        assert.equal(err.code, AIRLOCK_ERROR_CODES.PDPL_UNMASKED_PII);
        assert.ok(err.field.startsWith('record.'));
        assert.ok(err.categories.length > 0);
        assert.equal(err.message.includes(secretNeedle), false);
        assert.equal(err.field.includes(secretNeedle), false);
        assert.equal(JSON.stringify(err.categories).includes(secretNeedle), false);
        return true;
      },
    );
  }

  assert.throws(
    () => assertZeroRawPiiInRecord({ vat: '300000000000003' }, { includeCorporateTin: true }),
    (err: unknown) =>
      err instanceof PdplUnmaskedPiiError &&
      err.code === AIRLOCK_ERROR_CODES.PDPL_UNMASKED_PII &&
      err.field === 'record.vat' &&
      !err.message.includes('300000000000003'),
  );
});

test('InMemoryAirlockTelemetrySink enforces 0.0 B PII, allowlisted unmapped keys, and all 4 logsource partitions', () => {
  const sink = new InMemoryAirlockTelemetrySink();
  try {
    // Rejects raw PII and corporate TIN on door1_egress without inserting
    assert.throws(
      () =>
        sink.emit({
          sessionId: 's-reject-iban',
          airlockDoor: 'door1_egress',
          rawMessage: 'IBAN SA0380000000608010167519',
        }),
      (err: unknown) => err instanceof PdplUnmaskedPiiError && err.code === AIRLOCK_ERROR_CODES.PDPL_UNMASKED_PII,
    );
    assert.throws(
      () =>
        sink.emit({
          sessionId: 's-reject-tin',
          airlockDoor: 'door1_egress',
          rawMessage: 'TIN 300000000000003',
        }),
      (err: unknown) => err instanceof PdplUnmaskedPiiError && err.code === AIRLOCK_ERROR_CODES.PDPL_UNMASKED_PII,
    );
    assert.equal(sink.countEvents(), 0);

    // Rejects unmapped keys outside the 34 allowlisted fields + prototype-pollution keys
    assert.throws(
      () =>
        sink.emit({
          sessionId: 's-unmapped',
          airlockDoor: 'door2_mcp',
          unmapped: { unknown_custom_key: 'bad' },
        }),
      (err: unknown) => err instanceof AirlockError && err.message.includes('ERR_SIGMA_UNMAPPED_FIELD'),
    );
    assert.throws(
      () =>
        sink.emit({
          sessionId: 's-proto',
          airlockDoor: 'door2_mcp',
          unmapped: JSON.parse('{"__proto__":"evil"}') as Record<string, string>,
        }),
      (err: unknown) => err instanceof AirlockError && err.message.includes('ERR_SIGMA_DISALLOWED_FIELD'),
    );

    // Rejects Tier A reversibility dishonesty
    assert.throws(() =>
      sink.emit({
        sessionId: 's-tier-a-lie',
        airlockDoor: 'door2_mcp',
        reversibilityReceipt: {
          tier: 'tier_a_mcp',
          reversibility: 'reversible',
          reversible: true,
          compensateRegistered: false,
          compensateHookId: null,
          undoToken: null,
          undoLedgerStatus: 'NONE',
        },
      }),
    );

    // Emits into all 4 logsource_category partitions
    sink.emit({
      sessionId: 's-d1',
      airlockDoor: 'door1_egress',
      actorRole: 'user',
      wanEgressBytes: 0,
      unmapped: { egress_master_enabled: 'false' },
    });
    sink.emit({
      sessionId: 's-mcp',
      airlockDoor: 'door2_mcp',
      actorRole: 'team',
      toolId: 'fs.write',
      toolArgumentsScrubbed: '{"path":"pii_ref:0123456789abcdef"}',
      unmapped: { airlock_tier: 'tier_a_mcp', tool_reversibility: 'irreversible' },
      reversibilityReceipt: {
        tier: 'tier_a_mcp',
        reversibility: 'irreversible',
        reversible: false,
        compensateRegistered: false,
        compensateHookId: null,
        undoToken: null,
        undoLedgerStatus: 'NONE',
      },
    });
    sink.emit({
      sessionId: 's-oa',
      airlockDoor: 'door2_openapi',
      actorRole: 'admin',
      toolId: 'ops.createBooking',
      unmapped: { airlock_tier: 'tier_b_openapi', undo_ledger_status: 'ACTIVE' },
    });
    sink.emit({
      sessionId: 's-pol',
      airlockDoor: 'policy_gate',
      actorRole: 'auditor',
      errorCode: AIRLOCK_ERROR_CODES.FORBIDDEN,
      unmapped: { gate_action: 'deny' },
    });

    assert.equal(sink.countEvents(), 4);
    assert.equal(sink.countEvents({ logsourceCategory: 'egress_airlock' }), 1);
    assert.equal(sink.countEvents({ logsourceCategory: 'mcp_airlock' }), 1);
    assert.equal(sink.countEvents({ logsourceCategory: 'openapi_airlock' }), 1);
    assert.equal(sink.countEvents({ logsourceCategory: 'policy_gate' }), 1);
    assert.equal(sink.listEvents({ airlockDoor: 'door2_mcp' })[0]?.event.actor_role_rank, 30);

    sink.clear();
    assert.equal(sink.countEvents(), 0);
  } finally {
    sink.close();
  }

  assert.throws(() =>
    sink.emit({
      sessionId: 's-closed',
      airlockDoor: 'policy_gate',
    }),
  );
});
